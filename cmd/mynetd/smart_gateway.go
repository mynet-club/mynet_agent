package main

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/logger"
)

// Reconciliation runs independently of browsers. An interrupted trial is
// rolled back on daemon restart. Only the executor mutates the host network.
func superviseSmartGateway(ctx context.Context, isGateway func() bool) {
	runSmartGatewaySupervisor(ctx, 10*time.Second, isGateway, execMynet)
}

func runSmartGatewaySupervisor(
	ctx context.Context,
	period time.Duration,
	isGateway func() bool,
	run func([]string) (any, error),
) {
	if period <= 0 {
		period = 10 * time.Second
	}
	if isGateway == nil {
		isGateway = defaultIsGatewayMode
	}
	if run == nil {
		run = execMynet
	}
	tick := time.NewTicker(period)
	defer tick.Stop()
	op := "startup"
	lastErr := ""
	for {
		if isGateway() {
			out, err := run([]string{"proxy", "gateway", op})
			failMsg := smartGatewayRunFailure(out, err)
			if failMsg == "" {
				op = "reconcile"
				lastErr = ""
			} else if failMsg != lastErr {
				lastErr = failMsg
				logger.Debug("智能网关后台协调未完成，下轮重试", "op", op, "reason", failMsg)
			}
		} else {
			// Re-entering gw mode from pc mode should run startup reconciliation again.
			op = "startup"
			lastErr = ""
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func smartGatewayRunFailure(out any, err error) string {
	if err != nil {
		return err.Error()
	}
	m, ok := out.(map[string]any)
	if !ok {
		return ""
	}
	stdout, _ := m["stdout"].(string)
	stdout = strings.TrimSpace(stdout)
	if stdout == "" {
		return ""
	}
	var res struct {
		Failure string `json:"failure"`
	}
	if json.Unmarshal([]byte(stdout), &res) == nil && res.Failure != "" {
		return res.Failure
	}
	return ""
}
