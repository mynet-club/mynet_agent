package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"

	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
)

func (m *upgradeManager) ExecuteV2(_ context.Context, action string, req upgradeprotocol.ExecuteRequest) (any, error) {
	args := []string{"update"}
	switch action {
	case "run":
		args = append(args, "--plan-id", req.PlanID)
		if req.Channel != "" {
			args = append(args, "--channel", req.Channel)
		}
		if req.Package != "" {
			args = append(args, "--package", req.Package)
		}
	case "rollback":
		args = append(args, "--rollback")
	default:
		return nil, errors.New("unsupported updater action")
	}
	args = append(args, "--generation", req.Generation, "--key", req.Key, "--confirm", "--service-queue")
	return m.updaterResult(args)
}

func (m *upgradeManager) StatusV2(_ context.Context) (any, bool, error) {
	result, err := m.updaterResult([]string{"update", "--v2-status"})
	return result, !bytes.Equal(bytes.TrimSpace(result), []byte("null")), err
}

func (m *upgradeManager) updaterResult(args []string) (json.RawMessage, error) {
	out, err := m.ops(args)
	response, _ := out.(map[string]any)
	stdout, _ := response["stdout"].(string)
	if json.Valid([]byte(stdout)) {
		return json.RawMessage(stdout), err
	}
	if err != nil {
		return nil, err
	}
	return nil, errors.New("invalid updater response")
}
