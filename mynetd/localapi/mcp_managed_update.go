package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/mynet/upgrade" // GUARD-OK 通过远端 CLI 复用托管更新计划和事务回执
)

var managedGeneration = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{3,127}$")

type managedUpdate struct {
	Root string
	Plan upgrade.PlanV2
}

func (o *networkOperation) managedCLI(args string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	root := o.managed.Root
	home := "/opt/mynet"
	if root == "/usr/lib/mynet" {
		home = "/etc/mynet"
	} else if root != "/opt/mynet" {
		return "", errors.New("未知托管目录")
	}
	script := "set -eu; export MYNET_HOME=" + home + " MYNET_INSTALL_ROOT=" + root + "; test -s " + root + "/active; " + root + "/bin/mynet update " + args
	return o.runRemoteSubtoolCmd(ctx, script)
}

func (o *networkOperation) managedInspect() (upgradeProof, upgrade.ProgressV2, error) {
	var p upgradeProof
	var tx upgrade.ProgressV2
	raw, err := o.managedCLI("--guarded inspect")
	if err != nil || json.Unmarshal([]byte(raw), &p) != nil || !proofPattern.MatchString(p.Public) || !proofPattern.MatchString(p.Storage) || !routerNode.MatchString(p.Node) || !routerVersion.MatchString(p.Version) || p.Platform == "" || (p.Channel != "stable" && p.Channel != "beta" && p.Channel != "dev") || (o.channel != "" && p.Channel != o.channel) {
		return p, tx, errors.New("无法核实远端节点身份或渠道，请检查受保护更新支持和设备策略")
	}
	raw, err = o.managedCLI("--v2-status")
	if err != nil || json.Unmarshal([]byte(raw), &tx) != nil {
		return p, tx, errors.New("无法核实远端更新事务")
	}
	p.Rollback = false
	p.Plan, p.Target = "", ""
	switch tx.Phase {
	case "", "FAILED", "COMMITTED", "ROLLED_BACK":
	default:
		p.Pending = true
	}
	return p, tx, nil
}

func (o *networkOperation) managedGuard(action, digest string) (upgradeProof, error) {
	p, tx, err := o.managedInspect()
	if err != nil {
		return p, err
	}
	if action != "preview" && !o.matches(p) {
		return p, errors.New("升级对象身份已变化")
	}
	m := o.managed
	key := "mcp-" + o.id
	switch action {
	case "preview", "apply":
		if p.Pending || !p.Healthy {
			return p, errors.New("远端有未完成事务或健康检查未通过")
		}
		raw, e := o.managedCLI("--plan --component agent --channel " + p.Channel)
		var plan upgrade.PlanV2
		if e != nil || json.Unmarshal([]byte(raw), &plan) != nil || plan.Channel != p.Channel || plan.RequestedPackage != "mynet-agent" || !managedGeneration.MatchString(plan.Generation) || !proofPattern.MatchString(plan.ID) || !plan.ExpiresAt.After(time.Now()) {
			return p, errors.New("未取得可核验的托管升级计划")
		}
		if action == "preview" && plan.Availability == "current" && len(plan.Changes) == 0 && plan.Strategy != "blocked" && plan.Strategy != "bundle" {
			p.Target = p.Version
			return p, nil
		}
		if plan.Strategy != "components" || len(plan.Changes) != 1 || plan.Changes[0].Package != "mynet-agent" || plan.Changes[0].From != p.Version || !routerVersion.MatchString(plan.Changes[0].To) {
			return p, errors.New("原生计划要求整包、修复或联动其他组件，未提交单组件升级")
		}
		p.Target, p.Plan = plan.Changes[0].To, plan.ID
		if cmp, e := upgrade.CompareVersionsV2(p.Target, p.Version); e != nil || cmp <= 0 {
			return p, errors.New("未确认较新版本")
		}
		if action == "preview" {
			m.Plan = plan
			return p, nil
		}
		if digest != plan.ID || m.Plan.ID != plan.ID || m.Plan.Generation != plan.Generation || p.Version != o.before.Version || p.Target != o.before.Target {
			return p, errors.New("托管升级计划已变化")
		}
		return p, o.queueManaged(fmt.Sprintf("--plan-id %s --generation %s --channel %s --package mynet-agent --key %s", plan.ID, plan.Generation, p.Channel, key))
	case "inspect", "rollback":
		if tx.Key == key && tx.Plan == m.Plan.ID && tx.Old == m.Plan.Generation && tx.Phase == "COMMITTED" && managedGeneration.MatchString(tx.Next) && p.Version == o.before.Target && !p.Pending {
			p.Rollback = true
			p.Target = o.before.Version
			p.Plan = routerDigest([]byte(key + "|" + tx.Next + "|" + tx.Plan))
		}
		if action == "inspect" {
			if o.state != "preview" && p.Version == o.before.Target && !p.Rollback {
				p.Healthy = false
			}
			if tx.Key == key && (tx.Phase == "FAILED" || tx.Phase == "ROLLED_BACK") && p.Version == o.before.Version && p.Healthy {
				p.routerResult = "restored"
			}
			return p, nil
		}
		if !p.Rollback || p.Plan != digest || digest != o.rollbackPlan {
			return p, errors.New("回滚事务与原计划不符")
		}
		return p, o.queueManaged("--rollback --generation " + tx.Next + " --key " + key + "-rollback")
	}
	return p, errors.New("未知托管操作")
}

func (o *networkOperation) queueManaged(args string) error {
	raw, err := o.managedCLI(args + " --confirm --service-queue")
	var ack struct{ Phase string }
	if err != nil || json.Unmarshal([]byte(strings.TrimSpace(raw)), &ack) != nil || ack.Phase != "QUEUED" {
		return errors.New("未取得原生更新排队回执")
	}
	return nil
}
