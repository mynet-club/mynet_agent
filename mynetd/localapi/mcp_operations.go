package localapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

type upgradeProof struct {
	routerResult string
	Node         string `json:"node_id"`
	Public       string `json:"public_fingerprint"`
	Storage      string `json:"storage_id"`
	Version      string `json:"version"`
	Platform     string `json:"platform"`
	Channel      string `json:"channel"`
	Healthy      bool   `json:"healthy"`
	Pending      bool   `json:"pending"`
	Rollback     bool   `json:"rollback_ready"`
	Target       string `json:"target_version"`
	Plan         string `json:"plan"`
}
type networkOperation struct {
	id, owner, target, kind, state, rollbackPlan string
	component, channel                           string
	port                                         int
	expires                                      time.Time
	busy                                         bool
	before                                       upgradeProof
	tuning                                       *pmtuSnapshot
	router                                       *routerPlan
}

var proofPattern = regexp.MustCompile("^[a-f0-9]{64}$")

// Older OpenWrt installations have no guarded updater. Never invoke update on them.
const guardPlatformCheck = "if [ -f /etc/openwrt_release ]; then echo MYNET_OPENWRT; exit 0; fi; "

func (o *networkOperation) guard(action, plan string) (upgradeProof, error) {
	if o.router != nil {
		return o.routerGuard(action, plan)
	}
	var proof upgradeProof
	script := guardPlatformCheck + "mynet update --guarded " + action
	if action == "apply" || action == "rollback" {
		if !proofPattern.MatchString(plan) {
			return proof, errors.New("无有效计划")
		}
		script += " " + plan
	}
	timeout := 20 * time.Second
	if action == "apply" {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var raw string
	var err error
	if mcpRemoteExecOverride != nil {
		raw, err = mcpRemoteExecOverride(ctx, "ssh", o.target, o.port, "", "", script)
	} else {
		raw, err = runRemoteShellOutput(ctx, "ssh", o.target, o.port, "", "", script, false)
	}
	if err == nil && strings.HasSuffix("\n"+strings.TrimSpace(raw), "\nMYNET_OPENWRT") {
		if action != "preview" {
			return proof, errors.New("目标平台已变更")
		}
		return o.routerGuard(action, plan)
	}
	if err != nil || json.Unmarshal([]byte(raw), &proof) != nil || !proofPattern.MatchString(proof.Public) || !proofPattern.MatchString(proof.Storage) || proof.Node == "" || proof.Version == "" || proof.Channel == "" || proof.Platform == "" {
		return proof, errors.New("目标未返回完整原位升级证据，请检查是否支持受保护升级、服务状态及签名。禁止重新安装或认领")
	}
	return proof, nil
}
func (o *networkOperation) matches(p upgradeProof) bool {
	b := o.before
	return b.Node == p.Node && b.Public == p.Public && b.Storage == p.Storage && b.Platform == p.Platform && b.Channel == p.Channel
}
func (n *networkService) register(op *networkOperation) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	if n.ops == nil {
		n.ops = map[string]*networkOperation{}
	}
	if len(n.ops) >= 100 {
		return false
	}
	op.id = networkID()
	op.expires = time.Now().Add(10 * time.Minute)
	op.state = "preview"
	n.ops[op.id] = op
	return true
}
func (n *networkService) acquire(args netArgs) (*networkOperation, func()) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	op := n.ops[strArg(args, "operation_id")]
	if op == nil || op.busy || op.owner != strArg(args, "_owner") {
		return nil, nil
	}
	op.busy = true
	return op, func() { n.mu.Lock(); op.busy = false; n.mu.Unlock() }
}

func (n *networkService) getOperation(id, owner string) (*networkOperation, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	op := n.ops[strings.TrimSpace(id)]
	if op == nil || op.busy || op.owner != owner {
		return nil, false
	}
	cp := *op
	if op.router != nil {
		rc := *op.router
		cp.router = &rc
	}
	if op.tuning != nil {
		tc := *op.tuning
		cp.tuning = &tc
	}
	return &cp, true
}

func (n *networkService) operationStateVersion(id, owner string) (string, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.prune(time.Now())
	op := n.ops[strings.TrimSpace(id)]
	if op == nil || op.owner != owner {
		return "", false
	}
	payload := map[string]any{
		"id":           op.id,
		"owner":        op.owner,
		"target":       op.target,
		"port":         op.port,
		"kind":         op.kind,
		"state":        op.state,
		"rollbackPlan": op.rollbackPlan,
		"component":    op.component,
		"channel":      op.channel,
		"busy":         op.busy,
		"before":       op.before,
	}
	if op.router != nil {
		payload["router"] = map[string]any{
			"version":   op.router.version,
			"cli":       op.router.cli,
			"daemon":    op.router.daemon,
			"oldCLI":    op.router.oldCLI,
			"oldDaemon": op.router.oldDaemon,
		}
	}
	if op.tuning != nil {
		payload["tuning"] = map[string]any{
			"before":         op.tuning.before,
			"originalConfig": op.tuning.originalConfig,
			"existed":        op.tuning.existed,
			"mode":           uint32(op.tuning.mode),
			"nodeID":         op.tuning.nodeID,
			"ip":             op.tuning.ip,
			"restored":       op.tuning.restored,
		}
	}
	return hashCanonicalJSON(payload), true
}
func (o *networkOperation) runRemoteSubtoolCmd(ctx context.Context, script string) (string, error) {
	if mcpRemoteExecOverride != nil {
		return mcpRemoteExecOverride(ctx, "ssh", o.target, o.port, "", "", script)
	}
	return runRemoteShellOutput(ctx, "ssh", o.target, o.port, "", "", script, false)
}

func remoteSubtoolScript(action, component, channel string) string {
	chFlag := ""
	if channel != "" {
		chFlag = " --channel " + channel
	}
	switch action {
	case "preview":
		return fmt.Sprintf("mynet update --check --component %s%s; rc=$?; echo \"__MYNET_RC=$rc\"; [ \"$rc\" -eq 0 ] || [ \"$rc\" -eq 10 ]", component, chFlag)
	case "apply":
		return fmt.Sprintf("mynet update --component %s%s", component, chFlag)
	default:
		return "mynet update --status"
	}
}

func (s *Server) operationCall(name string, args netArgs) (any, bool) {
	confirm := args["confirm"] == true
	if name == "remote_upgrade" && !confirm {
		target := strings.TrimSpace(strArg(args, "target"))
		if target == "" || !strings.Contains(target, "@") {
			return netArgs{"needs_input": true, "message": "请指定已管理的 SSH 设备", "questions": []netArgs{{"field": "target", "input_type": "text", "prompt": "请补充 SSH 账号和目标（user@host）", "default": target, "required": true}}}, false
		}
		port := intArg(args, "port", 22)
		if validateSSHTarget(target) != nil || port < 1 || port > 65535 {
			return netError("请核对升级目标和端口")
		}
		comp := strings.ToLower(strings.TrimSpace(strArg(args, "component")))
		ch := strings.ToLower(strings.TrimSpace(strArg(args, "channel")))
		if ch != "" && ch != "stable" && ch != "beta" && ch != "dev" {
			return netError("channel 仅支持 stable、beta、dev")
		}
		if comp != "" && comp != "agent" {
			switch comp {
			case "gnb", "utc", "align":
			default:
				return netError("远端升级 component 仅支持 agent（默认）、gnb、utc、align")
			}
			op := &networkOperation{target: target, port: port, owner: strArg(args, "_owner"), kind: "subtool_upgrade", component: comp, channel: ch}
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			out, err := op.runRemoteSubtoolCmd(ctx, remoteSubtoolScript("preview", comp, ch))
			if err != nil {
				return netError(fmt.Sprintf("远端 %s 预检失败：%v", comp, err))
			}
			hasUpdate := strings.Contains(out, "__MYNET_RC=10") || strings.Contains(out, "update available:")
			cleanOut := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(out, "__MYNET_RC=10", ""), "__MYNET_RC=0", ""))
			if !hasUpdate {
				return netArgs{"state": "current", "target": target, "component": comp, "details": cleanOut, "message": fmt.Sprintf("远端 %s 已对齐或为最新版本，未执行变更", comp)}, false
			}
			if !s.network.register(op) {
				return netError("未能建立远端升级计划")
			}
			return netArgs{
				"dry_run":      true,
				"operation_id": op.id,
				"target":       target,
				"port":         port,
				"component":    comp,
				"channel":      ch,
				"details":      cleanOut,
				"message":      fmt.Sprintf("将通过远端 mynet update 验签安装/拉齐 %s（含备份与冷探针失败自动回滚，不修改节点身份与密钥）。10 分钟内确认。", comp),
			}, false
		}
		op := &networkOperation{target: target, port: port, owner: strArg(args, "_owner"), kind: "upgrade"}
		p, err := op.guard("preview", "")
		if err != nil {
			return netError(err.Error())
		}
		if !p.Healthy || p.Pending || p.Target == "" {
			return netError("服务状态或升级条件未满足，未执行变更")
		}
		if p.Target == p.Version {
			return netArgs{"state": "current", "target": target, "version": p.Version, "message": "已是当前渠道最新版本，未执行变更"}, false
		}
		op.before = p
		if !proofPattern.MatchString(p.Plan) || !s.network.register(op) {
			return netError("未能建立有效的升级计划")
		}
		message := "仅替换已验签的 Agent 程序，保留原密钥存储与节点身份。服务短暂重启，失败由设备端快照恢复。10 分钟内确认。"
		if op.router != nil {
			message = "OpenWrt 本机配套开发版（非正式发布），仅替换 mynet 和 mynetd，保留原身份，不修改 LuCI、opkg 记录或密钥。管理服务短暂重启，失败自动恢复。旧程序备份 /usr/sbin/.mynet-upgrade-" + op.id + "/old。10 分钟内确认。"
		}
		return netArgs{"dry_run": true, "operation_id": op.id, "target": target, "port": port, "node_id": p.Node, "platform": p.Platform, "channel": p.Channel, "version": p.Version, "target_version": p.Target, "fingerprint": p.Public[:16], "message": message}, false
	}
	op, release := s.network.acquire(args)
	if op == nil {
		return netError("操作已过期、正在执行或调用方不匹配，请勿重复提交")
	}
	defer release()
	if op.kind == "pmtu" {
		if name == "remote_upgrade" {
			return netError("操作类型不匹配")
		}
		s.network.tuningMu.Lock()
		defer s.network.tuningMu.Unlock()
		return op.tune(name, confirm)
	}
	if op.kind == "subtool_upgrade" {
		switch name {
		case "remote_upgrade":
			if op.state != "preview" || (args["target"] != nil && args["target"] != op.target) || intArg(args, "port", op.port) != op.port {
				return netError("目标不符或已提交，请查询原操作")
			}
			op.state = "running"
			op.expires = time.Now().Add(30 * time.Minute)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
			defer cancel()
			out, err := op.runRemoteSubtoolCmd(ctx, remoteSubtoolScript("apply", op.component, op.channel))
			if err != nil {
				op.state = "failed"
				return netError(fmt.Sprintf("远端 %s 升级失败（已触发远端回滚保护）：%v", op.component, err))
			}
			op.state = "verified"
			return netArgs{
				"operation_id": op.id,
				"state":        "verified",
				"completed":    true,
				"component":    op.component,
				"details":      strings.TrimSpace(out),
				"next_tool":    "verify_operation",
				"message":      fmt.Sprintf("远端 %s 已完成验签安装与自检。", op.component),
			}, false
		case "verify_operation":
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			out, err := op.runRemoteSubtoolCmd(ctx, remoteSubtoolScript("verify", op.component, op.channel))
			if err != nil {
				return netArgs{"operation_id": op.id, "state": "unknown", "component": op.component, "message": "暂未取得远端升级状态"}, false
			}
			return netArgs{"operation_id": op.id, "state": op.state, "component": op.component, "status": strings.TrimSpace(out)}, false
		default:
			return netError("子工具升级由设备端冷探针自动回滚，无需单独恢复快照")
		}
	}
	if name == "remote_upgrade" {
		if op.state != "preview" || (args["target"] != nil && args["target"] != op.target) || intArg(args, "port", op.port) != op.port {
			return netError("目标不符或已提交，请查询原操作")
		}
		op.state = "unknown"
		op.expires = time.Now().Add(1 * time.Hour)
		p, err := op.guard("apply", op.before.Plan)
		if err == nil && op.matches(p) && p.Target == op.before.Target && p.Plan == op.before.Plan {
			op.state = "queued"
		}
		return netArgs{"operation_id": op.id, "state": op.state, "completed": false, "next_tool": "verify_operation", "message": "等待重连核验，请勿重复提交。"}, false
	}
	p, err := op.guard("inspect", "")
	if err != nil {
		return netArgs{"operation_id": op.id, "state": "unknown", "message": "暂未取得核验结果，请稍后重查，勿重放。"}, false
	}
	if op.state == "identity_mismatch" || !op.matches(p) {
		op.state = "identity_mismatch"
		return netError("节点身份或密钥存储连续性异常，已停止后续变更")
	}
	if name == "verify_operation" {
		state := "pending"
		switch {
		case op.state == "preview":
			state = "preview"
		case p.Pending:
			state = "pending"
		case p.routerResult == "recovery_failed":
			state = "recovery_failed"
		case p.routerResult == "restored" && p.Version == op.before.Version && p.Healthy && op.state != "rolling_back":
			state = "auto_restored"
		case p.Version == op.before.Target && p.Healthy:
			state = "verified"
		case p.Version == op.before.Version && !p.Pending && p.Healthy && op.state == "rolling_back":
			state = "restored"
		case p.Version == op.before.Version && !p.Pending:
			state = "not_upgraded"
		case !p.Healthy:
			state = "unhealthy"
		}
		msg := fmt.Sprintf("节点 %s · 当前 %s · 原身份一致", p.Node, p.Version)
		if state == "auto_restored" {
			msg += " · 升级未通过，已自动恢复旧程序"
		}
		if state == "recovery_failed" {
			msg += " · 自动恢复未通过，请检查设备端程序快照"
		}
		return netArgs{"operation_id": op.id, "state": state, "version": p.Version, "expected": op.before.Target, "identity_preserved": true, "healthy": p.Healthy, "rollback_ready": p.Rollback, "message": msg}, false
	}
	if op.state == "preview" || op.state == "identity_mismatch" || op.state == "rolling_back" || (op.router != nil && p.Pending) || !p.Rollback || p.Version != op.before.Target || p.Target != op.before.Version || !proofPattern.MatchString(p.Plan) {
		return netError("没有匹配的可恢复快照或版本已改变")
	}
	if !confirm {
		op.rollbackPlan = p.Plan
		return netArgs{"operation_id": op.id, "dry_run": true, "target": op.target, "version": p.Version, "target_version": p.Target, "message": "恢复原程序快照，服务可能中断，请确认。"}, false
	}
	if op.rollbackPlan != p.Plan {
		return netError("需先重新预览恢复计划")
	}
	op.state = "rolling_back"
	_, err = op.guard("rollback", op.rollbackPlan)
	state := "rolling_back"
	if err != nil {
		state = "unknown"
	}
	return netArgs{"state": state, "operation_id": op.id, "next_tool": "verify_operation"}, false
}
