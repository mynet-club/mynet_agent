package localapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/mynet-club/mynet_agent/shared/logger"
	"github.com/mynet-club/mynet_agent/shared/upgradeprotocol"
)

func (l *remoteListener) tools() []mcpToolDef {
	var out []mcpToolDef
	for _, d := range mcpToolDefinitions() {
		switch d.Name {
		case "get_local_status", "get_local_acceleration_status", "get_local_utc_relay_status", "get_local_remote_monitor_policy", "run_local_check", "get_upgrade_status":
		case "run_upgrade":
			if !l.grant.Upgrade || l.node.api.UpgradePlan == nil || l.node.api.UpgradeExecuteV2 == nil || l.node.api.UpgradeStatus == nil || l.node.api.UpgradeStatusV2 == nil {
				continue
			}
			d.Title = "预览远端升级"
			d.Description = "预览所选设备当前渠道的 Agent 原位升级。仅生成计划，必须由用户在桌面另行确认。"
		default:
			continue
		}
		d.InputSchema = map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false}
		out = append(out, d)
	}
	return out
}

func (l *remoteListener) authorized(ctx context.Context, action, plan string) bool {
	n := l.node
	if !n.allowed() || !l.grant.valid() {
		return false
	}
	fields := map[string]string{}
	if plan != "" {
		fields["plan"] = plan
	}
	g, err := n.auth(ctx, l.session, action, fields)
	n.mu.Lock()
	defer n.mu.Unlock()
	return err == nil && g == l.grant && n.inbound == l && n.current() && n.allowed()
}

func (l *remoteListener) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	peer, _, _ := net.SplitHostPort(r.RemoteAddr)
	if r.Method != "POST" || r.URL.RequestURI() != "/mcp" || r.Host != net.JoinHostPort(l.grant.TargetIP, "8096") || peer != l.grant.SourceIP || r.Header.Get("Origin") != "" || r.TLS == nil {
		http.NotFound(w, r)
		return
	}
	if ok, _ := l.node.api.rateLimiter().Allow("remote-mcp", 60, time.Minute); !ok {
		http.Error(w, "请求过多", 429)
		return
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 65536))
	var req mcpRPCRequest
	if err != nil || json.Unmarshal(b, &req) != nil || req.JSONRPC != "2.0" || len(req.ID) == 0 {
		http.Error(w, "无效请求", 400)
		return
	}
	if !l.authorized(r.Context(), "check", "") {
		http.Error(w, "会话不可用", 403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	resp := l.dispatch(r.Context(), req)
	// Audit only recognized operations. Never log free-form RPC input, results or session handles.
	operation := "denied"
	if req.Method == "tools/call" {
		var p struct{ Name string }
		if json.Unmarshal(req.Params, &p) == nil {
			for _, d := range l.tools() {
				if p.Name == d.Name {
					operation = d.Name
				}
			}
		}
	} else if req.Method == "mynet/upgrade/confirm" || req.Method == "tools/list" || req.Method == "initialize" || req.Method == "ping" { // GUARD-OK RPC method name, not mynet/upgrade import
		operation = req.Method
	}
	failed := resp.Error != nil
	if data, ok := resp.Result.(map[string]any); ok && data["isError"] == true {
		failed = true
	}
	logger.Event("localapi", "INFO", "remote_mcp", "source", l.grant.Source, "target", l.grant.Target, "operation", operation, "failed", failed)
	writeJSON(w, 200, resp)
}

func (l *remoteListener) dispatch(ctx context.Context, req mcpRPCRequest) mcpRPCResponse {
	result := func(v any) mcpRPCResponse { return mcpRPCResponse{JSONRPC: "2.0", ID: req.ID, Result: v} }
	fail := func(msg string) mcpRPCResponse {
		return mcpRPCResponse{JSONRPC: "2.0", ID: req.ID, Error: &mcpRPCError{Code: -32001, Message: msg}}
	}
	s := l.node.api
	switch req.Method {
	case "initialize", "ping":
		return s.dispatchMCP(req, req.ID, mcpPreviewContext{})
	case "tools/list":
		return result(map[string]any{"tools": l.tools()})
	case "tools/call":
		var p struct {
			Name      string
			Arguments map[string]any
		}
		if json.Unmarshal(req.Params, &p) != nil || len(p.Arguments) != 0 {
			return fail("只接受无参数的设备诊断或升级预览")
		}
		for _, d := range l.tools() {
			if d.Name != p.Name {
				continue
			}
			if p.Name == "run_upgrade" {
				plan, err := l.plan()
				if err != nil {
					return fail("当前设备没有可执行的 Agent 原位升级计划，请核对版本、渠道及更新服务")
				}
				raw, _ := json.Marshal(plan)
				return result(map[string]any{"content": []map[string]string{{"type": "text", "text": string(raw)}}, "structuredContent": plan, "isError": false})
			}
			// Rebuild the request after validation. Never forward arbitrary action IDs, arguments or headers.
			req.Params, _ = json.Marshal(map[string]any{"name": d.Name, "arguments": map[string]any{}})
			return s.dispatchMCP(req, req.ID, mcpPreviewContext{source: "remote-mcp", owner: l.session})
		}
	case "mynet/upgrade/confirm": // GUARD-OK RPC method name, not mynet/upgrade import
		var p struct {
			Plan string `json:"plan_id"`
		}
		if !l.grant.Upgrade || json.Unmarshal(req.Params, &p) != nil || !validRemoteID(p.Plan) {
			return fail("未授权升级")
		}
		plan, err := l.plan()
		if err != nil || plan.ID != p.Plan || !l.authorized(ctx, "consume", plan.ID) {
			return fail("升级计划变化或确认失效，请重新预览")
		}
		_, err = s.UpgradeExecuteV2(ctx, "run", upgradeprotocol.ExecuteRequest{PlanID: plan.ID, Generation: plan.Generation, Channel: plan.Channel, Package: plan.Package, Key: remoteUpgradeKey(l.session), Confirmed: true})
		if err != nil {
			return fail("升级未取得排队回执，请核对任务状态，勿重复提交")
		}
		return result(map[string]string{"phase": "submitted", "plan_id": plan.ID})
	}
	return fail("远程会话未开放此操作")
}

type remoteUpgradePlan struct {
	ID         string    `json:"plan_id"`
	Package    string    `json:"requested_package"`
	Channel    string    `json:"channel"`
	Generation string    `json:"generation"`
	Strategy   string    `json:"strategy"`
	Expires    time.Time `json:"expires_at"`
	Changes    []struct {
		Package string `json:"package"`
		From    string `json:"from"`
		To      string `json:"to"`
	} `json:"changes"`
}

func (l *remoteListener) plan() (remoteUpgradePlan, error) {
	var p remoteUpgradePlan
	s := l.node.api
	if !l.grant.Upgrade || s.UpgradePlan == nil || s.UpgradeExecuteV2 == nil || s.UpgradeStatus == nil || s.UpgradeStatusV2 == nil {
		return p, errRemote
	}
	channel := s.UpgradeStatus().Channel
	if channel == "" {
		return p, errRemote
	}
	v, err := s.UpgradePlan(channel, "mynet-agent")
	if err != nil {
		return p, err
	}
	raw, err := json.Marshal(v)
	if err != nil || json.Unmarshal(raw, &p) != nil || !validRemoteID(p.ID) || p.Generation == "" || p.Channel != channel || p.Package != "mynet-agent" || !time.Now().Before(p.Expires) || len(p.Changes) == 0 || (p.Strategy != "components" && p.Strategy != "repair") {
		return p, errRemote
	}
	return p, nil
}

func remoteUpgradeKey(session string) string {
	sum := sha256.Sum256([]byte("remote-upgrade:" + session))
	return hex.EncodeToString(sum[:])
}

// Signed receipt commands survive a daemon restart. Only report the exact
// transaction, never the outcome of a later local update or another session.
func (n *remoteNode) reportUpgrade(ctx context.Context, session string) error {
	if n.api.UpgradeStatusV2 == nil || n.api.UpgradeStatus == nil {
		return errRemote
	}
	v, ok, err := n.api.UpgradeStatusV2(ctx)
	if err != nil || !ok {
		return errRemote
	}
	raw, err := json.Marshal(v)
	var tx struct {
		Key   string `json:"idempotency_key"`
		Plan  string `json:"plan_id"`
		Phase string `json:"phase"`
	}
	if err != nil || json.Unmarshal(raw, &tx) != nil || tx.Key != remoteUpgradeKey(session) || tx.Phase == "" {
		return errRemote
	}
	version := n.api.UpgradeStatus().CurrentVersion
	if version == "" {
		return fmt.Errorf("无法核对当前版本")
	}
	_, err = n.auth(ctx, session, "receipt", map[string]string{"plan": tx.Plan, "version": version, "phase": tx.Phase})
	return err
}
