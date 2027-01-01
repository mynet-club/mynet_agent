package embedded

import (
	"fmt"
	"os"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

type Execute func([]string) (string, string, int)

func failure(msg string) map[string]any { return map[string]any{"ok": false, "error": msg} }

func RunCommand(args []string, execute Execute, change IdentityChange) (string, string, int) {
	if len(args) > 0 {
		switch args[0] {
		case "auth", "node", "setup", "config":
			if len(args) > 1 && (args[1] == "login" || args[1] == "logout" || args[1] == "claim" || args[1] == "use" || args[0] == "setup") {
				out, stderr, rc, _ := change(args, "")
				return out, stderr, rc
			}
		}
	}
	return execute(args)
}

func Login(email, password, tenant string, run Execute) map[string]any {
	email, tenant = strings.TrimSpace(email), strings.TrimSpace(tenant)

	if email == "" || password == "" {
		return failure("邮箱和密码不能为空")
	}
	args := []string{"auth", "login", "--email", email, "--password", password}
	if tenant != "" {
		args = append(args, "--tenant", tenant)
	}
	stdout, stderr, rc := run(args)
	if rc != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return failure(msg)
	}
	c := creds.LoadCredential()
	resp := map[string]any{
		"ok":     true,
		"output": strings.TrimSpace(stdout),
	}
	if c != nil {
		resp["email"] = c.UserEmail
		resp["tenant_id"] = c.TenantID
	}
	return resp
}

func Logout(run Execute) map[string]any {
	stdout, stderr, rc := run([]string{"auth", "logout"})
	if rc != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return failure(msg)
	}
	return map[string]any{"ok": true}
}

func ClaimProbe(raw string, normalize, localKeyPath func(string) string) map[string]any {

	gw, token, nodeID := ParseClaimInput(raw, normalize)
	if len(token) != 64 {
		return failure("未识别到有效的 64 位配对码 / 二维码 Token")
	}
	keyPath := ""
	if nodeID != "" {
		keyPath = localKeyPath(nodeID)
	}
	return map[string]any{
		"ok":            true,
		"gateway":       gw,
		"node_id":       nodeID,
		"has_local_key": keyPath != "",
		"key_path":      keyPath,
		"can_precheck":  nodeID != "",
	}
}

func activeMode() (string, string, string) {
	m, err := readMode(os.Getenv("MYNET_HOME"))
	if err != nil || m == nil {
		return "", "", ""
	}
	return string(m.Mode), m.Active.TenantID, m.Active.NodeID
}

func ActiveNode() string { _, _, node := activeMode(); return node }

// State preserves the native wire format without exposing credentials.
// Resolve the directory from the same snapshot, never re-read an empty node.
func (r *Runtime) State(started bool) map[string]any {
	return r.StateWithObservation(started, nil)
}

// StateWithObservation lets the mobile host augment the validated session
// without making the control plane read driver state.
func (r *Runtime) StateWithObservation(started bool, observe func(node, conf, fallback string) string) map[string]any {
	mode, tenantID, nodeID := activeMode()
	confDir, _ := utils.NodeRuntimePath(utils.NodeFormOnline, nodeID)
	cred := creds.LoadCredential()
	gws, _, _ := utils.ResolveGateways()
	gw := ""
	if len(gws) > 0 {
		gw = gws[0]
	}

	st := r.Status()
	if st.Node != nodeID || st.Tenant != tenantID || (cred != nil && cred.UserID != st.Account) || (cred == nil && st.Account != "") {
		st = Status{}
	}
	if observe != nil && st.Node != "" {
		st.ObservedIP = observe(st.Node, confDir, st.ObservedIP)
	}
	email := ""
	loggedIn := false
	if cred != nil && cred.Token != "" {
		loggedIn = true
		email = cred.UserEmail
		if tenantID == "" {
			tenantID = cred.TenantID
		}
	}

	return map[string]any{
		"ok":                true,
		"started":           started,
		"gateway":           gw,
		"ws_connected":      st.Connected,
		"logged_in":         loggedIn,
		"email":             email,
		"mode":              mode,
		"tenant_id":         tenantID,
		"node_id":           nodeID,
		"conf_dir":          confDir,
		"heartbeat_ok":      st.HeartbeatOK,
		"last_heartbeat_at": st.LastHeartbeatAt,
		"observed_ip":       st.ObservedIP,
		"bundle_revision":   st.BundleRevision,
		"generation":        st.Generation,
		"last_error":        st.LastError,
		"gateway_error":     st.GatewayError,
		"config_error":      st.ConfigError,
	}
}

func CommandResult(args []string, run Execute) (any, error) {
	stdout, stderr, rc := run(args)
	res := map[string]any{
		"ok":        rc == 0,
		"exit_code": rc,
		"stdout":    stdout,
		"stderr":    stderr,
	}
	if rc != 0 {
		msg := strings.TrimSpace(stderr)
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		if msg == "" {
			msg = fmt.Sprintf("mynet exited %d", rc)
		}
		return res, fmt.Errorf("%s", msg)
	}
	return res, nil
}
