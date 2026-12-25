package localapi

import (
	"net/http"

	"github.com/mynet-club/mynet_agent/mynetd/nodes"
)

// Serialize context/key mutations with connect, including across browser tabs.
// Reads stay available while an operation is running.
func (s *Server) withConfigMutation(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			next(w, r)
			return
		}
		if !s.configMutation.TryLock() {
			w.Header().Set("Retry-After", "2")
			writeJSON(w, http.StatusConflict, map[string]any{"success": false, "code": "operation_in_progress", "message": "已有配置操作正在执行，请稍后刷新状态再试", "retryable": true})
			return
		}
		defer s.configMutation.Unlock()
		defer s.runtimeReads.invalidate()
		next(w, r)
	}
}

// TryRunExclusive 以 configMutation 执行 fn（进程内写面，如启动时的隧道恢复）。
//
// 与 HTTP 写面互斥：拿到锁则 fn 独占地写节点状态（此间 HTTP 写请求 409），
// 拿不到（有用户写在进行）则**跳过**并返回 false —— 启动恢复是尽力而为，
// 用户正在写的时候以用户为准，不阻塞、不排队。
func (s *Server) TryRunExclusive(fn func() error) bool {
	if !s.configMutation.TryLock() {
		return false
	}
	defer s.configMutation.Unlock()
	defer s.runtimeReads.invalidate()
	_ = fn()
	return true
}

// One connect request owns the sequence; every system operation stays in Ops.
// The response records completed steps and the failure stage, never key data.
func (s *Server) handleConfigConnect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, 405, map[string]any{"success": false, "message": "POST only"})
		return
	}
	writeConnectionResult(w, s.nodeOperations().Connect("", ""), true)
}

func (s *Server) nodeOperations() nodes.Operations {
	run := s.Ops
	if run == nil {
		run = defaultExecMynet
	}
	return nodes.Operations{Query: s.opsJSON, Execute: run, Want: markTunnelWantDriver}
}

func writeConnection(w http.ResponseWriter, out nodes.Outcome) {
	writeConnectionResult(w, out, false)
}
func writeConnectionResult(w http.ResponseWriter, out nodes.Outcome, allowRetry bool) {
	status := 502
	if out.Stage == "started" {
		status = 200
	} else if out.Invalid {
		status = 400
	}
	payload := map[string]any{"success": status == 200, "stage": out.Stage, "message": redactSecrets(out.Message), "steps": out.Steps, "retryable": allowRetry && status == 502}
	if out.Data != nil {
		payload["data"] = out.Data
	}
	if status != 200 && (out.Recovered || out.RecoveryError != "") {
		payload["recovered"] = out.Recovered
		if out.RecoveryError != "" {
			payload["recovery_error"] = redactSecrets(out.RecoveryError)
		}
	}
	if status == 502 && nodes.AuthExpired(out.Message) {
		status = 401
		payload["code"] = "need_login"
		payload["need_login"] = true
		payload["message"] = "登录已失效，请重新登录后重试"
	}
	writeJSON(w, status, payload)
}

func isContextMutation(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	switch argv[0] {
	case "service", "setup", "apply", "install", "uninstall", "update", "refresh-config", "refresh-routes", "refresh-address", "plugin":
		return true
	case "proxy":
		if len(argv) > 2 && argv[1] == "dns-hook" {
			if argv[2] == "status" || len(argv) >= 4 && (argv[2] == "ad-block" || argv[2] == "dns") && argv[3] == "status" {
				return false
			}
		}
		return len(argv) > 1 && argv[1] != "status"
	case "node":
		return len(argv) > 1 && argv[1] == "claim"
	case "config":
		if len(argv) < 2 {
			return false
		}
		switch argv[1] {
		case "form":
			return len(argv) > 2 && argv[2] != "--json"
		case "status", "identity", "runtime", "cloud", "plugins", "tenants", "parity":
			return false
		case "keys":
			return len(argv) > 2 && argv[2] != "show" && argv[2] != "status" && argv[2] != "--json"
		default:
			return true
		}
	}
	return false
}

func getOnly(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writeJSON(w, 405, map[string]any{"success": false, "message": "GET only"})
			return
		}
		next(w, r)
	}
}
