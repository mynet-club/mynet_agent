package localapi

import (
	"net/http"

	"github.com/mynet-club/mynet_agent/mynetd/nodes"
)

// registerNodeNameRoutes
//
//	GET  /api/v1/peers/names         本机缓存的 id→名称（不访问网络）
//	POST /api/v1/peers/names/refresh 拉云端并更新缓存
func (s *Server) registerNodeNameRoutes() {
	s.mux.HandleFunc("/api/v1/peers/names", getOnly(s.handleNodeNames))
	s.mux.HandleFunc("/api/v1/peers/names/refresh", s.withConfigMutation(s.handleNodeNamesRefresh))
}

// handleNodeNames 读取缓存；需要时**自动补齐**（缺 id / 过期），不要求用户点刷新。
//
//	?ids=1,2,3  当前页面关心的节点；缺名即触发一次自动拉取
func (s *Server) handleNodeNames(w http.ResponseWriter, r *http.Request) {
	names := nodes.Names(r.URL.Query().Get("ids"), s.opsJSON)
	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    map[string]any{"names": names},
	})
}

func (s *Server) handleNodeNamesRefresh(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"success": false, "message": "POST only"})
		return
	}
	names, err := nodes.RefreshNames(s.opsJSON)
	if err != nil {
		status := http.StatusBadGateway
		if nodes.AuthExpired(err.Error()) {
			status = http.StatusUnauthorized
		}
		writeJSON(w, status, map[string]any{"success": false, "message": err.Error(), "need_login": status == http.StatusUnauthorized})
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"success": true,
		"data":    map[string]any{"names": names},
	})
}
