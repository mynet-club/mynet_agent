package localapi

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"

	"github.com/mynet-club/mynet_agent/shared/utils"
)

func (s *Server) handleLANDiscovery(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	var body struct {
		NodeID  string `json:"node_id"`
		Enabled *bool  `json:"enabled"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&body) != nil || body.Enabled == nil || body.NodeID == "" {
		writeJSON(w, 400, map[string]any{"success": false, "message": "请指定节点和局域网优先开关"})
		return
	}
	current := utils.PinMode()
	form, id := utils.ActiveNodeInfo()
	dir, err := utils.NodeRuntimePath(form, id)
	if err != nil || id != body.NodeID || !current() {
		writeJSON(w, 409, map[string]any{"success": false, "message": "当前节点已变化，请刷新"})
		return
	}
	path := filepath.Join(dir, "lan.disabled")
	if *body.Enabled {
		err = os.Remove(path)
		if os.IsNotExist(err) {
			err = nil
		}
	} else {
		var f *os.File
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			err = f.Close()
		} else if os.IsExist(err) {
			err = nil
		}
	}
	if err != nil {
		writeJSON(w, 500, map[string]any{"success": false, "message": "保存局域网设置失败"})
		return
	}
	writeJSON(w, 200, map[string]any{"success": true, "data": map[string]any{"enabled": *body.Enabled}})
}
