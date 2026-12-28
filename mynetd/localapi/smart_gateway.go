package localapi

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

func (s *Server) handleSmartGateway(w http.ResponseWriter, r *http.Request) {
	op := strings.TrimPrefix(r.URL.Path, "/api/v1/smart-gateway/")
	reject := func(code int, msg string) { writeJSON(w, code, map[string]any{"success": false, "message": msg}) }
	method := "POST"
	switch op {
	case "state", "devices":
		method = "GET"
	case "plan", "trial", "confirm", "revert", "explain", "dns/check":
	default:
		reject(404, "未知的网关操作")
		return
	}
	if r.Method != method {
		reject(405, method+" only")
		return
	}
	payload := []byte("{}")
	if method == "POST" {
		var err error
		payload, err = io.ReadAll(http.MaxBytesReader(w, r.Body, 256<<10))
		if err != nil || !json.Valid(payload) {
			reject(400, "网关配置格式无效")
			return
		}
	}
	data, err := s.opsJSONStdin([]string{"proxy", "gateway", op}, string(payload))
	if err != nil {
		reject(409, err.Error())
		return
	}
	if msg, _ := data["failure"].(string); msg != "" {
		code := 409
		if data["code"] == "INVALID" {
			code = 400
		}
		reject(code, msg)
		return
	}
	if s.OnGatewayDNSChanged != nil && (op == "trial" || op == "confirm" || op == "revert") {
		s.OnGatewayDNSChanged()
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]any{"success": true, "data": data})
}
