package localapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func TestAccelerationEvidenceReadOnly(t *testing.T) {
	for _, tt := range []struct {
		name, path, payload, want string
		failed                    bool
	}{
		{"get_smart_gateway_state", "/api/v1/smart-gateway/state", `{"intent":{"groups":[{"group_id":"a"}],"assignments":[{"group_id":"a","device_id":"private-marker"}]},"dns_status":{"health":[{"endpoint":"private-marker","state":"healthy"}]}}`, `"assigned":1`, false},
		{"get_exit_health", "/api/v1/plugin/proxy?runtime=1", `{"exit_runtime":{"summary":{"entries":[{"node_id":"42","reachable":true,"recovering":true,"target":"private-marker"}]}}}`, `"recovering":true`, false},
		{"get_exit_health", "/api/v1/plugin/proxy?runtime=1", `{"exit_runtime":{"summary":{"entries":[{"reachable":false,"recovering":true}]}}}`, `"reachable":false`, false},
		{"get_exit_health", "/api/v1/plugin/proxy?runtime=1", `{}`, "unknown", true},
		{"get_acceleration_devices", "/api/v1/acceleration/devices", `{"devices":[{"access_source":"friend","owner_name":"private-marker","selectable":false}]}`, `"selectable":false`, false},
		{"get_acceleration_devices", "/api/v1/acceleration/devices", `{"success":false,"message":"private-marker"}`, "unknown", true},
	} {
		s := &Server{mux: http.NewServeMux()}
		s.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.URL.RequestURI() != tt.path {
				t.Fatal(r.URL)
			}
			_, _ = w.Write([]byte(tt.payload))
		})
		got, failed := s.executeMCPTool(tt.name, nil)
		b, _ := json.Marshal(got)
		text := string(b)
		if failed != tt.failed || !strings.Contains(text, tt.want) || strings.Contains(text, "private-marker") || strings.Contains(text, `"reachable":false`) && strings.Contains(text, "recovering") {
			t.Errorf("%s: %s", tt.name, text)
		}
	}
}
