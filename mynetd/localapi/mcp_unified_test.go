package localapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestUnifiedResultBudget(t *testing.T) {
	for _, size := range []int{3999, 4000, 4001, 64000} {
		raw, _ := json.Marshal(netArgs{"content": strings.Repeat("节点", size/6) + "x", "operation_id": "op", "success": false, "error": "失败"})
		text := truncateMCPText(string(raw), 4000)
		var data netArgs
		if len(text) > 4000 || !utf8.ValidString(text) || json.Unmarshal([]byte(text), &data) != nil || data["operation_id"] != "op" || data["success"] != false || data["error"] != "失败" || data["details_truncated"] != true {
			t.Fatal(size, len(text), data["error"])
		}
	}
}

func TestUnifiedCancelProgressAndTerminal(t *testing.T) {
	n := networkService{tasks: map[string]*auditTask{"a": {id: "a", owner: "o", state: "running", stage: "nodes", total: 4, scope: []string{"all"}}}}
	first, ok := n.taskStateVersion("a", "o")
	if !ok {
		t.Fatal("missing task")
	}
	task := n.tasks["a"]
	task.done = 4
	task.stage = "matrix"
	if v, _ := n.taskStateVersion("a", "o"); v != first {
		t.Fatal("progress invalidated consent")
	}
	if _, ok := n.taskStateVersion("a", "other"); ok {
		t.Fatal("wrong owner")
	}
	task.end = time.Now()
	task.state = "completed"
	if v, _ := n.taskStateVersion("a", "o"); v == first {
		t.Fatal("accepted terminal state")
	}
}

func TestUnifiedAuditSlotsAndDisconnect(t *testing.T) {
	s := networkFixture(t, 1, 10*time.Second)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	finished := make(chan bool, 1)
	go func() { _, bad := s.executeMCPReadContext(ctx, "network_health_audit", netArgs{}); finished <- bad }()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s.network.mu.Lock()
		active := len(s.network.syncRuns)
		s.network.mu.Unlock()
		if active == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("sync slot not reserved")
		}
		time.Sleep(time.Millisecond)
	}
	task, bad := s.startAudit(netArgs{})
	if bad {
		t.Fatal(task)
	}
	if _, bad := s.startAudit(netArgs{}); !bad {
		t.Fatal("async exceeded shared budget")
	}
	if _, bad := s.mcpNetworkHealthAudit(netArgs{}); !bad {
		t.Fatal("sync exceeded shared budget")
	}
	cancel()
	select {
	case bad := <-finished:
		if !bad {
			t.Fatal("disconnected sync request reported success")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("disconnect did not stop sync work")
	}
	id := task.(netArgs)["task_id"]
	status, _ := s.auditTaskCall("get_task_status", netArgs{"task_id": id})
	if status.(netArgs)["state"] != "running" {
		t.Fatal(status)
	}
	s.auditTaskCall("cancel_task", netArgs{"task_id": id})
}

func TestUnifiedTrustedCancellation(t *testing.T) {
	s := networkFixture(t, 1, 10*time.Second)
	s.SetAssistantToken("strong-local-token-as04-0123456789")
	task, bad, _ := previewMCPViaHTTP(t, s, "network_health_audit", netArgs{"background": true}, nil)
	if bad {
		t.Fatal("audit launch failed")
	}
	id := strArg(task, "task_id")
	if id == "" {
		t.Fatal("no id")
	}
	payload := netArgs{"name": "network.task.cancel", "arguments": netArgs{"task_id": id}}
	path := "/api/v1/assistant/operations/preview"
	wrong := postTrustedJSON(t, s.mux, path, "", payload, map[string]string{"User-Agent": "other"})
	if decodeJSONMap(t, wrong.Body.Bytes())["preview"].(netArgs)["operation_id"] != nil {
		t.Fatal("foreign preview")
	}
	rec := postTrustedJSON(t, s.mux, path, "", payload, nil)
	preview := decodeJSONMap(t, rec.Body.Bytes())["preview"].(netArgs)
	if preview["target_identity"] != "network:task="+id {
		t.Fatal("target mismatch")
	}
	s.network.mu.Lock()
	s.network.tasks[id].done++
	s.network.mu.Unlock()
	result, code, reason := confirmAndExecutePreview(t, s, preview, networkID())
	if code != 200 || result["verified"] != true {
		t.Fatalf("cancel failed %d %s %v", code, reason, result["state"])
	}
	if waitAudit(t, s, netArgs{"task_id": id, "_owner": "|"})["state"] != "cancelled" {
		t.Fatal("no terminal receipt")
	}
}
