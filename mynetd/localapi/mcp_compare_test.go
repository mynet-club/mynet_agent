package localapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Optional isolated stdio/GUI integration fixture. Only the injected test server runs probes.
func TestNetworkClientParity(t *testing.T) {
	s := networkFixture(t, 20, 0)
	server := httptest.NewServer(s.mux)
	defer server.Close()
	old := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = old }()
	evidence := upgradeProof{Node: "17", Public: strings.Repeat("a", 64), Storage: strings.Repeat("b", 64), Plan: strings.Repeat("c", 64), Platform: "linux/amd64", Healthy: true, Version: "1.0.0", Target: "1.0.1", Channel: "stable"}
	mcpRemoteExecOverride = func(_ context.Context, _, target string, _ int, _, _, script string) (string, error) {
		if target != "root@192.168.0.2" || !strings.HasPrefix(script, guardPlatformCheck+"mynet update --guarded ") {
			t.Fatal("unexpected test target")
		}
		if strings.Contains(script, "inspect") {
			evidence.Version = evidence.Target
		}
		raw, _ := json.Marshal(evidence)
		return string(raw), nil
	}
	records := map[string]netArgs{}
	rpc := func(label, name string, args netArgs) netArgs {
		request := netArgs{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": netArgs{"name": name, "arguments": args}}
		if name == "" {
			request["method"] = "tools/list"
			delete(request, "params")
		}
		rec := postMCP(t, s.mux, "127.0.0.1", request)
		var body netArgs
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		records[label] = body
		result := body["result"].(netArgs)
		if result["isError"] == true {
			t.Fatal(label, result)
		}
		if name == "" {
			return result
		}
		return result["structuredContent"].(netArgs)
	}
	tools := rpc("list", "", nil)
	if len(tools["tools"].([]any)) != len(mcpToolDefinitions()) {
		t.Fatal("tool registry drift")
	}
	rpc("topology", "get_network_topology", netArgs{"limit": 10})
	rpc("connection", "diagnose_connection", netArgs{"destination_id": "1"})
	rpc("history", "get_network_history", nil)
	rpc("question", "remote_upgrade", netArgs{})
	preview := rpc("preview", "remote_upgrade", netArgs{"target": "root@192.168.0.2"})
	queued, statusCode, code := confirmAndExecutePreview(t, s, preview, "")
	if statusCode != 200 || queued["success"] != true {
		t.Fatal(code, queued)
	}
	records["queued"] = netArgs{"result": netArgs{"structuredContent": queued["result"]}}
	rpc("verified", "verify_operation", netArgs{"operation_id": preview["network_operation_id"]})
	task := rpc("start", "network_health_audit", netArgs{"background": true})
	args := netArgs{"task_id": task["task_id"], "_owner": "|"}
	waitAudit(t, s, args)
	status := rpc("status", "get_task_status", args)
	rpc("page", "get_task_result", args)
	for _, section := range []string{"anomalies", "matrix", "kb", "local"} {
		args["section"] = section
		rpc(section, "get_task_result", args)
	}
	if status["completed"] != float64(20) {
		t.Fatal(status)
	}
	if cli := os.Getenv("MYNET_PARITY_CLI"); cli != "" {
		cmd := exec.Command(cli, "mcp", "serve", "--stdio", "--endpoint", server.URL+"/mcp")
		cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"network_health_audit","arguments":{}}}
`)
		out, e := cmd.Output()
		if e != nil {
			t.Fatal(e)
		}
		decoder := json.NewDecoder(bytes.NewReader(out))
		var list, report netArgs
		if decoder.Decode(&list) != nil || decoder.Decode(&report) != nil {
			t.Fatal("invalid stdio result")
		}
		if len(list["result"].(netArgs)["tools"].([]any)) != len(tools["tools"].([]any)) {
			t.Fatal("stdio tool mismatch")
		}
		got := report["result"].(netArgs)["structuredContent"].(netArgs)
		a, _ := json.Marshal(got["summary"])
		b, _ := json.Marshal(status["report"].(netArgs)["summary"])
		if !bytes.Equal(a, b) {
			t.Fatal("summary mismatch")
		}
		t.Log("stdio and BYO RPC summary", string(a))
	}
	if file := os.Getenv("MYNET_PARITY_FIXTURE"); file != "" {
		raw, err := json.Marshal(records)
		if err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
}
