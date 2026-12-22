package localapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func networkFixture(t *testing.T, count int, delay time.Duration) *Server {
	t.Helper()
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})
	oldPing, oldHTTP := localPingProbeOverride, remoteHealthHTTPDo
	t.Cleanup(func() { s.Close(); localPingProbeOverride = oldPing; remoteHealthHTTPDo = oldHTTP })
	localPingProbeOverride = func(ctx context.Context, ip string, count int, d time.Duration) pingProbeResult {
		select {
		case <-ctx.Done():
			return naPingProbeResult(ip, "cancelled")
		case <-time.After(delay):
		}
		if strings.HasSuffix(ip, ".2") {
			return naPingProbeResult(ip, "未测到")
		}
		return pingProbeResult{Sent: count, Received: count, AvgMS: 12.0, LossPct: 0.0}
	}
	remoteHealthHTTPDo = func(*http.Request, time.Duration) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"success":true,"data":{}}`))}, nil
	}
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			rows := []netArgs{}
			for i := 1; i <= count; i++ {
				rows = append(rows, netArgs{"node_id": fmt.Sprint(i), "node_name": "NAS", "overlay": fmt.Sprintf("10.0.0.%d", i), "link": "Direct", "online": true})
			}
			b, _ := json.Marshal(netArgs{"peers": rows})
			return netArgs{"stdout": string(b)}, nil
		}
		return netArgs{}, nil
	}
	return s
}
func workflow(t *testing.T, s *Server, name string, args netArgs) netArgs {
	t.Helper()
	out, bad := networkExecutorForTest(s, name, args)
	if bad {
		t.Fatalf("%s failed: %v", name, out)
	}
	return out.(netArgs)
}
func waitAudit(t *testing.T, s *Server, args netArgs) netArgs {
	t.Helper()
	deadline := time.Now().Add(50 * time.Second)
	for time.Now().Before(deadline) {
		status := workflow(t, s, "get_task_status", args)
		if status["state"] != "running" && status["state"] != "cancelling" {
			return status
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("task timeout")
	return nil
}
func TestNetworkLongAudit(t *testing.T) {
	if testing.Short() {
		t.Skip("30s+ audit")
	}
	s := networkFixture(t, 20, 6100*time.Millisecond)
	start := workflow(t, s, "network_health_audit", netArgs{"background": true, "_owner": "a", "timeout_sec": 8})
	args := netArgs{"task_id": start["task_id"], "_owner": "a"}
	if workflow(t, s, "get_task_status", netArgs{"task_id": start["task_id"]})["state"] != "interrupted" {
		t.Fatal("wrong owner")
	}
	time.Sleep(7 * time.Second)
	if done := workflow(t, s, "get_task_status", args)["completed"].(int); done < 1 || done >= 20 {
		t.Fatal(done)
	}
	status := waitAudit(t, s, args)
	if status["state"] != "partial" || status["completed"] != 20 || status["elapsed_sec"].(int) < 30 {
		t.Fatal(status)
	}
	page := workflow(t, s, "get_task_result", args)
	if len(page["items"].([]any)) != 10 || page["next_offset"] != 10 {
		t.Fatal(page)
	}
	args["offset"] = 10
	last := workflow(t, s, "get_task_result", args)
	if last["count"] != 20 || last["next_offset"] != nil {
		t.Fatal(last)
	}
}
func TestNetworkTaskCancelRestart(t *testing.T) {
	s := networkFixture(t, 20, 5*time.Second)
	a := workflow(t, s, "network_health_audit", netArgs{"background": true})
	args := netArgs{"task_id": a["task_id"]}
	workflow(t, s, "cancel_task", args)
	if waitAudit(t, s, args)["state"] != "cancelled" {
		t.Fatal("not cancelled")
	}
	if workflow(t, NewServer(Config{}), "get_task_status", args)["state"] != "interrupted" {
		t.Fatal("phantom task")
	}
}
func TestNetworkDevicesAndHistory(t *testing.T) {
	s := networkFixture(t, 3, 0)
	if workflow(t, s, "get_network_topology", nil)["count"] != 3 {
		t.Fatal("missing devices")
	}
	if workflow(t, s, "diagnose_connection", netArgs{"destination_name": "NAS"})["needs_input"] != true {
		t.Fatal("ambiguous name")
	}
	if workflow(t, s, "diagnose_connection", netArgs{"source_id": "1", "destination_id": "2"})["state"] != "partial" {
		t.Fatal("invented path")
	}
	if workflow(t, s, "diagnose_connection", netArgs{"destination_id": "1"})["state"] != "measured" {
		t.Fatal("local path")
	}
	for i := 0; i < 3; i++ {
		workflow(t, s, "network_health_audit", netArgs{})
	}
	h := workflow(t, s, "get_network_history", netArgs{"node_id": "1"})
	if h["count"] != 3 || h["comparison"].(netArgs)["prior_samples"] != 2 {
		t.Fatal(h)
	}
	raw, _ := os.ReadFile(historyFile())
	if strings.Contains(string(raw), "NAS") || strings.Contains(string(raw), "10.0.") {
		t.Fatal("identifiers in history")
	}
	workflow(t, s, "clear_network_history", netArgs{"confirm": true})
	if workflow(t, s, "get_network_history", nil)["count"] != 0 {
		t.Fatal("not cleared")
	}
}
func TestNetworkUpgradeIdentity(t *testing.T) {
	for _, scenario := range []string{"ok", "current", "key_changed", "node_changed", "storage_changed", "lost", "rollback", "unsupported", "openwrt"} {
		t.Run(scenario, func(t *testing.T) {
			t.Setenv("MYNET_HOME", t.TempDir())
			s := NewServer(Config{})
			old := mcpRemoteExecOverride
			defer func() { mcpRemoteExecOverride = old }()
			p := upgradeProof{Node: "17", Storage: strings.Repeat("a", 64), Public: strings.Repeat("b", 64), Version: "1.0.0", Channel: "stable", Platform: "linux/amd64", Healthy: true, Target: "1.0.1", Plan: strings.Repeat("c", 64)}
			writes := 0
			mcpRemoteExecOverride = func(_ context.Context, transport, target string, _ int, _, stdin, script string) (string, error) {
				if target != "root@192.168.0.2" || stdin != "" || !strings.HasPrefix(script, guardPlatformCheck+"mynet update --guarded ") {
					t.Fatalf("unexpected action %s", script)
				}
				if scenario == "openwrt" {
					return "MYNET_OPENWRT\n", nil
				}
				if scenario == "unsupported" {
					return "", fmt.Errorf("unsupported")
				}
				if scenario == "current" {
					p.Target = p.Version
				}
				if strings.Contains(script, " apply ") {
					writes++
					if scenario == "lost" {
						return "", fmt.Errorf("lost")
					}
				}
				if strings.Contains(script, " rollback ") {
					writes++
					p.Version = "1.0.0"
					p.Pending = false
				}
				raw, _ := json.Marshal(p)
				return string(raw), nil
			}
			preview, bad := networkExecutorForTest(s, "remote_upgrade", netArgs{"target": "root@192.168.0.2"})
			if writes != 0 || bad != (scenario == "unsupported" || scenario == "openwrt") {
				t.Fatal(preview)
			}
			if bad {
				if scenario == "openwrt" && !strings.Contains(fmt.Sprint(preview), "OpenWrt") {
					t.Fatal(preview)
				}
				return
			}
			if scenario == "current" {
				if preview.(netArgs)["state"] != "current" {
					t.Fatal(preview)
				}
				return
			}
			a := netArgs{"operation_id": preview.(netArgs)["operation_id"], "confirm": true}
			receipt := workflow(t, s, "remote_upgrade", a)
			if receipt["completed"] != false || writes != 1 {
				t.Fatal(receipt)
			}
			if _, bad := networkExecutorForTest(s, "remote_upgrade", a); !bad || writes != 1 {
				t.Fatal("replayed")
			}
			p.Version = p.Target
			switch scenario {
			case "key_changed":
				p.Public = strings.Repeat("d", 64)
			case "storage_changed":
				p.Storage = strings.Repeat("d", 64)
			case "node_changed":
				p.Node = "18"
			}
			report, failed := networkExecutorForTest(s, "verify_operation", a)
			if failed != strings.HasSuffix(scenario, "changed") || !failed && report.(netArgs)["state"] != "verified" {
				t.Fatal(report)
			}
			if scenario == "rollback" {
				p.Rollback = true
				p.Pending = true
				p.Target = "1.0.0"
				a["confirm"] = false
				workflow(t, s, "rollback_operation", a)
				a["confirm"] = true
				workflow(t, s, "rollback_operation", a)
				if workflow(t, s, "verify_operation", a)["state"] != "restored" || writes != 2 {
					t.Fatal("rollback")
				}
			}
		})
	}
}
func TestNetworkTuningRecovery(t *testing.T) {
	s := networkFixture(t, 1, 0)
	dir := t.TempDir()
	p := &pmtuSnapshot{setting: filepath.Join(dir, "setting"), config: filepath.Join(dir, "conf")}
	os.WriteFile(p.setting, []byte("2"), 0600)
	os.WriteFile(p.config, []byte("before"), 0600)
	preview, bad := s.previewTuning(netArgs{"peer_node_id": "1"}, p)
	if bad {
		t.Fatal(preview)
	}
	args := netArgs{"operation_id": preview.(netArgs)["operation_id"], "action": "enable_pmtu_probing", "confirm": true}
	if workflow(t, s, "apply_network_tuning", args)["effect"] != "no_improvement" {
		t.Fatal("false improvement")
	}
	args["confirm"] = false
	workflow(t, s, "rollback_operation", args)
	args["confirm"] = true
	os.WriteFile(p.config, []byte("changed"), 0600)
	if _, bad := networkExecutorForTest(s, "rollback_operation", args); !bad {
		t.Fatal("conflict ignored")
	}
	os.WriteFile(p.config, []byte(probeEnabled), 0600)
	workflow(t, s, "rollback_operation", args)
	if !p.verify(true) {
		t.Fatal("not restored")
	}
}

func TestNetworkMonitorOptInAndRetention(t *testing.T) {
	s := networkFixture(t, 2, 0)
	n := &s.network
	s.monitorTick(time.Now())
	if len(n.tasks) > 0 {
		t.Fatal("enabled by default")
	}
	policy := netArgs{"enabled": true, "interval_minutes": 15, "quiet_start": 0, "quiet_end": 0}
	workflow(t, s, "manage_network_monitor", policy)
	if n.history.Policy.Enabled {
		t.Fatal("preview changed policy")
	}
	policy["confirm"] = true
	workflow(t, s, "manage_network_monitor", policy)
	s.monitorTick(time.Now().Add(time.Hour))
	n.workers.Wait()
	if len(n.history.Records) != 1 || n.history.Records[0].Notice == "" {
		t.Fatal(n.history.Records)
	}
	s.monitorTick(time.Now().Add(2 * time.Hour))
	n.workers.Wait()
	if len(n.history.Records) != 2 || n.history.Records[1].Notice != "" {
		t.Fatal("duplicate alert")
	}
	restarted := NewServer(Config{})
	if !workflow(t, restarted, "get_network_history", nil)["policy"].(monitorPolicy).Enabled {
		t.Fatal("policy not persisted")
	}
	policy["enabled"] = false
	workflow(t, s, "manage_network_monitor", policy)
	s.monitorTick(time.Now().Add(4 * time.Hour))
	n.workers.Wait()
	if len(n.history.Records) != 2 {
		t.Fatal("pause failed")
	}
	quiet := monitorPolicy{Start: 22, End: 6}
	if !quiet.quiet(23) || !quiet.quiet(2) || quiet.quiet(6) {
		t.Fatal("quiet window")
	}
	n.history.Records[0].At = time.Now().Add(-31 * 24 * time.Hour)
	n.load()
	if len(n.history.Records) != 1 {
		t.Fatal("retention")
	}
}
func TestNetworkDirectedEvidence(t *testing.T) {
	s := networkFixture(t, 2, 0)
	if normalizeTunnelRole("InDirect") != "unknown" {
		t.Fatal("relay misreported")
	}
	s.network.tasks = map[string]*auditTask{"sample": {end: time.Now(), sections: map[string][]any{"matrix": {netArgs{"from_id": "1", "to_id": "2", "loss_pct": 0.0}}}}}
	data := workflow(t, s, "diagnose_connection", netArgs{"source_id": "1", "destination_id": "2", "task_id": "sample"})
	if data["state"] != "measured" || data["reverse"] != "未测" {
		t.Fatal(data)
	}
	s.network.tasks = nil
}

// Exercise the original typed network executor beneath AS04. HTTP approval is tested separately.
func networkExecutorForTest(s *Server, name string, args netArgs) (any, bool) {
	if name == "apply_network_tuning" {
		return s.mcpApplyNetworkTuning(args)
	}
	if !networkTool(name) {
		return s.executeMCPTool(name, args)
	}
	return s.networkCall(name, args)
}
