package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHeartbeatBodiesIncludesShareStatusAndExcludesFromSign(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("MYNET_HOME", tmp)
	confDir := filepath.Join(tmp, "conf", "local")
	if err := os.MkdirAll(confDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(confDir, "share.json"), []byte(`{
		"enabled": true,
		"allow_friends": true,
		"path": "/tmp/MyNetShare",
		"share_name": "MyNetShare",
		"running": true
	}`), 0o600); err != nil {
		t.Fatal(err)
	}

	metricsJSON := `{
		"hostname": "n181",
		"system": {"cpu_percent": 10.0, "mem_used_mb": 256, "mem_total_mb": 1024, "disk_used_percent": 20.0, "uptime_sec": 1200},
		"vpn": [{"driver": "gnb", "up": true, "interface": "gnb_tun_181", "peers": 2, "peers_up": 2, "addrs": ["10.182.236.181"], "rx_bytes": 50, "tx_bytes": 60}]
	}`

	sendBody, signBody, err := heartbeatBodies("4997342800601732", metricsJSON)
	if err != nil {
		t.Fatalf("heartbeatBodies failed: %v", err)
	}
	if strings.Contains(string(signBody), "node_monitor") || strings.Contains(string(signBody), "share_running") {
		t.Fatalf("signBody must not include node_monitor: %s", signBody)
	}

	var parsed map[string]any
	if err := json.Unmarshal(sendBody, &parsed); err != nil {
		t.Fatalf("unmarshal sendBody: %v", err)
	}
	nm := parsed["node_monitor"].(map[string]any)
	ns := nm["node_self"].(map[string]any)
	if ns["share_running"] != true {
		t.Fatalf("expected share_running=true, got %v", ns["share_running"])
	}
	if ns["share_allow_friends"] != true {
		t.Fatalf("expected share_allow_friends=true, got %v", ns["share_allow_friends"])
	}
	if ns["share_name"] != "MyNetShare" {
		t.Fatalf("expected share_name=MyNetShare, got %v", ns["share_name"])
	}

	// Verify explicit false values when running=false and allow_friends=false
	if err := os.WriteFile(filepath.Join(confDir, "share.json"), []byte(`{
		"enabled": false,
		"allow_friends": false,
		"path": "/tmp/MyNetShare",
		"running": false
	}`), 0o600); err != nil {
		t.Fatal(err)
	}
	sendOff, _, err := heartbeatBodies("4997342800601732", metricsJSON)
	if err != nil {
		t.Fatal(err)
	}
	var parsedOff map[string]any
	if err := json.Unmarshal(sendOff, &parsedOff); err != nil {
		t.Fatal(err)
	}
	nsOff := parsedOff["node_monitor"].(map[string]any)["node_self"].(map[string]any)
	if v, ok := nsOff["share_running"]; !ok || v != false {
		t.Fatalf("expected explicit share_running=false, got ok=%v val=%v", ok, v)
	}
	if v, ok := nsOff["share_allow_friends"]; !ok || v != false {
		t.Fatalf("expected explicit share_allow_friends=false, got ok=%v val=%v", ok, v)
	}
	if nsOff["share_name"] != "MyNetShare" {
		t.Fatalf("expected default share_name=MyNetShare, got %v", nsOff["share_name"])
	}
}
