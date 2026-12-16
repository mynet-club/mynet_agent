package localapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/mynet-club/mynet_agent/shared/tipskb"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestMCPNetworkHealthAuditConcurrentMatrixAndFaultIsolation(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())

	// 预置一条离线 tips_kb，验证异常自动联动知识库命中。
	m := &tipskb.Manifest{
		Version:     "v20261216.1",
		GeneratedAt: "2026-12-16T00:00:00Z",
		Lang:        "zh-CN",
		Chunks: []tipskb.Chunk{
			{
				ID:    "tt-bbr-nodelay",
				Title: "案例三：BBR + TCP_NODELAY 应对跨网高丢包",
				Tags:  []string{"bbr", "congestion", "performance"},
				Body:  "高丢包链路启用 BBR 与 fq 队列。",
				Source: tipskb.Source{
					File:    "mynet_ctl/docs/knowledge-base/tcp-tunnel-experience.md",
					Section: "3. 案例三",
				},
			},
		},
	}
	if err := tipskb.Save(utils.LocalConfDir(), m); err != nil {
		t.Fatalf("save tipskb: %v", err)
	}

	s := NewServer(Config{})
	// 注入本机 node-status（含 3 个节点：1 个正常、1 个高丢包中继、1 个在线但 API/ping 全失败 + 1 个离线节点默认过滤）
	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			payload := map[string]any{
				"peers": []map[string]any{
					{"node_id": "101", "node_name": "gw-a", "virtual_ip": "10.10.0.1", "status": "online", "tunnel_role": "Direct"},
					{"node_id": "102", "node_name": "edge-b", "virtual_ip": "10.10.0.2", "status": "online", "tunnel_role": "InDirect"},
					{"node_id": "103", "node_name": "broken-c", "virtual_ip": "10.10.0.3", "status": "online"},
					{"node_id": "104", "node_name": "offline-d", "virtual_ip": "10.10.0.4", "status": "offline"},
				},
			}
			raw, _ := json.Marshal(payload)
			return map[string]any{"stdout": string(raw)}, nil
		}
		return map[string]any{}, nil
	}

	origPing := localPingProbeOverride
	defer func() { localPingProbeOverride = origPing }()
	localPingProbeOverride = func(_ context.Context, ip string, count int, _ time.Duration) pingProbeResult {
		switch ip {
		case "10.10.0.1":
			return pingProbeResult{TargetIP: ip, Sent: count, Received: count, LossPct: 0.0, MinMS: 8.1, AvgMS: 9.2, MaxMS: 10.5, JitterMS: 2.4}
		case "10.10.0.2":
			return pingProbeResult{TargetIP: ip, Sent: count, Received: count - 1, LossPct: 33.3, MinMS: 120.0, AvgMS: 185.0, MaxMS: 240.0, JitterMS: 120.0}
		default:
			return pingProbeResult{TargetIP: ip, Sent: count, Received: 0, LossPct: 100.0, MinMS: "N/A", AvgMS: "N/A", MaxMS: "N/A", JitterMS: "N/A"}
		}
	}

	origHTTP := remoteHealthHTTPDo
	defer func() { remoteHealthHTTPDo = origHTTP }()
	remoteHealthHTTPDo = func(req *http.Request, _ time.Duration) (*http.Response, error) {
		host := req.URL.Hostname()
		if host == "10.10.0.3" {
			return nil, context.DeadlineExceeded
		}
		body := `{"success":true,"data":{"version":"v0.5.0","gateway":{"connected":true}}}`
		if strings.HasSuffix(req.URL.Path, "/node-status") {
			body = `{"success":true,"data":{"status":"running","version":"v0.5.0"}}`
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     make(http.Header),
		}, nil
	}

	out, isErr := s.executeMCPTool("network_health_audit", map[string]any{
		"concurrency": 2,
		"ping_count":  3,
	})
	if isErr {
		t.Fatalf("network_health_audit failed: %+v", out)
	}
	res := out.(map[string]any)
	// 默认仅巡检在线节点（offline-d 被排除）
	if res["audited_count"] != 3 {
		t.Fatalf("expected 3 online nodes audited, got %v", res["audited_count"])
	}
	summary := res["summary"].(map[string]int)
	if summary["healthy"] != 1 || summary["degraded"] != 1 || summary["unreachable"] != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}

	// 验证失败节点延迟标 "N/A" 而不是伪造 0
	matrix := res["latency_matrix"].(map[string]any)
	rows := matrix["local_to_nodes"].([]map[string]any)
	foundBrokenNA := false
	for _, r := range rows {
		if r["node_id"] == "103" {
			if r["avg_ms"] != "N/A" || r["min_ms"] != "N/A" || r["loss_pct"] != 100.0 {
				t.Fatalf("expected N/A latency and 100%% loss for unreachable node, got %+v", r)
			}
			foundBrokenNA = true
		}
	}
	if !foundBrokenNA {
		t.Fatalf("broken node row missing from latency_matrix: %+v", rows)
	}

	// 验证异常联动知识库命中 tt-bbr-nodelay
	hits := res["matched_kb_articles"].([]kbMatchResult)
	if len(hits) == 0 || hits[0].ID != "tt-bbr-nodelay" {
		t.Fatalf("expected tt-bbr-nodelay matched in KB hits, got %+v", hits)
	}
}

func TestMCPNetworkHealthAuditPeerMatrixAndSSHTargetValidation(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	// 非法 ssh_targets 必须拒绝
	if _, isErr := s.executeMCPTool("network_health_audit", map[string]any{
		"ssh_targets": map[string]any{"gw-a": "root@bad host;id"},
	}); !isErr {
		t.Fatal("expected invalid ssh_targets to be rejected")
	}

	s.Ops = func(argv []string) (any, error) {
		if len(argv) > 0 && argv[0] == "node-status" {
			payload := map[string]any{
				"peers": []map[string]any{
					{"node_id": "201", "node_name": "gw-a", "virtual_ip": "10.20.0.1", "status": "online"},
					{"node_id": "202", "node_name": "gw-b", "virtual_ip": "10.20.0.2", "status": "online"},
				},
			}
			raw, _ := json.Marshal(payload)
			return map[string]any{"stdout": string(raw)}, nil
		}
		return map[string]any{}, nil
	}

	origPing := localPingProbeOverride
	defer func() { localPingProbeOverride = origPing }()
	localPingProbeOverride = func(_ context.Context, ip string, count int, _ time.Duration) pingProbeResult {
		return pingProbeResult{TargetIP: ip, Sent: count, Received: count, LossPct: 0.0, MinMS: 5.0, AvgMS: 6.0, MaxMS: 7.0, JitterMS: 2.0}
	}

	origHTTP := remoteHealthHTTPDo
	defer func() { remoteHealthHTTPDo = origHTTP }()
	remoteHealthHTTPDo = func(_ *http.Request, _ time.Duration) (*http.Response, error) {
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"success":true,"data":{"version":"v0.5.0"}}`)),
			Header:     make(http.Header),
		}, nil
	}

	origRemote := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = origRemote }()
	mcpRemoteExecOverride = func(_ context.Context, transport, target string, _ int, _, _, _ string) (string, error) {
		if transport != "ssh" || target != "root@192.168.100.2" {
			t.Fatalf("unexpected ssh probe: %s %s", transport, target)
		}
		return "===PEER:10.20.0.2===\n3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 11.2/12.5/14.0/1.1 ms\n", nil
	}

	out, isErr := s.executeMCPTool("network_health_audit", map[string]any{
		"node_names":          []any{"gw-a", "gw-b"},
		"include_peer_matrix": true,
		"ssh_targets":         map[string]any{"gw-a": "root@192.168.100.2"},
	})
	if isErr {
		t.Fatalf("peer matrix audit failed: %+v", out)
	}
	res := out.(map[string]any)
	matrix := res["latency_matrix"].(map[string]any)
	peerRows := matrix["peer_to_peer"].([]map[string]any)
	if len(peerRows) != 1 || peerRows[0]["from_node"] != "gw-a" || peerRows[0]["to_node"] != "gw-b" || peerRows[0]["avg_ms"] != 12.5 {
		t.Fatalf("unexpected peer_to_peer matrix: %+v", peerRows)
	}
}
