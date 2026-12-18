package localapi

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/shared/tipskb"
	"github.com/mynet-club/mynet_agent/shared/utils"
)

func TestMCPDiagnoseNetworkTuningDetectsBBRGROMSSAndLinksKB(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	// 预置一条本机 tips_kb 缓存，验证诊断时能自动联动检索命中。
	m := &tipskb.Manifest{
		Version:     "2026.12.15",
		GeneratedAt: "2026-12-15T00:00:00Z",
		Lang:        "zh-CN",
		Chunks: []tipskb.Chunk{
			{
				ID:    "tcp-gro-pmtu-bbr",
				Title: "TCP 隧道 GRO 校验和与 PMTU/BBR 调优",
				Tags:  []string{"gro", "pmtu", "mss", "bbr"},
				Body:  "OpenWrt 路由器转发进 gnb_tun 时关闭 eth0 GRO，并给 mynet zone 开启 mtu_fix 与 BBR。",
				Source: tipskb.Source{
					File:    "tcp-tunnel-experience.md",
					Section: "案例一与案例二",
				},
			},
		},
	}
	if err := tipskb.Save(utils.LocalConfDir(), m); err != nil {
		t.Fatalf("save tipskb: %v", err)
	}

	origRemote := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = origRemote }()
	mcpRemoteExecOverride = func(_ context.Context, transport, target string, port int, _, _, _ string) (string, error) {
		if transport != "ssh" || target != "root@192.168.100.2" || port != 22 {
			t.Fatalf("unexpected remote args: %s %s %d", transport, target, port)
		}
		return strings.Join([]string{
			"os=Linux",
			"arch=x86_64",
			"distro=openwrt",
			"mynetd_running=true",
			"gnb_running=true",
			"tunnel_iface=gnb_tun",
			"tunnel_mtu=1400",
			"tcp_cc=cubic",
			"tcp_cc_avail=cubic reno bbr",
			"default_qdisc=fq_codel",
			"ip_forward=1",
			"tcp_mtu_probing=0",
			"phys_iface=eth0",
			"phys_gro=on",
			"openwrt_mynet_mtu_fix=0",
			"mss_clamp=absent",
			"peer_route=10.182.236.180 dev gnb_tun cache expires 300sec mtu 1400",
			"ping_50=ok",
			"ping_288=ok",
			"ping_290=ok",
			"ping_1372=fail",
		}, "\n"), nil
	}

	s := NewServer(Config{})
	out, isErr := s.executeMCPTool("diagnose_network_tuning", map[string]any{
		"target":  "root@192.168.100.2",
		"peer_ip": "10.182.236.180",
		"symptom": "slow_one_way",
	})
	if isErr {
		t.Fatalf("diagnose_network_tuning returned error: %+v", out)
	}
	res := out.(map[string]any)
	if res["scope"] != "remote" {
		t.Fatalf("expected scope=remote, got %v", res["scope"])
	}
	if res["overall_status"] != "warning" {
		t.Fatalf("expected overall_status=warning, got %v", res["overall_status"])
	}

	findings := res["findings"].([]kbDiagnosticFinding)
	codes := map[string]bool{}
	for _, f := range findings {
		codes[f.Code] = true
	}
	for _, want := range []string{"bbr_disabled", "gro_enabled_on_tunnel_router", "missing_mss_clamp", "pmtu_cache_detected", "large_packet_mtu_drop"} {
		if !codes[want] {
			t.Fatalf("expected finding %q, got %+v", want, codes)
		}
	}

	hits := res["matched_kb_articles"].([]kbMatchResult)
	if len(hits) == 0 || hits[0].ID != "tcp-gro-pmtu-bbr" {
		t.Fatalf("expected matched tipskb article, got %+v", hits)
	}
}

func TestMCPDiagnoseDetectsZipParityDrop(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	origLocal := localDiagExecOverride
	defer func() { localDiagExecOverride = origLocal }()
	localDiagExecOverride = func(_ context.Context, _ string) (string, error) {
		return strings.Join([]string{
			"os=Darwin",
			"mynetd_running=true",
			"gnb_running=true",
			"tunnel_iface=utun4",
			"tunnel_mtu=1400",
			"node_zip=unset",
			"peer_route=interface: utun4",
			"ping_50=ok",
			"ping_288=ok",
			"ping_290=fail",
			"ping_1372=fail",
		}, "\n"), nil
	}

	s := NewServer(Config{})
	out, isErr := s.executeMCPTool("diagnose_network_tuning", map[string]any{
		"scope":   "local",
		"peer_ip": "10.182.236.180",
	})
	if isErr {
		t.Fatalf("unexpected error: %+v", out)
	}
	res := out.(map[string]any)
	if res["overall_status"] != "critical" {
		t.Fatalf("expected critical for zip parity mismatch, got %v", res["overall_status"])
	}
	findings := res["findings"].([]kbDiagnosticFinding)
	foundZip := false
	for _, f := range findings {
		if f.Code == "zip_parity_mismatch" {
			foundZip = true
		}
	}
	if !foundZip {
		t.Fatalf("expected zip_parity_mismatch finding, got %+v", findings)
	}
}

func TestMCPApplyNetworkTuningWhitelistPreflightAndConfirm(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	// 1) 非白名单动作必须拒绝
	if _, isErr := s.executeMCPTool("apply_network_tuning", map[string]any{"action": "rm -rf /", "confirm": true}); !isErr {
		t.Fatal("expected unsupported action to be rejected")
	}

	// 2) disable_gro 非法网卡名必须拒绝
	if _, isErr := s.executeMCPTool("apply_network_tuning", map[string]any{"action": "disable_gro", "iface": "eth0;id", "confirm": true}); !isErr {
		t.Fatal("expected shell-injection iface to be rejected")
	}

	// 3) confirm=false 仅返回预检方案，不执行任何命令
	executed := false
	origRemote := mcpRemoteExecOverride
	defer func() { mcpRemoteExecOverride = origRemote }()
	mcpRemoteExecOverride = func(_ context.Context, _, _ string, _ int, _, _, script string) (string, error) {
		executed = true
		if !strings.Contains(script, "tcp_congestion_control=bbr") {
			t.Fatalf("unexpected bbr script: %s", script)
		}
		return "backup_path=/var/lib/mynet/tuning-backups/20261215\nverify_detail=tcp_congestion_control=bbr\nverify=ok\n", nil
	}

	dryOut, dryErr := s.executeMCPTool("apply_network_tuning", map[string]any{
		"action": "enable_bbr",
		"target": "root@192.168.100.2",
	})
	if dryErr || executed {
		t.Fatalf("dry-run should not execute: err=%v executed=%v out=%+v", dryErr, executed, dryOut)
	}
	dryMap := dryOut.(map[string]any)
	if dryMap["dry_run"] != true || dryMap["preflight_ok"] != true {
		t.Fatalf("unexpected dry_run payload: %+v", dryMap)
	}

	// 4) confirm=true 执行并验证
	runOut, runErr := approvedTool(t, s, "apply_network_tuning", map[string]any{
		"action":  "enable_bbr",
		"target":  "root@192.168.100.2",
		"confirm": true,
	})
	if runErr || !executed {
		t.Fatalf("confirm=true failed: err=%v executed=%v out=%+v", runErr, executed, runOut)
	}
	runMap := runOut.(map[string]any)
	if runMap["success"] != true || runMap["verified"] != true {
		t.Fatalf("expected verified=true, got %+v", runMap)
	}
}

func TestMCPContributeKBCaseRedactsPersistsAndIsSearchable(t *testing.T) {
	t.Setenv("MYNET_HOME", t.TempDir())
	s := NewServer(Config{})

	args := map[string]any{
		"title":               "OpenWrt 网关关闭 virtio GRO 解决单向慢速",
		"symptom":             "192.168.100.240 经 root@192.168.100.2 访问 10.182.236.181 单向仅 74KB/s，Bearer secret-token-12345",
		"root_cause":          "virtio eth0 GRO 合并大包进入 gnb_tun 导致 TCP checksum incorrect",
		"solution":            "对 eth0 执行 disable_gro 关闭 GRO 卸载并持久化",
		"tuning_applied":      []any{"disable_gro(eth0)"},
		"verification_result": "20MB 传输从 282s 降至 2.08s（约 10MB/s）",
		"tags":                []any{"GRO", "OpenWrt", "GNB"},
	}

	// 1) 预览模式不落盘，且脱敏 IP/SSH/Token
	previewOut, previewErr := s.executeMCPTool("contribute_kb_case", args)
	if previewErr {
		t.Fatalf("preview failed: %+v", previewOut)
	}
	preview := previewOut.(map[string]any)
	if preview["dry_run"] != true {
		t.Fatalf("expected dry_run=true, got %+v", preview)
	}
	md := preview["redacted_markdown"].(string)
	for _, forbidden := range []string{"192.168.100.240", "192.168.100.2", "10.182.236.181", "secret-token-12345"} {
		if strings.Contains(md, forbidden) {
			t.Fatalf("sensitive/network value %q leaked into preview markdown:\n%s", forbidden, md)
		}
	}
	if !strings.Contains(md, "<ip-lan>") || !strings.Contains(md, "<ip-vpn>") || !strings.Contains(md, "<user>@<host>") {
		t.Fatalf("expected anonymized placeholders in markdown:\n%s", md)
	}

	// 2) confirm=true 写入本机知识库
	args["confirm"] = true
	saveOut, saveErr := approvedTool(t, s, "contribute_kb_case", args)
	if saveErr {
		t.Fatalf("confirm save failed: %+v", saveOut)
	}
	saved := saveOut.(map[string]any)
	mdPath := saved["markdown_path"].(string)
	jsonPath := saved["json_path"].(string)
	if _, err := os.Stat(mdPath); err != nil {
		t.Fatalf("markdown file missing: %v", err)
	}
	if _, err := os.Stat(jsonPath); err != nil {
		t.Fatalf("json file missing: %v", err)
	}
	if !strings.HasPrefix(mdPath, filepath.Join(utils.LocalConfDir(), kbContribSubdir)) {
		t.Fatalf("unexpected save path: %s", mdPath)
	}

	// 3) 写入后可立即被本地知识库检索命中
	hits := searchLocalKBAndContributions(utils.LocalConfDir(), []string{"gro", "openwrt"}, 5)
	if len(hits) == 0 || hits[0].Origin != "contributed_kb" {
		t.Fatalf("expected contributed_kb hit after save, got %+v", hits)
	}
}
