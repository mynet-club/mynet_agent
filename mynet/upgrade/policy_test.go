package upgrade

import (
	"testing"
	"time"
)

func TestChannelAllows(t *testing.T) {
	if !ChannelAllows("stable", "stable") || ChannelAllows("stable", "beta") || ChannelAllows("stable", "dev") {
		t.Fatal("stable channel filter wrong")
	}
	if !ChannelAllows("beta", "stable") || !ChannelAllows("beta", "beta") || ChannelAllows("beta", "dev") {
		t.Fatal("beta channel filter wrong")
	}
	if !ChannelAllows("dev", "dev") || !ChannelAllows("dev", "beta") || !ChannelAllows("dev", "stable") {
		t.Fatal("dev channel filter wrong")
	}
}

func TestInRolloutBucketDeterministic(t *testing.T) {
	if InRolloutBucket("node-1", "v0.5.0", 0) {
		t.Fatal("0% must never match")
	}
	if !InRolloutBucket("node-1", "v0.5.0", 100) {
		t.Fatal("100% must always match")
	}
	first := InRolloutBucket("node-abc", "v0.5.0", 50)
	for i := 0; i < 10; i++ {
		if InRolloutBucket("node-abc", "v0.5.0", 50) != first {
			t.Fatal("rollout bucket must be deterministic")
		}
	}
}

func TestInMaintenanceWindow(t *testing.T) {
	t03 := time.Date(2026, 12, 12, 3, 15, 0, 0, time.UTC)
	t14 := time.Date(2026, 12, 12, 14, 0, 0, 0, time.UTC)
	t23 := time.Date(2026, 12, 12, 23, 30, 0, 0, time.UTC)

	if !InMaintenanceWindow(t14, "") {
		t.Fatal("empty window must always allow")
	}
	if !InMaintenanceWindow(t03, "02:00-05:00") || InMaintenanceWindow(t14, "02:00-05:00") {
		t.Fatal("standard window 02:00-05:00 failed")
	}
	if !InMaintenanceWindow(t23, "23:00-04:00") || !InMaintenanceWindow(t03, "23:00-04:00") || InMaintenanceWindow(t14, "23:00-04:00") {
		t.Fatal("overnight window 23:00-04:00 failed")
	}
}

func TestSelectCandidate_RespectsPausedBlocklistChannelMinVersion(t *testing.T) {
	all := []Artifact{
		{Component: ComponentMynet, Platform: "linux/amd64", Version: "v0.5.2", Kind: "archive", Channel: "stable", RolloutPercent: 100, Paused: true},
		{Component: ComponentMynet, Platform: "linux/amd64", Version: "v0.5.1", Kind: "archive", Channel: "stable", RolloutPercent: 100},
		{Component: ComponentMynet, Platform: "linux/amd64", Version: "v0.6.0-rc.1", Kind: "archive", Channel: "beta", RolloutPercent: 100},
		{Component: ComponentMynet, Platform: "linux/amd64", Version: "v0.5.3", Kind: "installer", Ext: "pkg", Channel: "stable", RolloutPercent: 100},
	}

	// stable 渠道：v0.5.2 熔断、v0.6.0-rc.1 是 beta、v0.5.3 是 installer → 应选中 v0.5.1
	got, reason := SelectCandidate(all, CandidateRequest{
		Component:      ComponentMynet,
		Platform:       "linux/amd64",
		CurrentVersion: "v0.5.0",
		Channel:        "stable",
		NodeID:         "n1",
	})
	if got == nil || got.Version != "v0.5.1" {
		t.Fatalf("want v0.5.1, got %v (reason=%s)", got, reason)
	}

	// 拉黑 v0.5.1 后应无候选
	got, _ = SelectCandidate(all, CandidateRequest{
		Component:      ComponentMynet,
		Platform:       "linux/amd64",
		CurrentVersion: "v0.5.0",
		Channel:        "stable",
		NodeID:         "n1",
		IsBlocked:      func(_ Component, v string) bool { return v == "v0.5.1" },
	})
	if got != nil {
		t.Fatalf("expected nil when v0.5.1 blocked, got %s", got.Version)
	}

	// beta 渠道应选中 v0.6.0-rc.1
	got, _ = SelectCandidate(all, CandidateRequest{
		Component:      ComponentMynet,
		Platform:       "linux/amd64",
		CurrentVersion: "v0.5.0",
		Channel:        "beta",
		NodeID:         "n1",
	})
	if got == nil || got.Version != "v0.6.0-rc.1" {
		t.Fatalf("want v0.6.0-rc.1 for beta channel, got %v", got)
	}
}

func TestSelectCandidate_DistinguishesNoChannelArtifactFromUpToDate(t *testing.T) {
	all := []Artifact{
		{Component: ComponentGNB, Product: "gnb", Platform: "linux/amd64", Version: "v1.6.9", Kind: "archive", Channel: "stable", RolloutPercent: 100},
		{Component: ComponentMynet, Product: "mynet_lite", Platform: "darwin/arm64", Version: "v0.5.0-rc.5", Kind: "archive", Channel: "beta", RolloutPercent: 100},
	}

	// darwin/arm64 下 gnb 无任何产物 → 必须返回「当前渠道无可用产物」，而非误报「已是最新」
	got, reason := SelectCandidate(all, CandidateRequest{
		Component:      ComponentGNB,
		Product:        "gnb",
		Platform:       "darwin/arm64",
		CurrentVersion: "v1.6.9",
		Channel:        "beta",
		NodeID:         "n1",
	})
	if got != nil || reason != "当前渠道无可用产物" {
		t.Fatalf("want (nil, 当前渠道无可用产物), got (%v, %q)", got, reason)
	}

	// 已是当前渠道最高版本 → 必须返回「已是最新」（幂等）
	got, reason = SelectCandidate(all, CandidateRequest{
		Component:      ComponentMynet,
		Product:        "mynet_lite",
		Platform:       "darwin/arm64",
		CurrentVersion: "v0.5.0-rc.5",
		Channel:        "beta",
		NodeID:         "n1",
	})
	if got != nil || reason != "已是最新" {
		t.Fatalf("want (nil, 已是最新), got (%v, %q)", got, reason)
	}

	// Slim (mynet_agent) 请求不得误匹配 Embed (mynet_lite) 产物
	got, reason = SelectCandidate(all, CandidateRequest{
		Component:      ComponentMynet,
		Product:        "mynet_agent",
		Platform:       "darwin/arm64",
		CurrentVersion: "v0.5.0-rc.4",
		Channel:        "beta",
		NodeID:         "n1",
	})
	if got != nil || reason != "当前渠道无可用产物" {
		t.Fatalf("Slim must not match mynet_lite artifact: got (%v, %q)", got, reason)
	}
}
