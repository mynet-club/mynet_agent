package relaypolicy

import "testing"

func TestDenyBeforeAllow(t *testing.T) {
	// 隐性知识：先 deny 后 allow；两动作必须同时做
	if !IsAllowed("/api/v1/auth/login") {
		t.Fatal("auth/login should be allowed")
	}
	if !IsAllowed("/api/v1/auth/logout") {
		t.Fatal("auth/logout should be allowed")
	}
	if IsAllowed("/api/v1/admin/secret") {
		t.Fatal("admin must be denied even if prefix open")
	}
	if IsAllowed("/api/v1/admin/login") {
		t.Fatal("admin must be denied")
	}
}

func TestPercentAlwaysDenied(t *testing.T) {
	if IsAllowed("/api/v1/nodes%2f../admin") {
		t.Fatal("percent must be denied")
	}
	if IsAllowed("/api/v1/nodes/%2e%2e") {
		t.Fatal("percent must be denied")
	}
}

func TestCustomPrefixStillHonorsDeny(t *testing.T) {
	// 即便运维配了过宽前缀，deniedFragments 仍生效
	wide := []string{"/api/"}
	if IsAllowedWith("/api/v1/admin/x", wide) {
		t.Fatal("deny must win over wide allow")
	}
}

func TestSimplifiedDeviceFlowPaths(t *testing.T) {
	for _, path := range []string{"/api/v1/nodes/quick-create", "/api/v1/nodes/42/keys", "/api/v1/nodes/42/status", "/api/v1/nodes/42/bundle/publish", "/api/v1/nodes/42/bundle"} {
		if !IsAllowed(path) {
			t.Fatalf("device flow blocked: %s", path)
		}
	}
}

func TestAppInviteCodePaths(t *testing.T) {
	// 邀请管理页打框架 /api/v1/app/invite-code*；缺前缀会 403 白名单
	for _, path := range []string{"/api/v1/app/invite-code", "/api/v1/app/invite-code/usages"} {
		if !IsAllowed(path) {
			t.Fatalf("invite-code blocked: %s", path)
		}
	}
}

func TestUtcVisibilityPaths(t *testing.T) {
	// UTC 租户可见面（路径/用量/客户端配置）走本机 relay；
	// 缺前缀时 GUI 显示「path 不在中继白名单内」，数据源变 unknown。
	for _, path := range []string{
		"/api/v1/utc/paths",
		"/api/v1/utc/identity",
		"/api/v1/utc/client-config",
		"/api/v1/utc/transports",
	} {
		if !IsAllowed(path) {
			t.Fatalf("utc visibility path blocked: %s", path)
		}
	}
	// 管理面（/utc/admin/*）仍由 /admin 片段拒绝：本机 relay 不是管理入口。
	for _, path := range []string{
		"/api/v1/utc/admin/pair-approvals",
		"/api/v1/utc/admin/relay-inventory",
	} {
		if IsAllowed(path) {
			t.Fatalf("utc admin path must stay denied: %s", path)
		}
	}
}

func TestAiStreamPaths(t *testing.T) {
	if !IsAllowed("/ai-stream/chat") {
		t.Fatal("/ai-stream/chat should be allowed")
	}
	if IsAllowed("/ai-stream/admin/debug") {
		t.Fatal("/ai-stream/admin/* must stay denied")
	}
}

func TestExtremePairingAndPeerSessionPaths(t *testing.T) {
	for _, path := range []string{
		"/api/v1/pairing/codes",
		"/api/v1/pairing/requests",
		"/api/v1/pairing/requests/42/respond",
		"/api/v1/pairing/settings",
		"/api/v1/peer-sessions/share/open",
		"/api/v1/peer-sessions/remote/request",
	} {
		if !IsAllowed(path) {
			t.Fatalf("extreme path blocked: %s", path)
		}
	}
	if IsAllowed("/api/v1/pairing/admin/reset") {
		t.Fatal("pairing admin path must stay denied")
	}
}

func TestAccelerationDevicesPaths(t *testing.T) {
	if !IsAllowed("/api/v1/acceleration/devices") {
		t.Fatal("/api/v1/acceleration/devices should be allowed")
	}
	if !IsAllowed("/api/v1/acceleration/devices?consumer_node_id=1001&include_offline=1") {
		t.Fatal("/api/v1/acceleration/devices with query should be allowed")
	}
	for _, denied := range []string{
		"/api/v1/acceleration",
		"/api/v1/acceleration/install",
		"/api/v1/acceleration/apply",
		"/api/v1/acceleration/device",
		"/api/v1/acceleration/admin/debug",
	} {
		if IsAllowed(denied) {
			t.Fatalf("%s must stay denied", denied)
		}
	}
}
