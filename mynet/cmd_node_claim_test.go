package mynet

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNodeClaimWithTokenRefusesToRebuildExistingKeys(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	nodeID := "6033913161170581"
	keyDir := filepath.Join(home, "conf", "online", nodeID, "security")
	if err := os.MkdirAll(keyDir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	keyPath := filepath.Join(keyDir, nodeID+".private")
	if err := os.WriteFile(keyPath, []byte(strings.Repeat("ab", 64)), 0o600); err != nil {
		t.Fatalf("write key: %v", err)
	}

	if got := existingLocalKeyPath(nodeID); got != keyPath {
		t.Fatalf("existingLocalKeyPath=%q，期望 %q", got, keyPath)
	}
	if got := existingLocalKeyPath("123456789"); got != "" {
		t.Fatalf("未绑定节点不应命中本地密钥，got %q", got)
	}

	// 未带 --rebuild-keys：必须在本地就拒绝（退出码 3），并且完全不发网络请求
	rc := nodeClaimWithToken([]string{"--token", strings.Repeat("a1", 32), "--node", nodeID})
	if rc != 3 {
		t.Fatalf("已有密钥时退出码应为 3（需确认），got %d", rc)
	}
}

func TestNodeClaimWithTokenRejectsBadNodeHint(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)

	for _, bad := range []string{"abc", "12/34", "-1", "abc123"} {
		if rc := nodeClaimWithToken([]string{"--token", strings.Repeat("a1", 32), "--node", bad}); rc != 2 {
			t.Fatalf("--node=%q 应作为用法错误返回 2，got %d", bad, rc)
		}
	}
}

func TestClaimKeyExistsDetection(t *testing.T) {
	if claimKeyExists([]byte(`{"success":false,"error_code":"CLAIM_KEY_EXISTS"}`)) != true {
		t.Fatal("应识别 CLAIM_KEY_EXISTS")
	}
	if claimKeyExists([]byte(`{"success":false,"error_code":"CLAIM_TOKEN_INVALID"}`)) {
		t.Fatal("其它错误码不应识别为密钥冲突")
	}
	if claimKeyExists([]byte("not-json")) {
		t.Fatal("非 JSON 不应识别为密钥冲突")
	}

	raw := []byte(`{"success":false,"error":"该设备已有有效密钥","error_code":"CLAIM_KEY_EXISTS","data":{"node_id":6033913161170581,"node_name":"xiaomi_15s_pro"}}`)
	if rc := claimKeyExistsExit(raw); rc != 3 {
		t.Fatalf("密钥冲突退出码应为 3，got %d", rc)
	}
}
