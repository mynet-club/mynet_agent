package embedded

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// claim runs the host's identity transition once. Never redirect a delayed
// configuration request to a different generation or retry a one-use claim.
func (r *Runtime) claim(argv []string, gateway, node string, byToken bool, change IdentityChange) map[string]any {
	stdout, stderr, rc, generation := change(argv, gateway)
	if rc != 0 {
		msg := strings.TrimSpace(stderr)
		if rc == 3 && byToken {
			if msg == "" {
				msg = "该设备已在本机绑定过，重建会替换旧私钥并使旧设备/对端失联"
			}
			return map[string]any{"ok": false, "needs_confirm": true, "node_id": node, "error": msg}
		}
		if msg == "" {
			msg = strings.TrimSpace(stdout)
		}
		return map[string]any{"ok": false, "error": msg}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	id, dir, updated, err := r.SyncGeneration(ctx, generation, true)
	if err != nil {
		return map[string]any{"ok": false, "error": "认领成功但拉取配置包失败: " + err.Error()}
	}
	out := map[string]any{"ok": true, "node_id": id, "conf_dir": dir, "updated": updated, "output": strings.TrimSpace(stdout)}
	if byToken {
		out["gateway"] = gateway
	}
	return out
}

type IdentityChange func([]string, string) (string, string, int, uint64)

func (r *Runtime) ClaimNode(node string, change IdentityChange) map[string]any {
	node = strings.TrimSpace(node)
	if node == "" {
		return map[string]any{"ok": false, "error": "node_id 不能为空"}
	}
	return r.claim([]string{"node", "claim", node}, "", node, false, change)
}

func (r *Runtime) ClaimToken(raw string, rebuildKeys, reuseKeys bool, normalize func(string) string, change IdentityChange) map[string]any {
	gw, token, nodeID := ParseClaimInput(raw, normalize)
	if len(token) != 64 {
		return map[string]any{"ok": false, "error": "未识别到有效的 64 位配对码 / 二维码 Token"}
	}
	if reuseKeys && (nodeID == "" || rebuildKeys) {
		return map[string]any{"ok": false, "error": "请扫描含目标节点的二维码以使用原密钥"}
	}
	argv := []string{"node", "claim", "--token", token, "--vpn-type", "gnb"}
	if nodeID != "" {
		argv = append(argv, "--node", nodeID)
	}
	if reuseKeys {
		argv = append(argv, "--reuse-keys")
	}
	if rebuildKeys {
		argv = append(argv, "--rebuild-keys")
	}
	return r.claim(argv, gw, nodeID, true, change)
}

var hex64Re = regexp.MustCompile(`[0-9a-fA-F]{64}`)

// ParseClaimInput extracts optional gateway URL, 64-hex claim token and node id from:
// - raw 64-char hex token
// - CLI snippet: `mynet node claim --token <64hex>`
// - QR URL: `https://<gw>/...?token=<64hex>` or `mynet://claim?gateway=<gw>&token=<64hex>`
func ParseClaimInput(raw string, canonicalGatewayURL func(string) string) (gateway string, token string, nodeID string) {
	s := strings.TrimSpace(raw)
	if u, err := url.Parse(s); err == nil && (u.Scheme == "http" || u.Scheme == "https" || u.Scheme == "mynet") {
		q := u.Query()
		if gw := strings.TrimSpace(q.Get("gateway")); gw != "" {
			gateway = canonicalGatewayURL(gw)
		} else if gw := strings.TrimSpace(q.Get("gw")); gw != "" {
			gateway = canonicalGatewayURL(gw)
		} else if (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
			gateway = canonicalGatewayURL(u.Scheme + "://" + u.Host)
		}
		for _, k := range []string{"token", "claim_token", "code"} {
			if v := strings.TrimSpace(q.Get(k)); len(v) == 64 && hex64Re.MatchString(v) {
				token = strings.ToLower(v)
				break
			}
		}
		// node=<id>：签发端把目标节点写进载荷，App 才能在消费 token 之前
		// 判断「本机是否已有该设备」并先问用户要不要重建密钥。
		if v := strings.TrimSpace(q.Get("node")); v != "" && isDigits(v) {
			nodeID = v
		}
	}
	if token == "" {
		if m := hex64Re.FindString(s); m != "" {
			token = strings.ToLower(m)
		}
	}
	return gateway, token, nodeID
}

// isDigits 判断节点 ID 是否为纯数字（后端路由只接受数字 ID）。
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
