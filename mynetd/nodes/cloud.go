package nodes

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/creds"
	"github.com/mynet-club/mynet_agent/shared/domain"
)

// 自动缓存策略：读名称时缺条目或过期就静默拉一次；60s 内失败不重试（防打爆）。
const (
	nodeNamesTTL        = 10 * time.Minute
	nodeNamesRetryAfter = 60 * time.Second
)

type nameScope struct {
	home    string
	account string
	tenant  string
}

var (
	nodeNamesMu        sync.Mutex
	lastNamesAttemptBy = map[nameScope]time.Time{}
)

// 节点显示名本地缓存：显式绑定账号与租户边界，避免切换账号/租户后沿用旧名称或共享冷却。
type nodeNameCache struct {
	AccountID string            `json:"account_id,omitempty"`
	TenantID  string            `json:"tenant_id,omitempty"`
	Names     map[string]string `json:"names"`
}

func currentHome() string {
	home := strings.TrimSpace(os.Getenv("MYNET_HOME"))
	if home == "" {
		return "."
	}
	return home
}

func currentNameScope() nameScope {
	s := nameScope{home: currentHome()}
	if c := creds.LoadCredential(); c != nil {
		s.account = strings.TrimSpace(c.UserID)
		s.tenant = strings.TrimSpace(c.TenantID)
	}
	if s.tenant == "" {
		if raw, err := os.ReadFile(filepath.Join(s.home, "conf", "mode.json")); err == nil {
			if m, err := domain.DecodeModeFile(raw); err == nil && m.Mode == domain.ModeOnline {
				s.tenant = strings.TrimSpace(m.Active.TenantID)
			}
		}
	}
	return s
}

func nodeNamesPathFor(s nameScope) string {
	base := "node_names_anon.json"
	if s.account != "" || s.tenant != "" {
		sum := sha256.Sum256([]byte(s.account + "\x00" + s.tenant))
		base = "node_names_" + hex.EncodeToString(sum[:8]) + ".json"
	}
	return filepath.Join(s.home, "var", base)
}

func loadNodeNamesFor(s nameScope) map[string]string {
	raw, err := os.ReadFile(nodeNamesPathFor(s))
	if err != nil {
		return map[string]string{}
	}
	var c nodeNameCache
	if json.Unmarshal(raw, &c) != nil || c.Names == nil {
		return map[string]string{}
	}
	if c.AccountID != s.account || c.TenantID != s.tenant {
		return map[string]string{}
	}
	return c.Names
}

func saveNodeNamesFor(s nameScope, names map[string]string) error {
	if len(names) == 0 {
		return nil
	}
	p := nodeNamesPathFor(s)
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(nodeNameCache{
		AccountID: s.account,
		TenantID:  s.tenant,
		Names:     names,
	})
	if err != nil {
		return err
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// mergeNodeNamesFor 从云端节点清单抽取 id→name 并入当前身份的独立缓存（不删旧条目）。
func mergeNodeNamesFor(s nameScope, data map[string]any) {
	nodes, _ := data["nodes"].([]any)
	if len(nodes) == 0 {
		return
	}
	cur := loadNodeNamesFor(s)
	changed := false
	for _, item := range nodes {
		n, ok := item.(map[string]any)
		if !ok {
			continue
		}
		id := anyString(n["node_id"])
		if id == "" {
			id = anyString(n["id"])
		}
		name := anyString(n["node_name"])
		if name == "" {
			name = anyString(n["name"])
		}
		if name == "" {
			name = anyString(n["hostname"])
		}
		if id != "" && name != "" && cur[id] != name {
			cur[id] = name
			changed = true
		}
	}
	if changed {
		_ = saveNodeNamesFor(s, cur)
	}
}

func anyString(v any) string {
	switch t := v.(type) {
	case string:
		return strings.TrimSpace(t)
	case float64:
		// JSON 数字 ID（雪花 ID 超过 2^53 时已损精度，这里只做键匹配兜底）
		if t == float64(int64(t)) {
			return strconv.FormatInt(int64(t), 10)
		}
		return strconv.FormatFloat(t, 'f', -1, 64)
	case json.Number:
		return t.String()
	case int64:
		return strconv.FormatInt(t, 10)
	case int:
		return strconv.Itoa(t)
	default:
		return ""
	}
}

func namesEmptyOrStaleFor(s nameScope) bool {
	st, err := os.Stat(nodeNamesPathFor(s))
	if err != nil {
		return true
	}
	return time.Since(st.ModTime()) > nodeNamesTTL
}

func missingRequested(names map[string]string, idsParam string) bool {
	for _, id := range strings.Split(idsParam, ",") {
		id = strings.TrimSpace(id)
		if id != "" && names[id] == "" {
			return true
		}
	}
	return false
}

// Names 自动补缓存：按 (account, tenant) 独立隔离缓存文件与刷新冷却，失败保留同身份旧缓存。
func Names(ids string, run Query) (result map[string]string) {
	scope := currentNameScope()
	defer func() {
		if currentNameScope() != scope {
			result = map[string]string{}
		}
	}()
	cur := loadNodeNamesFor(scope)
	if !namesEmptyOrStaleFor(scope) && !missingRequested(cur, ids) {
		return cur
	}
	nodeNamesMu.Lock()
	if last, ok := lastNamesAttemptBy[scope]; ok && time.Since(last) < nodeNamesRetryAfter {
		nodeNamesMu.Unlock()
		return cur
	}
	lastNamesAttemptBy[scope] = time.Now()
	nodeNamesMu.Unlock()

	if _, err := Cloud(run); err != nil {
		return cur // 未登录/离线：静默保留同身份旧名
	}
	// 请求结束后只读取原请求所属缓存，防止期间切换账号/租户时返回旧身份缓存。
	return loadNodeNamesFor(scope)
}

type Query func([]string) (map[string]any, error)

func Cloud(run Query) (map[string]any, error) {
	before := currentNameScope()
	data, err := run([]string{"config", "cloud", "--json"})
	if currentNameScope() != before {
		return nil, creds.ErrAccountChanged
	}
	if err != nil {
		return nil, err
	}
	nodeNamesMu.Lock()
	defer nodeNamesMu.Unlock()
	// 异步/耗时请求完成后重新确认所属账号与租户，不一致则禁止写入新身份缓存。
	if currentNameScope() != before {
		return nil, creds.ErrAccountChanged
	}
	mergeNodeNamesFor(before, data)
	if currentNameScope() != before {
		return nil, creds.ErrAccountChanged
	}
	return data, nil
}

func RefreshNames(run Query) (map[string]string, error) {
	scope := currentNameScope()
	if _, err := Cloud(run); err != nil {
		return nil, err
	}
	names := loadNodeNamesFor(scope)
	if currentNameScope() != scope {
		return nil, creds.ErrAccountChanged
	}
	return names, nil
}

// AuthExpired 判定云端登录/续期是否失效。覆盖 CLI 文本嗅探的历史形态
// （B2：分类靠文本，见 spec/local-api.md），避免 401 被回成 need_login=false。
func AuthExpired(msg string) bool {
	m := strings.ToLower(msg)
	for _, n := range []string{
		"need_login",
		"http 401",
		"unauthenticated",
		"refresh_token_invalid",
		"refresh token",
		"自动续期失败",
		"登录已失效",
		"未登录",
	} {
		if strings.Contains(m, n) {
			return true
		}
	}
	return false
}
