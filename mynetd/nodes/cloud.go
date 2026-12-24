package nodes

import (
	"encoding/json"

	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 自动缓存策略：读名称时缺条目或过期就静默拉一次；60s 内失败不重试（防打爆）。
const (
	nodeNamesTTL        = 10 * time.Minute
	nodeNamesRetryAfter = 60 * time.Second
)

var (
	nodeNamesMu        sync.Mutex
	lastNamesAttemptAt time.Time
)

// 节点显示名本地缓存：node_id → 名称。
// 目的：设备名一次拿到后本机永久保存，断网/会话失效也能显示名称，
// 只在显式刷新（/config/cloud 或 peers/names/refresh）时更新；文件丢失则重新学习。
type nodeNameCache struct {
	Names map[string]string `json:"names"`
}

func nodeNamesPath() string {
	home := os.Getenv("MYNET_HOME")
	if home == "" {
		home = "."
	}
	return filepath.Join(home, "var", "node_names.json")
}

func loadNodeNames() map[string]string {
	raw, err := os.ReadFile(nodeNamesPath())
	if err != nil {
		return map[string]string{}
	}
	var c nodeNameCache
	if json.Unmarshal(raw, &c) != nil || c.Names == nil {
		return map[string]string{}
	}
	return c.Names
}

func saveNodeNames(names map[string]string) error {
	if len(names) == 0 {
		return nil
	}
	p := nodeNamesPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return err
	}
	raw, err := json.Marshal(nodeNameCache{Names: names})
	if err != nil {
		return err
	}
	if err := os.WriteFile(p+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(p+".tmp", p)
}

// mergeNodeNames 从云端节点清单抽取 id→name 并入缓存（不删旧条目）。
func mergeNodeNames(data map[string]any) {
	nodes, _ := data["nodes"].([]any)
	if len(nodes) == 0 {
		return
	}
	cur := loadNodeNames()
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
		_ = saveNodeNames(cur)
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

func namesEmptyOrStale() bool {
	st, err := os.Stat(nodeNamesPath())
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

// autoRefreshNames 自动补缓存：有冷却，失败保留旧缓存。
func Names(ids string, run Query) map[string]string {
	cur := loadNodeNames()
	if !namesEmptyOrStale() && !missingRequested(cur, ids) {
		return cur
	}
	nodeNamesMu.Lock()
	if time.Since(lastNamesAttemptAt) < nodeNamesRetryAfter {
		nodeNamesMu.Unlock()
		return cur
	}
	lastNamesAttemptAt = time.Now()
	nodeNamesMu.Unlock()

	_, err := Cloud(run)
	if err != nil {
		return cur // 未登录/离线：静默保留旧名
	}
	return loadNodeNames()
}

type Query func([]string) (map[string]any, error)

func Cloud(run Query) (map[string]any, error) {
	data, err := run([]string{"config", "cloud", "--json"})
	if err != nil {
		return nil, err
	}
	nodeNamesMu.Lock()
	defer nodeNamesMu.Unlock()
	mergeNodeNames(data)
	return data, nil
}

func RefreshNames(run Query) (map[string]string, error) {
	if _, err := Cloud(run); err != nil {
		return nil, err
	}
	return loadNodeNames(), nil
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
