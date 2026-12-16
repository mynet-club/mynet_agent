package localapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
)

// MCPProtocolVersion 返回本机 MCP 服务实现的协议版本。
func MCPProtocolVersion() string {
	return mcpProtocolVersion
}

// MCPToolsCount 返回本机注册的 MCP 工具总数。
func MCPToolsCount() int {
	return len(mcpToolDefinitions())
}

// MCPToolsDigest 计算确定性的 MCP 工具面指纹（64 位小写十六进制 SHA-256）。
// 算法（RELEASE_MANIFEST_AND_SYNC_UPGRADE_SPEC §2.1）：
//  1. 按 tool.name ASCII 升序排序；
//  2. 每条工具序列化为规范紧凑 JSON（仅含 name/description/inputSchema，键递归字典序，SetEscapeHTML(false)）；
//  3. 对 protocolVersion + "\n" + strings.Join(lines, "\n") + "\n" 计算 SHA-256。
func MCPToolsDigest() string {
	return computeMCPToolsDigest(mcpProtocolVersion, mcpToolDefinitions())
}

func computeMCPToolsDigest(protocolVersion string, defs []mcpToolDef) string {
	copied := make([]mcpToolDef, len(defs))
	copy(copied, defs)
	sort.Slice(copied, func(i, j int) bool {
		return copied[i].Name < copied[j].Name
	})
	var sb strings.Builder
	sb.WriteString(protocolVersion)
	sb.WriteByte('\n')
	for _, d := range copied {
		schema := d.InputSchema
		if schema == nil {
			schema = map[string]any{}
		}
		item := map[string]any{
			"name":        d.Name,
			"description": d.Description,
			"inputSchema": schema,
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(item)
		sb.WriteString(strings.TrimRight(buf.String(), "\n"))
		sb.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}

// EmbeddedGUITreeSHA256 计算嵌入在 mynetd 中的 GUI 静态资源目录树指纹（与 scripts/build-sources.sh 和 build-release-manifest.py 完全同口径）。
// 非 embed 构建或未嵌入 GUI 时返回空字符串。
func EmbeddedGUITreeSHA256() string {
	if !hasWebUI || !hasEmbeddedGUI() {
		return ""
	}
	sub, err := fs.Sub(webUIFS(), "gui")
	if err != nil {
		return ""
	}
	return computeFSTreeSHA256(sub)
}

func computeFSTreeSHA256(root fs.FS) string {
	type entry struct {
		rel    string
		digest string
	}
	var entries []entry
	_ = fs.WalkDir(root, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		f, oerr := root.Open(p)
		if oerr != nil {
			return oerr
		}
		h := sha256.New()
		_, cerr := io.Copy(h, f)
		_ = f.Close()
		if cerr != nil {
			return cerr
		}
		entries = append(entries, entry{
			rel:    p,
			digest: hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	})
	if len(entries) == 0 {
		return ""
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].rel < entries[j].rel
	})
	var sb strings.Builder
	for _, e := range entries {
		sb.WriteString(fmt.Sprintf("%s  ./%s\n", e.digest, e.rel))
	}
	sum := sha256.Sum256([]byte(sb.String()))
	return hex.EncodeToString(sum[:])
}
