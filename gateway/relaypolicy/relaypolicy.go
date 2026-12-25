// Package relaypolicy 是纯路径白名单（B3：不得含鉴权）。
//
// IsAllowedWith 先查 deny 再查 allow（隐性知识，改白名单必须两动作同时做）。
// 含 % 的路径一律拒（防 %2f 绕过）。
package relaypolicy

import "strings"

// AllowedPathPrefixes 允许中继的后端路径前缀（含节点自身通道 + mynet_gui 面）。
//
// ⚠️ 改白名单必须**同时**看 deniedFragments（IsAllowedWith 先 deny 后 allow）。
//
// 起初只有 C-8 会话 5 条；mynet_gui 收进本机 webui 后，控制台要调
// nodes/routes/services/social/ippools/tenants/user 等一大片 —— 不放开
// 就是一串 403「path 不在中继白名单内」（实测）。这里按**业务前缀**放开，
// 不是按单条路径枚举：后端自己还有鉴权与租户隔离，gateway 只挡路径。
var AllowedPathPrefixes = []string{
	// 会话与账号（C-8 原 5 条 + gui 的注册/改密/找回）
	"/api/v1/auth/",
	// 节点面
	"/api/v1/nodes",
	"/api/v1/routes",
	"/api/v1/route/",
	"/api/v1/node",
	"/api/v1/mynet",
	"/api/v1/monitor", // 旧链兼容，新码勿加
	"/api/v1/heartbeat",
	// gui 控制台：IP 池 / 服务 / 社交 / 租户 / 用户
	"/api/v1/ippools",
	"/api/v1/ip-pools",
	"/api/v1/services",
	"/api/v1/social",
	"/api/v1/tenants",
	"/api/v1/user",
	"/api/v1/user-ai",
	"/api/v1/users",
	"/api/v1/dashboard",
	"/api/v1/config",
	"/api/v1/system",
	// 框架用户面（邀请码 myCode/myUsages 走 /api/v1/app/invite-code*）——
	// 缺了就是邀请管理页一串 403「path 不在中继白名单内」（2026-11-02 实测）
	"/api/v1/app",
	// 通知与头像（gui 主布局启动即调，缺了就一片 403）
	"/api/v1/notifications",
	"/api/v1/files",
	// UTC 客户端面（/api/v1/utc/client-config 等；/admin 仍被 deniedFragments 拦截）
	"/api/v1/utc",
	// 公共知识库公开只读面（本机 BYO 同步 manifest / chunks.jsonl / search）
	"/api/v1/public/kb",
	// 极致版：好友一次性配对码（/api/v1/pairing/*）与跨设备会话信令（/api/v1/peer-sessions/*）
	"/api/v1/pairing",
	"/api/v1/peer-sessions",
	// AI 加速：仅放行权威可选加速设备只读接口，禁止放行 /install /apply /device 等写接口
	"/api/v1/acceleration/devices",
	// C 端 AI 流式通道（Node SSE 引擎，/ai-stream/chat 等；/admin 仍被 deniedFragments 拦截）
	"/ai-stream/",
}

// deniedFragments 即便前缀命中也必须拒绝。
// C-8：原 `/auth`·`/login`·`/logout` 过宽，会误伤 auth/{login,logout}——已删；
// 精确放行会话 5 条见 AllowedPathPrefixes。
var deniedFragments = []string{
	"/auth/admin",
	"/admin",
}

// IsAllowedWith 先 deny 后 allow；含 % 一律拒。
func IsAllowedWith(path string, prefixes []string) bool {
	if strings.Contains(path, "%") {
		return false
	}
	for _, bad := range deniedFragments {
		if strings.Contains(path, bad) {
			return false
		}
	}
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

// IsAllowed 使用默认白名单
func IsAllowed(path string) bool {
	return IsAllowedWith(path, AllowedPathPrefixes)
}
