package nodehttp

import (
	"bytes"
	"net/http"
	"sync/atomic"
)

// DefaultAuthReloadThreshold 连续非时钟偏差 401 触发节点身份重载的统一阈值。
const DefaultAuthReloadThreshold int32 = 2

// AuthTracker 统一追踪节点面连续非时钟类 401 次数，供 daemon 与 embedded 共用。
type AuthTracker struct {
	streak atomic.Int32
}

// Record 记录一次节点面响应状态码。
// 2xx/3xx 清零计数；非时钟重试（!retried）且 HTTP 401 达到阈值时返回 true。
func (t *AuthTracker) Record(code int, retried bool) bool {
	switch {
	case code >= 200 && code < 400:
		t.streak.Store(0)
		return false
	case !retried && code == http.StatusUnauthorized:
		return t.streak.Add(1) >= DefaultAuthReloadThreshold
	default:
		return false
	}
}

// Reset 重置连续 401 计数（身份切换或会话重建后调用）。
func (t *AuthTracker) Reset() {
	t.streak.Store(0)
}

// SameSigner 判断两个共享密钥是否代表同一签名身份（防止跨节点或换钥后误复用）。
func SameSigner(nodeA string, sharedA []byte, nodeB string, sharedB []byte) bool {
	return nodeA == nodeB && bytes.Equal(sharedA, sharedB)
}

// CanRetryAfterKeyRotation 统一判定同节点密钥更新后是否允许在当前请求内重试一次。
// 仅允许无条件只读 GET（无请求体、无条件头且未绑定旧 signer 校验器），严禁跨节点或对写请求重试。
func CanRetryAfterKeyRotation(method string, sendBody []byte, extraHeaders map[string]string, signerPinned bool) bool {
	return method == http.MethodGet && len(sendBody) == 0 && len(extraHeaders) == 0 && !signerPinned
}
