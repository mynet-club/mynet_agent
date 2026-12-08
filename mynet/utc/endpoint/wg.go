package endpoint

import (
	"fmt"
	"strings"
)

// WGPeerBinding describes a WireGuard peer managed alongside a UTC bridge.
// When bridge_up is true, traffic routes through the local utcd UDP bind;
// when bridge_up is false (fail-open), it falls back to DirectEndpoint.
type WGPeerBinding struct {
	Interface      string // e.g. "wg_exit", "wg0"
	PublicKey      string // base64 WireGuard peer public key
	UTCBind        string // local utcd udp_bind, e.g. "127.0.0.1:19100"
	DirectEndpoint string // fallback direct UDP endpoint, e.g. "18.141.199.14:51820"
}

// DesiredWGEndpoint returns the target WireGuard endpoint for the current
// bridge state. If DirectEndpoint is empty, it stays on UTCBind.
func DesiredWGEndpoint(binding WGPeerBinding, bridgeUp bool) (string, error) {
	iface := strings.TrimSpace(binding.Interface)
	pub := strings.TrimSpace(binding.PublicKey)
	utcBind := strings.TrimSpace(binding.UTCBind)
	direct := strings.TrimSpace(binding.DirectEndpoint)
	if iface == "" || pub == "" {
		return "", fmt.Errorf("wg binding 缺少 interface 或 public_key")
	}
	if bridgeUp {
		if utcBind == "" {
			return "", fmt.Errorf("wg binding 缺少 utc_bind")
		}
		return utcBind, nil
	}
	if direct != "" {
		return direct, nil
	}
	if utcBind == "" {
		return "", fmt.Errorf("wg binding 缺少可用端点")
	}
	return utcBind, nil
}

// BuildWGSetEndpointArgs builds the exact `wg set ...` argv for fail-open
// endpoint switching without invoking a shell.
func BuildWGSetEndpointArgs(binding WGPeerBinding, bridgeUp bool) ([]string, error) {
	target, err := DesiredWGEndpoint(binding, bridgeUp)
	if err != nil {
		return nil, err
	}
	return []string{
		"set",
		strings.TrimSpace(binding.Interface),
		"peer",
		strings.TrimSpace(binding.PublicKey),
		"endpoint",
		target,
	}, nil
}
