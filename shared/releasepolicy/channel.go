package releasepolicy

import "strings"

// ChannelAllows 判断订阅渠道是否允许接收某产物的发布渠道。
// stable 只收 stable；beta 收 stable+beta；dev 收全渠道。
func ChannelAllows(subChannel, artifactChannel string) bool {
	sub := strings.ToLower(strings.TrimSpace(subChannel))
	if sub == "" {
		sub = "stable"
	}
	art := strings.ToLower(strings.TrimSpace(artifactChannel))
	if art == "" {
		art = "stable"
	}
	switch sub {
	case "dev":
		return art == "stable" || art == "beta" || art == "dev"
	case "beta":
		return art == "stable" || art == "beta"
	default:
		return art == "stable"
	}
}
