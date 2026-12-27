package mobilebridge

import (
	"github.com/mynet-club/mynet_agent/shared/utils"
	"net"
	"net/url"
	"strconv"
	"strings"
)

func CanonicalGatewayURL(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "wss://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	if !validGatewayHost(u) {
		return ""
	}
	scheme := "wss"
	switch strings.ToLower(u.Scheme) {
	case "ws", "http":
		scheme = "ws"
	case "wss", "https":
		scheme = "wss"
	default:
		return ""
	}
	return utils.NormalizeGatewayURL(scheme + "://" + u.Host + u.Path)
}

func validGatewayHost(u *url.URL) bool {
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" || len(hostname) > 253 {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return false
		}
	}
	if net.ParseIP(hostname) != nil || hostname == "localhost" {
		return true
	}
	labels := strings.Split(hostname, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, r := range label {
			if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
				continue
			}
			return false
		}
	}
	for _, r := range labels[len(labels)-1] {
		if r >= 'a' && r <= 'z' {
			return true
		}
	}
	return false
}
