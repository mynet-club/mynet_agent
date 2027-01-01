package utils

import "testing"

func TestPublicObservation(t *testing.T) {
	for _, ip := range []string{"172.26.3.227", "::ffff:172.26.3.227", "100.64.0.1", "fd00::1", "fe80::1", "224.0.0.1", "127.0.0.1", "invalid"} {
		if PublicObservation(ip) != "" {
			t.Errorf("accepted %s", ip)
		}
	}
	for _, ip := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if PublicObservation(ip) != ip {
			t.Errorf("lost %s", ip)
		}
	}
}
