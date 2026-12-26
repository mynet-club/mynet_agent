package probe

import "testing"

func TestProbeTarget(t *testing.T) {
	for host, want := range map[string]bool{
		"probe.mynet.club": true, "probe-dsplat.mynet.club": true, "probe-demo-1.mynet.club": true,
		"probe-.mynet.club": false, "probe-foo.mynet.club.invalid": false, "probe-x.mynet.club:9101": false,
		"probe-x.mynet.club/path": false, "127.0.0.1": false, "gwmn.dsplat.com": false,
	} {
		if ValidTarget(host) != want {
			t.Fatal(host)
		}
	}
}
