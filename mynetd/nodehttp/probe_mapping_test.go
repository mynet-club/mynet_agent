package nodehttp

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestProbeMapping(t *testing.T) {
	local := []net.Addr{&net.IPNet{IP: net.IPv4(8, 8, 8, 8)}}
	for sample, want := range map[string]string{
		"100,134744072,4000,4000,4000,4000,4000":                     "PUBLIC",
		"100,134744072,3000,4000,4000,4000,4000":                     "CONE",
		"100,134744072,3000,4000,5000,4002,5002,4004,5004,4006,5006": "SYM_SEQ",
		"100,134744072,3000,4000,5000,4102,5002,4004,5104,4006,5006": "SYM_RAND",
		"100,134744072,3000,4000,5000,4002,5002":                     "",
		"100,134744072,3000,4000,5000,4002,5002,4004,5004,4006,5009": "",
		"25,134744072,3000,4000,4000,4000,4000":                      "",
	} {
		got, until := mapping(sample, local, time.Unix(100, 0))
		if got != want || want != "" && until != 175 {
			t.Errorf("%s got %s %d", sample, got, until)
		}
	}
}

func TestSingleIndexEvidence(t *testing.T) {
	now := time.Unix(100, 0)
	s := sampler{nativeState: observation{sent: now, observed: time.Unix(70, 0), endpoint: netip.MustParseAddrPort("8.8.8.8:4000")}}
	for sample, want := range map[string]string{
		"single,95,134744072,3000,4000": "CONE",
		"single,95,134744072,3000,4001": "",
		"single,95,134744071,3000,4000": "",
		"single,25,134744072,3000,4000": "",
		"denied,98":                     "",
	} {
		nat, until := s.classify(sample, nil, now)
		if nat != want || nat != "" && until != 145 {
			t.Fatal(sample, nat, until)
		}
	}
	if nat, _ := s.classify("single,95,134744072,3000,4000", nil, time.Unix(145, 0)); nat != "" {
		t.Fatal("stale receipt")
	}
	s.nativeState.endpoint = netip.AddrPort{}
	if nat, _ := s.classify("denied,98", nil, now); nat != "UDP_BLOCKED" {
		t.Fatal(nat)
	}
}
