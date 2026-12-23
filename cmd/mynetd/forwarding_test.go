package main

import "testing"

func TestDeviceInfoForwardingEvidence(t *testing.T) {
	for raw, want := range map[string]int{"1\n": 1, "0": 0, "": -1, "2": -1, "unknown": -1} {
		n, ok := forwardingFlag(raw)
		if ok != (want >= 0) || ok && n != want {
			t.Errorf("%q = %d,%t", raw, n, ok)
		}
	}
	if knownVirtualPlatform("Amazon EC2\n") != "AWS EC2" || knownVirtualPlatform("unrecognized") != "" {
		t.Fatal("unexpected platform")
	}
}
