package localapi

import "testing"

func TestExitRecoveryCompatibility(t *testing.T) {
	for _, tt := range []struct {
		raw  string
		want any
	}{
		{"", nil}, {" recovering=bad", nil}, {" recovering=true", true}, {" recovering=false", false},
	} {
		got := parseExitProbeLine("exit_probe: node=42 monitoring=true reachable=true" + tt.raw)
		if got["reachable"] != true || got["recovering"] != tt.want {
			t.Fatalf("unexpected fields %v", got)
		}
	}
}
