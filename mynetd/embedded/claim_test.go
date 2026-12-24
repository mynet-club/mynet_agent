package embedded

import (
	"strings"
	"testing"
)

func TestP67ClaimGeneration(t *testing.T) {
	var r Runtime
	calls := 0
	change := func(argv []string, gateway string) (string, string, int, uint64) {
		calls++
		if calls == 1 {
			if gateway != "" || argv[len(argv)-1] != "--reuse-keys" {
				t.Fatal("claim options changed")
			}
			return "", "", 3, 0
		}
		return "", "", 0, 42
	}
	raw := "mynet://claim?node=42&code=" + strings.Repeat("a", 64)
	probe := ClaimProbe(raw, strings.TrimSpace, func(id string) string {
		if id != "42" {
			t.Fatal("wrong node")
		}
		return "present"
	})
	if probe["has_local_key"] != true || probe["can_precheck"] != true || calls != 0 {
		t.Fatal("claim precheck")
	}
	res := r.ClaimToken(raw, false, true, strings.TrimSpace, change)
	if res["needs_confirm"] != true || res["node_id"] != "42" {
		t.Fatal("missing confirmation")
	}
	if r.ClaimToken(raw, true, true, strings.TrimSpace, change)["ok"] != false || calls != 1 {
		t.Fatal("ambiguous key choice executed")
	}
	if r.ClaimNode("42", change)["ok"] != false || calls != 2 {
		t.Fatal("inactive generation accepted or claim retried")
	}
}
