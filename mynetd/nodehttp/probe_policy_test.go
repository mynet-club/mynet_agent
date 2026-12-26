package nodehttp

import (
	"encoding/json"
	"github.com/mynet-club/mynet_agent/shared/probe"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestProbePluginProjection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "probe.policy")
	active := true
	install := func(self string, ttl int64) error {
		b, _ := json.Marshal(probe.Policy{Until: time.Now().Unix() + ttl, Pairs: []probe.Pair{{A: 2, B: 3}}})
		return installProbe(dir, self, string(b), func() bool { return active })
	}
	if err := install("2", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("disabled")
	}
	if err := os.WriteFile(filepath.Join(dir, "probe.enabled"), []byte("probe-v1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if install("4", 30) == nil || install("2", -5) == nil || install("2", 90) == nil {
		t.Fatal("invalid policy")
	}
	active = false
	if err := install("2", 30); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("retired generation")
	}
	active = true
	if err := install("2", 30); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
		t.Fatal("missing or exposed policy")
	}
}
