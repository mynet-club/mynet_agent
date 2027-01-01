package upgrade

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestDNSHookFollowsAgentTransaction(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "active"), []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	var events []string
	addr := "127.0.0.1:5353"
	failed := errors.New("resume failed")
	opts := RuntimeOptionsV2{Root: root, ManagedRoot: root, AllowNonLinux: true,
		Control: func(action, unit string) error {
			if action == "is-active" && unit != "mynetd" && unit != "mynet_gnb" {
				return ErrUnitInactiveV2
			}
			events = append(events, action+" "+unit)
			return nil
		},
		DNSHook: func(action, bin, listen string) (string, error) {
			if action == "inspect" {
				return addr, nil
			}
			if listen != addr || bin != filepath.Join(root, "current", "bin", platformExecutableNameV2("mynet")) {
				t.Fatalf("%s %s", bin, listen)
			}
			events = append(events, action+" hook")
			if action == "start" {
				return "", failed
			}
			return "", nil
		}}
	r := NewRuntimeV2WithOptions(opts)
	units, err := r.Running([]string{"mynet-agent", "gnb"})
	if err != nil || !slices.Equal(units, []string{"mynetd", "dns-hook@" + addr, "mynet_gnb"}) {
		t.Fatal(units, err)
	}
	events = nil
	if err = r.Stop(units); err != nil {
		t.Fatal(err)
	}
	if err = r.StartAndCheck(GenerationV2{}, units); !errors.Is(err, failed) {
		t.Fatal(err)
	}
	if !slices.Equal(events, []string{"stop mynetd", "stop hook", "stop mynet_gnb", "start mynet_gnb", "is-active mynet_gnb", "start hook"}) {
		t.Fatal(events)
	}
	opts.DNSHook = func(action, bin, listen string) (string, error) {
		if action != "inspect" {
			t.Fatal(action)
		}
		return "", nil
	}
	units, err = NewRuntimeV2WithOptions(opts).Running([]string{"mynet-agent"})
	if err != nil || !slices.Equal(units, []string{"mynetd"}) {
		t.Fatal(units, err)
	}
	opts.DNSHook = func(string, string, string) (string, error) { t.Fatal("unrelated update touched DNS"); return "", nil }
	if _, err = NewRuntimeV2WithOptions(opts).Running([]string{"gnb"}); err != nil {
		t.Fatal(err)
	}
}
