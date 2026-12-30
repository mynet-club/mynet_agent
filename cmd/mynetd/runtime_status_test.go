package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mynet-club/mynet_agent/mynetd/localapi"
)

func TestRuntimeStatusWiring(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_CONFIG_HOME", "")
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_BIN", home+"/does-not-exist")
	api := localapi.NewServer(localapi.Config{})
	wireRuntimeStatus(api)
	for _, activity := range []bool{false, true} {
		b, err := api.NodeStatusJSON(activity)
		if err != nil || !json.Valid(b) {
			t.Fatalf("node status activity=%v err=%v", activity, err)
		}
	}
	b, err := api.DNSHookStatusText()
	if err != nil || !strings.Contains(string(b), "state=disabled") {
		t.Fatalf("dns hook: %s %v", b, err)
	}
}

func TestNativeStatusDispatch(t *testing.T) {
	home := t.TempDir()
	t.Setenv("MYNET_HOME", home)
	t.Setenv("MYNET_DATA_HOME", "")
	t.Setenv("MYNET_CONFIG_HOME", "")
	t.Setenv("MYNET_BIN", home+"/missing")
	t.Setenv("PATH", home)
	for _, args := range [][]string{
		{"config", "identity", "--json"},
		{"config", "status", "--json"},
		{"config", "runtime", "--json"},
		{"config", "form", "--json"},
		{"config", "gateway", "--json"},
		{"proxy", "dns-hook", "domains", "status"},
		{"dns", "gateway", "status", "--json"},
		{"proxy", "exits", "--json"},
		{"metrics", "--json"},
		{"node-status", "--json"},
		{"node-status", "--json", "--activity"},
		{"proxy", "dns-hook", "status"},
	} {
		stdout, _, err := execMynetStd(args)
		if err != nil || stdout == "" || strings.Join(args, " ") != "proxy dns-hook status" && !json.Valid([]byte(stdout)) {
			t.Fatalf("%q: %v", args, err)
		}
	}
	for _, args := range [][]string{
		{"config", "gateway", "--set", "new", "--json"},
		{"config", "form", "gw"},
		{"config", "identity", "--json", "extra"},
		{"proxy", "dns-hook", "domains", "refresh"},
		{"dns", "gateway", "set", "--json"},
		{"proxy", "exits", "--json", "other"},
		{"metrics", "--json", "other"},
		{"proxy", "dns-hook", "start"},
		{"node-status --json"},
		{"apply"},
	} {
		if _, _, ok := nativeStatus(args); ok {
			t.Fatalf("unexpected native command: %q", args)
		}
	}
}
