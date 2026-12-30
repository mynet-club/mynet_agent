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
