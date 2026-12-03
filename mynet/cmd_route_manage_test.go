//go:build !windows

package mynet

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRouteManageRejectsProtectedDestinations(t *testing.T) {
	// Even a regressed guard must never reach the host's routing commands.
	dir := t.TempDir()
	marker := filepath.Join(dir, "route-called")
	t.Setenv("MYNET_ROUTE_TEST_MARKER", marker)
	t.Setenv("PATH", dir)
	for _, name := range []string{"ip", "route"} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("#!/bin/sh\n: > \"$MYNET_ROUTE_TEST_MARKER\"\nexit 99\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if got, err := exec.LookPath(name); err != nil || got != path {
			t.Fatalf("test routing command not isolated: %q, %v", got, err)
		}
	}
	for _, dest := range []string{
		"default", "DEFAULT", "0.0.0.0/0", "10.1.2.3/0",
		"127.0.0.0/8", "127.0.0.1", "127.2.3.4/24", "127/8",
		"169.254.0.0/16", "169.254.7.8", "169.254.7.8/24",
		"224.0.0.0/4", "239.255.255.250", "240.0.0.0/4",
		"255.255.255.255", "255.255.255.255/32",
	} {
		for _, op := range []struct {
			name string
			run  func([]string) int
		}{{"add", cmdRouteAdd}, {"del", cmdRouteDel}} {
			t.Run(op.name+"/"+dest, func(t *testing.T) {
				code := op.run([]string{"--dest", dest, "--via", "192.0.2.1", "--dev", "test0"})
				if code != 2 {
					t.Fatalf("exit=%d, want validation failure (2)", code)
				}
				if _, err := os.Stat(marker); !os.IsNotExist(err) {
					t.Fatalf("routing backend was called: %v", err)
				}
			})
		}
	}
}

func TestRouteManageAllowsOrdinaryDestinations(t *testing.T) {
	// Validate only; do not install or delete any route.
	for _, tc := range []struct{ input, want string }{
		{"10.182.236/24", "10.182.236.0/24"},
		{"192.168.1.123/24", "192.168.1.0/24"},
		{"172.16.0.0/12", "172.16.0.0/12"},
		{"192.0.2.7", "192.0.2.7/32"},
	} {
		t.Run(tc.input, func(t *testing.T) {
			dest, via, dev, err := parseRouteManageArgs([]string{"--dest", tc.input, "--via", "192.0.2.1", "--dev", "test0"})
			if err != nil || dest != tc.want || via != "192.0.2.1" || dev != "test0" {
				t.Fatalf("parse=(%q, %q, %q, %v)", dest, via, dev, err)
			}
			if isProtectedSystemRoute(dest) {
				t.Fatalf("ordinary route rejected: %s", dest)
			}
		})
	}
}
