//go:build linux && !android

package mynet

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestNativeGatewayDump(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, q := range []struct {
		kind   uint16
		family byte
	}{{unix.RTM_GETNEIGH, unix.AF_INET}, {unix.RTM_GETROUTE, unix.AF_INET}, {unix.RTM_GETROUTE, unix.AF_INET6}} {
		if _, err := gatewayNetlink(ctx, q.kind, q.family); err != nil {
			t.Fatal(err)
		}
	}
	cancel()
	if _, err := gatewayNetlink(ctx, unix.RTM_GETNEIGH, unix.AF_INET); err == nil {
		t.Fatal("ignored cancellation")
	}
}

func TestNativeGatewayNamespace(t *testing.T) {
	if os.Getenv("MYNET_TEST_GATEWAY_NS") == "" {
		t.Skip("requires isolated fixture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	routes, err := gatewayNetlink(ctx, unix.RTM_GETROUTE, unix.AF_INET)
	if err != nil || !strings.Contains(routes, "default dev eth0") {
		t.Fatal("default", err)
	}
	neigh, err := gatewayNetlink(ctx, unix.RTM_GETNEIGH, unix.AF_INET)
	if err != nil || !strings.Contains(neigh, "192.0.2.1 dev eth0 lladdr 02:00:00:00:00:01 PERMANENT") {
		t.Fatal("neighbor", err)
	}
	v, err := readPCRoutes()
	if err != nil || v["192.0.2.0/24"] != "eth0" || v.routed("192.0.2.11", "eth0") || !v.routed("192.0.2.12", "eth0") {
		t.Fatal("route selection", err)
	}
}
