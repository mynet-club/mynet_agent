package mynet

import (
	"github.com/mynet-club/mynet_agent/shared/domain"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFriendLANReceiptFailureClearsBoth(t *testing.T) {
	dir := t.TempDir()
	const dest = "192.168.41.53/32"
	p := &domain.FriendLANPolicy{Stamp: strings.Repeat("a", 64), Peers: []domain.FriendLANPeer{{Receive: []string{dest}}}}
	if err := writeFriendReceipts(dir, p, []RouteOp{{Destination: dest, Action: "add"}}); err != nil {
		t.Fatal(err)
	}
	names := []string{"friend-lan.applied", "friend-lan.host-applied"}
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(dir, n)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeFriendReceipts(dir, p, []RouteOp{{Destination: dest, Action: "del"}}); err == nil {
		t.Fatal("missing route acknowledged")
	}
	for _, n := range names {
		if _, err := os.Stat(filepath.Join(dir, n)); !os.IsNotExist(err) {
			t.Fatalf("stale receipt %s", n)
		}
	}
}
