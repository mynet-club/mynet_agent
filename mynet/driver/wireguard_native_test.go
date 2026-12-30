package driver

import (
	"net"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func TestNativeWireGuardProjection(t *testing.T) {
	_, prefix, _ := net.ParseCIDR("10.1.2.3/32")
	peers := wireGuardPeers(&wgtypes.Device{Peers: []wgtypes.Peer{
		{AllowedIPs: []net.IPNet{*prefix}, ReceiveBytes: 1 << 40, TransmitBytes: 12, LastHandshakeTime: time.Now()},
		{LastHandshakeTime: time.Now().Add(-3 * time.Minute)},
	}})
	if len(peers) != 2 || peers[0].PeerID != 1 || peers[0].VirtualIP != "10.1.2.3/32" || peers[0].RxBytes != 1<<40 || peers[0].TxBytes != 12 || !peers[0].IsOnline() || peers[1].IsOnline() {
		t.Fatal("native peer projection mismatch")
	}
}
