package mynet

import "testing"

func TestIPv4RouteSnapshot(t *testing.T) {
	buf := make([]byte, 4+2*56)
	buf[0] = 2
	copy(buf[4:], []byte{10, 0, 0, 12, 255, 255, 255, 255})
	copy(buf[60:], []byte{192, 168, 4, 0, 255, 255, 255, 0})
	reads := 0
	read := func() []byte { reads++; return buf }
	exists := ipv4RouteProbe(read)
	p := statusProbe{routeExists: exists, localRouteExists: exists}
	for i := 0; i < 100; i++ {
		if checkRouteInstalled(p, statusPeerRoute{PeerIP: "10.0.0.1"}) {
			t.Fatal("partial IP matched")
		}
	}
	if !exists("10.0.0.12") || !exists("10.0.0.12/32") || !exists("192.168.4.0/24") ||
		exists("192.168.4.0/25") || exists("192.168.4.1") || reads != 1 {
		t.Fatalf("incorrect destination, mask or read count (%d)", reads)
	}
	buf = buf[:5]
	next := ipv4RouteProbe(read)
	if next("10.0.0.12") || next("10.0.0.12") || reads != 2 {
		t.Fatal("truncated table must fail once without reusing the last snapshot")
	}
}
