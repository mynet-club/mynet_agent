package mynet

import (
	"encoding/binary"
	"os"
	"testing"
)

func TestPCForwardMetrics(t *testing.T) {
	b := make([]byte, 4+4*forwardRowSize)
	binary.LittleEndian.PutUint32(b, 4)
	for i, cost := range []uint32{100, 20, 20, 1} {
		row := b[4+i*forwardRowSize:]
		if i < 3 {
			copy(row, []byte{192, 0, 2, 0, 255, 255, 255, 0})
		}
		binary.LittleEndian.PutUint32(row[16:], uint32(i+1))
		binary.LittleEndian.PutUint32(row[36:], cost)
	}
	v, err := parsePCForwardTable(b)
	if err != nil || v["192.0.2.0/24"] != "2" || v["0.0.0.0/0"] != "4" {
		t.Fatal(v, err)
	}
	for _, bad := range [][]byte{nil, b[:len(b)-1]} {
		if _, err := parsePCForwardTable(bad); err == nil {
			t.Fatal("accepted truncated table")
		}
	}
}

func TestDNSNativeLive(t *testing.T) {
	if os.Getenv("MYNET_TEST_NATIVE_DNS") == "" {
		t.Skip("requires active Windows adapter")
	}
	t.Setenv("PATH", t.TempDir())
	ids, err := listNetworkServices()
	if err != nil || len(ids) == 0 {
		t.Fatal(ids, err)
	}
	for _, id := range ids {
		_, got, err := readSystemDNS(id)
		if err != nil || got != id {
			t.Fatal(id, got, err)
		}
	}
	routes, err := readPCRoutes()
	if err != nil || len(routes) == 0 {
		t.Fatal(err)
	}
	t.Logf("interfaces=%v routes=%d default=%s", ids, len(routes), routes["0.0.0.0/0"])
}
