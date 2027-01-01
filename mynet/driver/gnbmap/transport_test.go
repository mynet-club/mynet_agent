package gnbmap

import (
	"bytes"
	"encoding/binary"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
)

// Absolute offsets independent of the Go block walker (testdata/layout.c).
func TestTransportABI(t *testing.T) {
	for _, tc := range []struct {
		l       layout
		word    int
		offsets [6]int
	}{
		{layout{binary.LittleEndian, 3480, 2320, 44}, 8, [6]int{442, 700, 1348, 1606, 1864, 2005}},
		{layout{binary.LittleEndian, 3480, 2320, 42}, 8, [6]int{442, 700, 1348, 1606, 1864, 2005}},
		{layout{binary.LittleEndian, 3424, 2264, 44}, 4, [6]int{442, 692, 1332, 1582, 1832, 1965}},
		{layout{binary.BigEndian, 3424, 2264, 44}, 4, [6]int{442, 692, 1332, 1582, 1832, 1965}},
		{layout{binary.LittleEndian, 3412, 2256, 44}, 4, [6]int{438, 688, 1328, 1578, 1828, 1961}},
	} {
		l := tc.l
		b := fixture(l)
		l.order.PutUint64(b[2160:], 2)
		node := b[start:]
		node[tc.offsets[0]-1] = 2 // forced relay must not hide the public WAN address
		copy(node[92:], []byte{203, 0, 113, 1})
		l.order.PutUint64(node[l.stride:], 8)
		copy(node[l.stride+92:], []byte{203, 0, 113, 2})
		put := func(b []byte, n int) {
			if tc.word == 4 {
				l.order.PutUint32(b, uint32(n))
			} else {
				l.order.PutUint64(b, uint64(n))
			}
		}
		for i, off := range tc.offsets {
			block := node[off:]
			if i < 4 {
				put(block, []int{6, 16, 6, 6}[i])
			}
			put(block[tc.word:], 3)
			entries := block[2*tc.word+8:]
			for j := 0; j < 3; j++ {
				e := entries[j*39:]
				l.order.PutUint32(e, 2)
				copy(e[21:], []byte{203, 0, 113, byte(i + 2)})
				e[37] = 1
				if j == 1 {
					l.order.PutUint32(e, 10)
					e[24] = 99
				}
				if j == 2 {
					e[37] = 0
					e[24] = 98
				}
			}
		}
		ips, err := l.transportIPv4(watchedReader{bytes.NewReader(b), t, l.flags}, uint64(len(b)))
		if err != nil || len(ips) != 7 {
			t.Fatalf("stride=%d: %v %v", l.stride, ips, err)
		}
		for i, ip := range ips {
			if ip != netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}) {
				t.Fatal(ips)
			}
		}
		put(node[tc.offsets[1]+tc.word:], 17)
		if ips, err := l.transportIPv4(bytes.NewReader(b), uint64(len(b))); err != ErrLayout || ips != nil {
			t.Fatal("accepted overflowing list", err)
		}
	}
}

type movingWAN struct {
	io.ReaderAt
	reads int
}

func (r *movingWAN) ReadAt(p []byte, off int64) (int, error) {
	n, err := r.ReaderAt.ReadAt(p, off)
	if off == start && n >= 96 {
		r.reads++
		p[95] += byte(r.reads)
	}
	return n, err
}

func TestTransportConsistency(t *testing.T) {
	l := nativeLayout()
	b := fixture(l)
	for _, r := range []io.ReaderAt{&movingWAN{bytes.NewReader(b), 0}, &changing{bytes.NewReader(b), 0}} {
		if ips, err := l.transportIPv4(r, uint64(len(b))); err != ErrChanged || ips != nil {
			t.Fatal("accepted torn sample", err)
		}
	}
	path := filepath.Join(t.TempDir(), "gnb.map")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", t.TempDir())
	if ips, err := ReadTransportIPv4(path); err != nil || len(ips) != 1 {
		t.Fatal(err)
	}
	if err := os.Truncate(path, start); err != nil {
		t.Fatal(err)
	}
	if ips, err := ReadTransportIPv4(path); err == nil || ips != nil {
		t.Fatal("accepted truncated map")
	}
}

func TestTransportLive(t *testing.T) {
	path := os.Getenv("MYNET_TEST_TRANSPORT_MAP")
	if path == "" {
		t.Skip("requires live map")
	}
	t.Setenv("PATH", t.TempDir())
	ips, err := ReadTransportIPv4(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("unique IPv4 transport addresses: %d", len(ips))
}
