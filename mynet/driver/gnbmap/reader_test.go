package gnbmap

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const start = 2168

func fixture(l layout) []byte {
	b := make([]byte, start+2*l.stride)
	put := func(off int, n uint64) { l.order.PutUint64(b[off:], n) }
	copy(b, "GNB")
	for i, off := range []int{2048, 2072, 2088, 2128, 2144} {
		put(16+8*i, uint64(off))
		put(off, uint64([]int{16, 8, 32, 8, 16 + 2*l.stride}[i]))
	}
	copy(b[2056:], "GNB MAP File")
	put(2104, 7)
	put(2136, 123)
	copy(b[2152:], "NODE")
	put(2160, 1)
	put(start, 7)
	put(start+8, 1<<42)
	put(start+16, 1<<45)
	copy(b[start+28:], []byte{10, 1, 2, 3})
	b[start+l.ipv6+15] = 1
	copy(b[start+90:], []byte{0x23, 0x38, 192, 168, 1, 22})
	f := start + 2320
	if l.stride == 3424 {
		f -= 56
	}
	if l.stride == 3412 {
		f = start + 2256
		l.order.PutUint32(b[f:], 0x504)
		f -= 4
	} else {
		l.order.PutUint32(b[f:], 0x504)
	}
	for i, v := range map[int]uint64{16: 1500, 24: 23, 32: 45, 296: 3, 304: 55, 848: 54} {
		put(f+i, v)
	}
	return b
}

type watchedReader struct {
	*bytes.Reader
	t     *testing.T
	flags int
}

func (r watchedReader) ReadAt(p []byte, off int64) (int, error) {
	if int(off) < start+r.flags+296 && int(off)+len(p) > start+r.flags+40 {
		r.t.Fatal("read node key area")
	}
	return r.Reader.ReadAt(p, off)
}

func TestMapABI(t *testing.T) {
	for _, l := range []layout{{binary.LittleEndian, 3480, 2320, 44}, {binary.LittleEndian, 3480, 2320, 42}, {binary.LittleEndian, 3424, 2264, 44}, {binary.BigEndian, 3424, 2264, 44}, {binary.LittleEndian, 3412, 2256, 44}} {
		b := fixture(l)
		s, err := l.read(watchedReader{bytes.NewReader(b), t, l.stride - 1160}, uint64(len(b)))
		if err != nil || s.LocalID != 7 || s.KeepAlive != 123 || len(s.Nodes) != 1 {
			t.Fatal(s, err)
		}
		p := s.Nodes[0]
		if p.EndpointPort4 != 9016 || p.Endpoint4.String() != "192.168.1.22" || p.ID != 7 || p.In != 1<<42 || p.Out != 1<<45 || p.IPv4.String() != "10.1.2.3" || p.IPv6.String() != "::1" || p.Flags != 0x504 || p.LatencyUS != 1500 || p.Received4 != 23 || p.Received6 != 45 || p.RelayReceived != 55 {
			t.Fatal(p)
		}
	}
}

func TestRejectBrokenMaps(t *testing.T) {
	l := nativeLayout()
	for _, off := range []int{0, 16, 32, 40, 48, 2048, 2056, 2144, 2152, 2160} {
		b := fixture(l)
		l.order.PutUint64(b[off:], ^uint64(0))
		if _, err := l.read(bytes.NewReader(b), uint64(len(b))); err == nil {
			t.Fatalf("accepted corruption at %d", off)
		}
	}
	b := fixture(l)
	for _, n := range []int{0, 55, 2048, 2144, start, len(b) - 1} {
		if _, err := l.read(bytes.NewReader(b[:n]), uint64(n)); err == nil {
			t.Fatalf("accepted truncated size %d", n)
		}
	}
	path := filepath.Join(t.TempDir(), "gnb.map")
	if err := os.WriteFile(path, b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Read(path); err != nil {
		t.Fatal(err)
	}
}

type changing struct {
	io.ReaderAt
	reads int
}

func (r *changing) ReadAt(p []byte, off int64) (int, error) {
	n, e := r.ReaderAt.ReadAt(p, off)
	if off == 2088 {
		r.reads++
		if r.reads > 1 {
			p[16] ^= 1
		}
	}
	return n, e
}

func TestMapChanged(t *testing.T) {
	l := nativeLayout()
	b := fixture(l)
	if _, err := l.read(&changing{bytes.NewReader(b), 0}, uint64(len(b))); err != ErrChanged {
		t.Fatal(err)
	}
}

func TestForcedRelayHidesLANEndpoint(t *testing.T) {
	l := nativeLayout()
	b := fixture(l)
	b[start+441], b[start+437] = 2, 2
	s, err := l.read(bytes.NewReader(b), uint64(len(b)))
	if err != nil || s.Nodes[0].Endpoint4.IsValid() {
		t.Fatalf("forced relay retained a LAN endpoint: %v", err)
	}
}

func TestRunningCore(t *testing.T) {
	l := nativeLayout()
	path := filepath.Join(t.TempDir(), "gnb.map")
	now := uint64(time.Now().Unix())
	for _, tc := range []struct {
		flag     uint32
		id, beat uint64
		want     bool
	}{
		{1, 7, now, true}, {0, 7, now, false}, {1, 8, now, false}, {1, 7, now - 20, false},
	} {
		b := fixture(l)
		l.order.PutUint32(b[2112:], tc.flag)
		l.order.PutUint64(b[2136:], tc.beat)
		if err := os.WriteFile(path, b, 0600); err != nil {
			t.Fatal(err)
		}
		if got, err := RunningCore(path, tc.id); err != nil || got != tc.want {
			t.Fatalf("%+v got %v err %v", tc, got, err)
		}
	}
}
