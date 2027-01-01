// Package gnbmap reads only public runtime counters and transport addresses of an OpenGNB map.
// It never maps mutable pages into the daemon or reads the key fields.
package gnbmap

import (
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"time"
)

var ErrLayout = errors.New("invalid or unsupported gnb.map layout")
var ErrChanged = errors.New("gnb.map changed during sample")

type Snapshot struct {
	LocalEndpoint4 netip.Addr `json:"-"`
	LocalID        uint64
	KeepAlive      uint64
	Nodes          []Node
}

type Node struct {
	EndpointPort4                       uint16     `json:"-"`
	Endpoint4                           netip.Addr `json:"-"`
	ID, In, Out                         uint64
	IPv4, IPv6                          netip.Addr
	Flags                               uint32
	LatencyUS                           int64
	Received4, Received6, RelayReceived int64
}

// Offsets from testdata/layout.c against c11b574. Seven address lists
// each contain two size_t fields. MinGW's in6_addr is 2-byte aligned.
type layout struct {
	order               binary.ByteOrder
	stride, flags, ipv6 int
}

func nativeLayout() layout {
	l := layout{binary.NativeEndian, 3480, 2320, 44}
	if strconv.IntSize == 32 {
		l.stride = 3424
		l.flags = 2264
	}
	if runtime.GOARCH == "386" && runtime.GOOS != "windows" {
		// i386 SysV aligns uint64_t on four-byte boundaries.
		l.stride = 3412
		l.flags = 2256
	}
	if runtime.GOOS == "windows" {
		l.ipv6 = 42
	}
	return l
}

type header struct {
	table                          [56]byte
	local, count, start, heartbeat uint64
}

func (l layout) header(r io.ReaderAt, size uint64) (header, error) {
	var h header
	if _, err := r.ReadAt(h.table[:], 0); err != nil {
		return h, err
	}
	if string(h.table[:3]) != "GNB" {
		return h, ErrLayout
	}
	u := l.order.Uint64
	// entry_table256 entries 2..6 point at the block size, not the payload.
	// Never trust offsets, capacities or a node count from a partially written map.
	end := uint64(256 * 8)
	for i := 2; i <= 6; i++ {
		off := u(h.table[i*8:])
		if off != (end+7)&^7 || off > size || size-off < 8 {
			return h, ErrLayout
		}
		var buf [24]byte
		n := [...]int{0, 0, 24, 8, 24, 16, 24}[i]
		if _, err := r.ReadAt(buf[:n], int64(off)); err != nil {
			return h, err
		}
		length := u(buf[:])
		if length > size-off-8 || length < uint64(n-8) {
			return h, ErrLayout
		}
		end = off + 8 + length
		switch i {
		case 2:
			if length != 16 || string(buf[8:20]) != "GNB MAP File" {
				return h, ErrLayout
			}
		case 3:
			if length < 8 {
				return h, ErrLayout
			}
		case 4:
			if length < 20 {
				return h, ErrLayout
			}
			h.local = u(buf[16:])
		case 5:
			if length != 8 {
				return h, ErrLayout
			}
			h.heartbeat = u(buf[8:])
		case 6:
			if string(buf[8:13]) != "NODE\x00" {
				return h, ErrLayout
			}
			h.count = u(buf[16:])
			h.start = off + 24
			// Lite mode reserves 256 slots and publishes only the active count.
			capacity := length - 16
			if capacity%uint64(l.stride) != 0 || h.count > capacity/uint64(l.stride) || h.count > 65536 {
				return h, ErrLayout
			}
		}
	}
	return h, nil
}

func (l layout) read(r io.ReaderAt, size uint64) (Snapshot, error) {
	h, err := l.header(r, size)
	if err != nil {
		return Snapshot{}, err
	}
	result := Snapshot{LocalID: h.local, KeepAlive: h.heartbeat, Nodes: make([]Node, int(h.count))}
	u := l.order.Uint64
	// All supported ABIs have the same layout after the first
	// aligned latency field. i386 has no padding after the flags.
	latency := 16
	if l.stride == 3412 {
		latency = 12
	}
	var buf [96]byte
	seen := make(map[uint64]bool, len(result.Nodes))
	for i := range result.Nodes {
		base := int64(h.start) + int64(i*l.stride)
		if _, err := r.ReadAt(buf[:], base); err != nil {
			return Snapshot{}, err
		}
		p := &result.Nodes[i]
		p.ID, p.In, p.Out = u(buf[:]), u(buf[8:]), u(buf[16:])
		if seen[p.ID] || p.ID == 0 || p.ID > 1<<63-1 {
			return Snapshot{}, ErrLayout
		}
		seen[p.ID] = true
		p.IPv4 = netip.AddrFrom4([4]byte(buf[28:]))
		p.IPv6 = netip.AddrFrom16([16]byte(buf[l.ipv6:]))
		// sockaddr_in follows the aligned sockaddr_in6 on the supported ABIs.
		// Keep this address local to the status projection, never the peer JSON.
		if binary.BigEndian.Uint16(buf[90:92]) != 0 {
			ip := netip.AddrFrom4([4]byte(buf[92:96]))
			if p.ID == h.local {
				result.LocalEndpoint4 = ip
			}
			if ip.IsPrivate() {
				// The packed i386 ABI aligns the route array on four bytes.
				mode := int64(441)
				if l.stride == 3412 {
					mode = 437
				}
				if _, err := r.ReadAt(buf[:1], base+mode); err != nil {
					return Snapshot{}, err
				}
				if buf[0]&2 == 0 {
					p.Endpoint4 = ip
					p.EndpointPort4 = binary.BigEndian.Uint16(buf[90:92])
				} // GNB_NODE_RELAY_FORCE
			}
		}
		flags := base + int64(l.flags)
		if _, err := r.ReadAt(buf[:latency+24], flags); err != nil {
			return Snapshot{}, err
		}
		p.Flags = l.order.Uint32(buf[:])
		p.LatencyUS = int64(u(buf[latency:]))
		p.Received4, p.Received6 = int64(u(buf[latency+8:])), int64(u(buf[latency+16:]))
		// Skip all key material between addr6_update_ts_sec and last_relay_nodeid.
		if _, err := r.ReadAt(buf[:16], flags+int64(latency)+280); err != nil {
			return Snapshot{}, err
		}
		if u(buf[:]) != 0 {
			p.RelayReceived = int64(u(buf[8:]))
		}
		if _, err := r.ReadAt(buf[:8], flags+int64(latency)+832); err != nil {
			return Snapshot{}, err
		}
		p.RelayReceived = max(p.RelayReceived, int64(u(buf[:])))
	}
	after, err := l.header(r, size)
	if err != nil {
		return Snapshot{}, err
	}
	if !h.consistent(after) {
		return Snapshot{}, ErrChanged
	}
	return result, nil
}

// Read opens a fresh handle per sample. A replaced file, unsupported ABI or
// failed read yields no partial peers and never causes a CLI fallback.
// Transient ErrChanged races while gnb updates the map are retried briefly.
func Read(path string) (Snapshot, error) {
	return sample(path, nativeLayout().read)
}

// RunningCore reads only the public core flag after the name and local UUID.
// During a hot restart a new map exists before its workers have started.
func RunningCore(path string, nodeID uint64) (bool, error) {
	return readOnce(path, func(r io.ReaderAt, size uint64) (bool, error) {
		l := nativeLayout()
		h, err := l.header(r, size)
		if err != nil {
			return false, err
		}
		if nodeID == 0 || h.local != nodeID || h.count == 0 {
			return false, nil
		}
		off := l.order.Uint64(h.table[4*8:])
		var b [4]byte
		if _, err := r.ReadAt(b[:], int64(off+8+16)); err != nil {
			return false, err
		}
		now := uint64(time.Now().Unix())
		return l.order.Uint32(b[:]) == 1 && h.heartbeat <= now && now-h.heartbeat < 15, nil
	})
}

func sample[T any](path string, decode func(io.ReaderAt, uint64) (T, error)) (T, error) {
	var zero T
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(2 * time.Millisecond)
		}
		snap, err := readOnce(path, decode)
		if err == nil {
			return snap, nil
		}
		lastErr = err
		if !errors.Is(err, ErrChanged) {
			return zero, err
		}
	}
	return zero, lastErr
}

func readOnce[T any](path string, decode func(io.ReaderAt, uint64) (T, error)) (T, error) {
	var zero T
	before, err := os.Stat(path)
	if err != nil {
		return zero, err
	}
	if !before.Mode().IsRegular() {
		return zero, ErrLayout
	}
	f, err := os.Open(path)
	if err != nil {
		return zero, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return zero, err
	}
	if !os.SameFile(before, info) {
		return zero, ErrChanged
	}
	result, err := decode(f, uint64(info.Size()))
	if err != nil {
		return zero, err
	}
	after, err := os.Stat(path)
	if err != nil {
		return zero, err
	}
	if !os.SameFile(info, after) || info.Size() != after.Size() {
		return zero, ErrChanged
	}
	return result, nil
}

func (h header) consistent(after header) bool {
	return after.table == h.table && after.local == h.local && after.count == h.count && after.start == h.start && after.heartbeat >= h.heartbeat
}
