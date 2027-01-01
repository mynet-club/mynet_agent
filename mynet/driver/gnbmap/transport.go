package gnbmap

import (
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
)

// ReadTransportIPv4 is a separate projection for global IPv4 route exclusions.
// Unlike the LAN status endpoint it includes public addresses and relay peers.
// Do not expose candidates in node status, JSON or logs.
func ReadTransportIPv4(path string) ([]netip.Addr, error) {
	return sample(path, nativeLayout().transportIPv4)
}

// gnb_ctl -s iterates these six lists, not the separate detect FIFO.
// Each block is a byte array: two size_t fields, a uint64 timestamp, then
// packed gnb_address_t entries (see testdata/layout.c).
var transportSlots = [...]int{6, 16, 6, 6, 3, 3} // static, dynamic, resolv, push, available6, available4
const addressSize = 39

func (l layout) transportIPv4(r io.ReaderAt, size uint64) ([]netip.Addr, error) {
	h, err := l.header(r, size)
	if err != nil {
		return nil, err
	}
	start, word := 442, 8
	if l.stride != 3480 {
		word = 4
	}
	if l.stride == 3412 {
		start = 438
	}
	end := start
	for _, slots := range transportSlots {
		end += word*2 + 8 + slots*addressSize
	}
	if end >= l.flags {
		return nil, ErrLayout
	}
	// Read only the public prefix through available_address4_list3_block.
	// Compare two projections; counters and timestamps can change independently.
	buf := make([]byte, end)
	seen := make(map[netip.Addr]bool)
	ids := make(map[uint64]bool)
	var result []netip.Addr
	for i := uint64(0); i < h.count; i++ {
		base := int64(h.start + i*uint64(l.stride))
		read := func() (transportNode, error) {
			if _, err := r.ReadAt(buf, base); err != nil {
				return transportNode{}, err
			}
			return l.decodeTransport(buf, start, word)
		}
		n, err := read()
		if err != nil {
			return nil, err
		}
		check, err := read()
		if err != nil {
			return nil, err
		}
		if n != check {
			return nil, ErrChanged
		}
		if n.id == 0 || n.id > 1<<63-1 || ids[n.id] {
			return nil, ErrLayout
		}
		ids[n.id] = true
		for _, ip := range n.ips[:n.count] {
			if !seen[ip] {
				seen[ip] = true
				result = append(result, ip)
			}
		}
	}
	after, err := l.header(r, size)
	if err != nil {
		return nil, err
	}
	if !h.consistent(after) {
		return nil, ErrChanged
	}
	slices.SortFunc(result, netip.Addr.Compare)
	return result, nil
}

type transportNode struct {
	id    uint64
	ips   [1 + 6 + 16 + 6 + 6 + 3 + 3]netip.Addr
	count int
}

func (n *transportNode) add(raw []byte) {
	addr := netip.AddrFrom4([4]byte(raw))
	if !addr.IsUnspecified() {
		n.ips[n.count] = addr
		n.count++
	}
}

func (l layout) decodeTransport(buf []byte, start, word int) (transportNode, error) {
	n := transportNode{id: l.order.Uint64(buf)}
	// wan_ipv4 is printed even when the WAN port is zero.
	n.add(buf[92:96])
	b := buf[start:]
	for i, slots := range transportSlots {
		var capacity, count uint64
		if word == 8 {
			capacity, count = l.order.Uint64(b), l.order.Uint64(b[8:])
		} else {
			capacity, count = uint64(l.order.Uint32(b)), uint64(l.order.Uint32(b[4:]))
		}
		// Three-entry FIFOs can publish num without initializing size.
		if capacity > uint64(slots) || count > uint64(slots) || (count > capacity && !(i >= 4 && capacity == 0)) {
			return transportNode{}, ErrLayout
		}
		b = b[word*2+8:]
		for j := 0; j < int(count); j++ {
			entry := b[j*addressSize:][:addressSize]
			if l.order.Uint32(entry) == 2 && binary.BigEndian.Uint16(entry[37:]) != 0 {
				n.add(entry[21:25])
			}
		}
		b = b[slots*addressSize:]
	}
	return n, nil
}
