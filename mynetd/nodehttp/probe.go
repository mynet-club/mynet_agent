package nodehttp

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/probe"
)

type sampler struct {
	lookupIP    func(context.Context, string, string) ([]netip.Addr, error) // optional resolver, fixed before use
	mu          sync.Mutex
	last        time.Time
	network     string
	nativeState observation
}

func (s *sampler) schedule(host, ticket string) {
	if len(ticket) != 48 {
		return
	}
	ids, err := hex.DecodeString(ticket)
	if err != nil {
		return
	}
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return
	}
	names := []string{host}
	for _, a := range addrs {
		names = append(names, a.String())
	}
	sort.Strings(names)
	key := strings.Join(names, ",")
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.network == key && time.Since(s.last) < 5*time.Minute {
		return
	}
	s.network, s.last = key, time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		addr, ok := s.resolveObservation(ctx, host, false)
		if !ok {
			return
		}
		ip := net.IP(addr.AsSlice())
		sendPair(ip, ids, [2]int{9101, 9102})
	}()
}

// One socket, one destination IP. These observations don't describe GNB's own socket.
func sendPair(ip net.IP, ids []byte, ports [2]int) {
	family := "udp6"
	if ip.To4() != nil {
		family = "udp4"
	}
	c, err := net.ListenUDP(family, nil)
	if err != nil {
		return
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(time.Second))
	for i, port := range ports {
		packet := [20]byte{0, 0x11, 0, 0, 0x21, 0x12, 0xa4, 0x42}
		copy(packet[8:], ids[i*12:])
		if _, err = c.WriteToUDP(packet[:], &net.UDPAddr{IP: ip, Port: port}); err != nil {
			return
		}
	}
}

// The explicit platform UDP name must resolve to a public IPv4 address.
// Legacy direct gateways can still use their own local test address.
func (s *sampler) resolveObservation(ctx context.Context, host string, ipv4 bool) (netip.Addr, bool) {
	family := "ip"
	if ipv4 || probe.ValidTarget(host) {
		family = "ip4"
	}
	lookup := s.lookupIP
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	ips, err := lookup(ctx, family, host)
	if err == nil {
		for _, addr := range ips {
			ip := addr.Unmap()
			if ip.IsUnspecified() || ip.IsMulticast() {
				continue
			}
			if probe.ValidTarget(host) && (!ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.As4()[0] == 0 || netip.MustParsePrefix("100.64.0.0/10").Contains(ip)) {
				continue
			}
			return ip, true
		}
	}
	return netip.Addr{}, false
}
