package mynet

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// smartDNSBypassMark marks outbound DNS sockets originated by smartDNSRuntime
// (without a fixed-exit bind) so the local output redirect rule never loops
// them back into :15354.
const smartDNSBypassMark = 0x5353

// smartWireDialControl is populated on Linux to set SO_MARK=smartDNSBypassMark.
var smartWireDialControl func(network, address string, c syscall.RawConn) error

var smartDoHBootstrapEndpoints = []string{
	"https://1.1.1.1/dns-query",
	"https://8.8.8.8/dns-query",
}

// No environment proxies, redirects, host resolver or cleartext bootstrap.
// Connections are pooled per bind to prevent a reused socket crossing exits.
func smartDoHTransport(bind string) *http.Transport {
	t := &http.Transport{TLSHandshakeTimeout: 2500 * time.Millisecond, MaxIdleConns: 8, MaxIdleConnsPerHost: 2, IdleConnTimeout: 60 * time.Second, ForceAttemptHTTP2: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}, DisableCompression: true, MaxResponseHeaderBytes: 8192}
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// Transport may detach dialing from the request cancellation.
		ctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
		defer cancel()
		host, port, e := net.SplitHostPort(addr)
		if e != nil {
			return nil, e
		}
		ip, e := netip.ParseAddr(host)
		if e != nil {
			// Query the configured hostname only, through the same authenticated exit.
			q := buildDNSQueryMsg(host)
			seed := &http.Transport{TLSHandshakeTimeout: 1800 * time.Millisecond, DisableKeepAlives: true, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
			d := net.Dialer{Timeout: 5 * time.Second}
			if bind != "" {
				d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(bind)}
			}
			seed.DialContext = func(c context.Context, _, a string) (net.Conn, error) {
				return d.DialContext(ctx, "tcp4", a)
			}
			var ips []string
			for _, boot := range smartDoHBootstrapEndpoints {
				resp, be := smartDoH(ctx, seed, boot, q)
				if be == nil && smartAnswerOK(q, resp, false) {
					ips = extractDNSAnswerAIDs(resp)
					if len(ips) > 0 {
						break
					}
				}
			}
			if len(ips) == 0 {
				return nil, errors.New("DNS bootstrap failed")
			}
			ip, e = netip.ParseAddr(ips[0])
		}
		if e != nil || !ip.Is4() || !smartPublicIP(ip) {
			return nil, errors.New("DNS bootstrap address refused")
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		if bind != "" {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(bind)}
		}
		return d.DialContext(ctx, "tcp4", net.JoinHostPort(ip.String(), port))
	}
	return t
}

func smartDoH(ctx context.Context, tr *http.Transport, ep string, q []byte) ([]byte, error) {
	req, e := http.NewRequestWithContext(ctx, "POST", ep, bytes.NewReader(q))
	if e != nil {
		return nil, e
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	res, e := tr.RoundTrip(req)
	if e != nil {
		return nil, e
	}
	defer res.Body.Close()
	if res.StatusCode != 200 || strings.TrimSpace(strings.Split(res.Header.Get("Content-Type"), ";")[0]) != "application/dns-message" {
		return nil, errors.New("invalid DoH response")
	}
	a, e := io.ReadAll(io.LimitReader(res.Body, 65536))
	if len(a) > 65535 {
		return nil, errors.New("oversized DoH reply")
	}
	return a, e
}

func smartWire(ctx context.Context, ep, bind string, q []byte, tcp bool) ([]byte, error) {
	var d net.Dialer
	network := "udp4"
	if tcp {
		network = "tcp4"
	}
	if bind != "" {
		if tcp {
			d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(bind)}
		} else {
			d.LocalAddr = &net.UDPAddr{IP: net.ParseIP(bind)}
		}
	} else if smartWireDialControl != nil {
		d.Control = smartWireDialControl
	}
	c, e := d.DialContext(ctx, network, ep)
	if e != nil {
		return nil, e
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	if deadline, ok := ctx.Deadline(); ok {
		if e = c.SetDeadline(deadline); e != nil {
			return nil, e
		}
	}
	if tcp {
		wire := make([]byte, len(q)+2)
		binary.BigEndian.PutUint16(wire, uint16(len(q)))
		copy(wire[2:], q)
		if _, e = c.Write(wire); e != nil {
			return nil, e
		}
		if _, e = io.ReadFull(c, wire[:2]); e != nil {
			return nil, e
		}
		ans := make([]byte, binary.BigEndian.Uint16(wire))
		_, e = io.ReadFull(c, ans)
		return ans, e
	}
	if _, e = c.Write(q); e != nil {
		return nil, e
	}
	buf := make([]byte, 65535)
	n, e := c.Read(buf)
	if e == nil && n >= 12 && buf[2]&2 != 0 && bytes.Equal(buf[:2], q[:2]) {
		return smartWire(ctx, ep, bind, q, true)
	}
	return buf[:n], e
}

func (s *smartDNSRuntime) exchange(ctx context.Context, ep, bind string, query []byte, private bool) ([]byte, error) {
	q := append([]byte{}, query...)
	if _, e := rand.Read(q[:2]); e != nil {
		return nil, e
	}
	var a []byte
	var e error
	if strings.HasPrefix(ep, "https://") {
		a, e = smartDoH(ctx, s.transports[bind], ep, q)
	} else {
		a, e = smartWire(ctx, ep, bind, q, false)
	}
	if e != nil {
		var u *url.Error
		if errors.As(e, &u) {
			return nil, u.Err
		}
		return nil, e
	}
	// A validated refusal from a local filtering resolver is terminal.
	// Never send the same question to a second resolver to bypass a block.
	if !smartValidatedAnswer(q, a, private, bind == "" && !strings.HasPrefix(ep, "https://")) {
		return nil, errSmartAnswer
	}
	copy(a[:2], query[:2])
	return a, nil
}

func smartAnswerOK(q, a []byte, private bool) bool {
	return smartValidatedAnswer(q, a, private, false)
}

// A single unspecified address is a common filtering response. Do not
// relax the rebinding checks for mixed answers or for trusted DoH.
func smartFilterAddress(a []byte) bool {
	if len(a) < 12 || a[3]&15 != 0 || binary.BigEndian.Uint16(a[6:]) != 1 {
		return false
	}
	_, end, err := parseDNSQName(a, 12)
	if err != nil || end+4 > len(a) {
		return false
	}
	_, rr, err := parseDNSQName(a, end+4)
	if err != nil || rr+10 > len(a) {
		return false
	}
	typ := binary.BigEndian.Uint16(a[rr:])
	size := int(binary.BigEndian.Uint16(a[rr+8:]))
	if typ != binary.BigEndian.Uint16(a[end:]) || rr+10+size > len(a) || !(typ == 1 && size == 4 || typ == 28 && size == 16) {
		return false
	}
	ip, ok := netip.AddrFromSlice(a[rr+10 : rr+10+size])
	return ok && ip.IsUnspecified()
}

func smartValidatedAnswer(q, a []byte, private, local bool) bool {
	if len(q) < 12 || len(a) < 12 || !bytes.Equal(q[:2], a[:2]) || a[2]&0xfa != 0x80 || binary.BigEndian.Uint16(a[4:]) != 1 {
		return false
	}
	if r := a[3] & 15; r != 0 && r != 3 && !(local && r == 5 && binary.BigEndian.Uint16(a[6:]) == 0) {
		return false
	}
	name, next, e := parseDNSQName(a, 12)
	n, qn, qe := parseDNSQName(q, 12)
	if e != nil || qe != nil || next+4 > len(a) || qn+4 > len(q) || !strings.EqualFold(n, name) || !bytes.Equal(a[next:next+4], q[qn:qn+4]) {
		return false
	}
	off := next + 4
	answers := int(binary.BigEndian.Uint16(a[6:]))
	count := answers + int(binary.BigEndian.Uint16(a[8:])) + int(binary.BigEndian.Uint16(a[10:]))
	aliases := map[string]string{}
	var owners []string
	for i := 0; i < count; i++ {
		owner, end, e := parseDNSQName(a, off)
		if e != nil || end+10 > len(a) {
			return false
		}
		typ := binary.BigEndian.Uint16(a[end:])
		size := int(binary.BigEndian.Uint16(a[end+8:]))
		off = end + 10 + size
		if off > len(a) {
			return false
		}
		if i < answers && typ == 5 {
			alias, last, e := parseDNSQName(a, end+10)
			if e != nil || last != off {
				return false
			}
			aliases[strings.ToLower(owner)] = strings.ToLower(alias)
		}
		if typ == 1 || typ == 28 {
			if i < answers {
				if binary.BigEndian.Uint16(a[end+2:]) != 1 {
					return false
				}
				owners = append(owners, strings.ToLower(owner))
			}
			addr, ok := netip.AddrFromSlice(a[end+10 : off])
			if !ok || typ == 1 && size != 4 || typ == 28 && size != 16 || !private && !smartPublicIP(addr) && !(local && i == 0 && smartFilterAddress(a)) {
				return false
			}
		}
	}
	if len(owners) > 0 && a[3]&15 != 0 {
		return false
	}
	if queryType(q) == 1 || queryType(q) == 28 {
		chain := map[string]bool{}
		for cursor := strings.ToLower(name); cursor != ""; cursor = aliases[cursor] {
			if chain[cursor] || len(chain) >= 32 {
				return false
			}
			chain[cursor] = true
		}
		for _, owner := range owners {
			if !chain[owner] {
				return false
			}
		}
	}
	return off == len(a)
}
