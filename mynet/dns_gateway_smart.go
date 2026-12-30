package mynet

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared"
)

// SmartDNSPlan is a local projection. Source addresses must have been
// authenticated at the firewall before they can be used as lookup keys.
type SmartDNSPlan struct {
	Trial            string                    `json:"trial,omitempty"`
	Until            int64                     `json:"until,omitempty"`
	Generation       uint64                    `json:"generation"`
	Listen           string                    `json:"listen"`
	ProtectedListen  string                    `json:"protected_listen"`
	Local            []string                  `json:"local,omitempty"`
	Trusted          []string                  `json:"trusted,omitempty"`
	ProtectedLAN     []string                  `json:"protected_lan,omitempty"`
	PrivateDomains   []string                  `json:"private_domains,omitempty"`
	PrivateUpstreams []string                  `json:"private_upstreams,omitempty"`
	Sources          map[string]SmartDNSSource `json:"sources"`
	AllowLocal       bool                      `json:"allow_local,omitempty"`
}

type SmartDNSSource struct {
	View    string   `json:"view"`
	Bind    string   `json:"bind,omitempty"`
	Scope   string   `json:"scope,omitempty"`
	Deny    bool     `json:"deny,omitempty"`
	Trusted bool     `json:"trusted,omitempty"`
	Direct  []string `json:"direct,omitempty"`
	Proxied []string `json:"proxied,omitempty"`
}

type SmartDNSStatus struct {
	Generation  uint64           `json:"generation"`
	Ready       bool             `json:"ready"`
	UpdatedAt   int64            `json:"updated_at"`
	Health      []SmartDNSHealth `json:"health"`
	CacheHits   uint64           `json:"cache_hits"`
	CacheMisses uint64           `json:"cache_misses"`
}

func smartPlanPath() string { return filepath.Join(ProxyStateDir(), "smart_dns.json") }
func smartStatusPath() string {
	return filepath.Join(shared.VarDir(), "proxy", "smart_dns_status.json")
}

func smartWrite(path string, data any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	if len(raw) > 2<<20 {
		return errors.New("smart DNS projection exceeds 2 MiB")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".smart-dns-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(raw)
	durable := path != smartStatusPath()
	if durable && err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil || !durable {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func ReadSmartDNSPlan() (SmartDNSPlan, error) {
	var plan SmartDNSPlan
	raw, e := os.ReadFile(smartPlanPath())
	if e != nil {
		return plan, e
	}
	if len(raw) > 2<<20 {
		return plan, errors.New("smart DNS projection exceeds 2 MiB")
	}
	if e = json.Unmarshal(raw, &plan); e != nil {
		return plan, e
	}
	return plan, plan.Validate()
}

func SaveSmartDNSPlan(p SmartDNSPlan) error {
	if e := p.Validate(); e != nil {
		return e
	}
	return smartWrite(smartPlanPath(), p)
}

func RemoveSmartDNSPlan() error {
	e := os.Remove(smartPlanPath())
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	e = os.Remove(smartStatusPath())
	if os.IsNotExist(e) {
		return nil
	}
	return e
}
func LoadSmartDNSStatus() (SmartDNSStatus, error) {
	var st SmartDNSStatus
	raw, e := os.ReadFile(smartStatusPath())
	if e != nil {
		return st, e
	}
	if e = json.Unmarshal(raw, &st); e != nil {
		return st, e
	}
	p, e := ReadSmartDNSPlan()
	if e != nil || p.Generation != st.Generation || !st.Ready || time.Now().Unix()-st.UpdatedAt > 15 || st.UpdatedAt > time.Now().Unix()+1 {
		st.Ready = false
		return st, errors.New("smart DNS not ready for current generation")
	}
	return st, nil
}

func smartDNSAddr(s string) (netip.AddrPort, error) {
	if ip, e := netip.ParseAddr(s); e == nil {
		return netip.AddrPortFrom(ip.Unmap(), 53), nil
	}
	return netip.ParseAddrPort(normalizeObservedUpstream(s))
}
func smartDomain(s string) bool {
	_, e := blockDomain(s)
	return e == nil && !strings.ContainsAny(s, "/*@")
}

func (p SmartDNSPlan) Validate() error {
	a, e := netip.ParseAddrPort(p.Listen)
	b, f := netip.ParseAddrPort(p.ProtectedListen)
	if p.Generation == 0 || e != nil || f != nil || !a.Addr().Is4() || !b.Addr().Is4() || a.Port() == b.Port() || a.Port() == 0 || b.Port() == 0 || a.Addr().IsMulticast() || b.Addr().IsMulticast() {
		return errors.New("invalid smart DNS listeners or generation")
	}
	if len(p.ProtectedLAN) > 64 {
		return errors.New("too many protected LAN prefixes")
	}
	for _, s := range p.ProtectedLAN {
		prefix, e := netip.ParsePrefix(s)
		if e != nil || !prefix.Addr().Is4() || prefix.Bits() == 0 || prefix != prefix.Masked() {
			return errors.New("invalid protected LAN")
		}
	}
	if len(p.Sources) > 4096 || len(p.PrivateDomains) > 256 {
		return errors.New("smart DNS limits exceeded")
	}
	for _, domain := range p.PrivateDomains {
		if !smartDomain(domain) && (strings.Contains(domain, ".") || !smartDomain(domain+".invalid")) {
			return errors.New("invalid private DNS suffix")
		}
	}
	binds := map[string]bool{}
	for k, v := range p.Sources {
		ip, e := netip.ParseAddr(k)
		if e != nil || !ip.Is4() || !ip.IsGlobalUnicast() || (!v.Deny && (v.View == "" || len(v.View) > 256)) {
			return errors.New("invalid smart DNS source")
		}
		if v.Bind != "" {
			addr, e := netip.ParseAddr(v.Bind)
			if e != nil || !addr.Is4() || !addr.IsGlobalUnicast() {
				return errors.New("invalid smart DNS exit binding")
			}
			if _, exists := p.Sources[v.Bind]; exists {
				return errors.New("resolver address overlaps device")
			}
			binds[v.Bind] = true
		}
		switch v.Scope {
		case "", "local", "smart", "all_external", "only_list", "except_list":
		default:
			return errors.New("unknown smart DNS scope")
		}
		if len(v.Direct)+len(v.Proxied) > 1024 {
			return errors.New("smart DNS rule limit exceeded")
		}
		for _, domains := range [][]string{v.Direct, v.Proxied} {
			for _, name := range domains {
				if !smartDomain(name) {
					return errors.New("invalid DNS rule")
				}
			}
		}
	}
	if len(binds) > 64 {
		return errors.New("too many resolver bindings")
	}
	for _, pool := range []string{"local", "trusted", "private"} {
		eps := p.Local
		if pool == "trusted" {
			eps = p.Trusted
		}
		if pool == "private" {
			eps = p.PrivateUpstreams
		}
		if len(eps) > 8 {
			return errors.New("too many DNS endpoints")
		}
		for _, ep := range eps {
			if _, e := p.endpoint(ep, pool); e != nil {
				return e
			}
		}
	}
	return nil
}

func (p SmartDNSPlan) endpoint(ep, pool string) (string, error) {
	if strings.HasPrefix(ep, "https://") {
		u, e := url.Parse(ep)
		if e != nil || u.User != nil || u.Hostname() == "" || u.Fragment != "" || u.RawQuery != "" || u.Path == "" || pool == "private" || len(ep) > 512 {
			return "", errors.New("invalid DNS HTTPS endpoint")
		}
		if u.Port() != "" && u.Port() != "443" {
			return "", errors.New("DoH requires port 443")
		}
		if ip, e := netip.ParseAddr(u.Hostname()); e == nil {
			if !ip.Is4() || !smartPublicIP(ip) {
				return "", errors.New("invalid trusted DNS address")
			}
		} else if !smartDomain(u.Hostname()) || smartPrivateName(u.Hostname(), p.PrivateDomains) {
			return "", errors.New("invalid trusted DNS hostname")
		}
		return ep, nil
	}
	ap, e := smartDNSAddr(ep)
	if e != nil || !ap.Addr().Is4() || ap.Port() == 0 || !(ap.Addr().IsGlobalUnicast() || ap.Addr().IsLoopback()) {
		return "", errors.New("invalid DNS endpoint")
	}
	for _, addr := range []string{p.Listen, p.ProtectedListen} {
		listen, e := netip.ParseAddrPort(addr)
		if e != nil || ap.Port() == listen.Port() && (listen.Addr().IsUnspecified() || listen.Addr() == ap.Addr()) {
			return "", errors.New("DNS_LOOP")
		}
	}
	if ap.Port() == 53 && !ap.Addr().IsLoopback() {
		if ips, e := net.InterfaceAddrs(); e == nil {
			for _, ip := range ips {
				if prefix, e := netip.ParsePrefix(ip.String()); e == nil && prefix.Addr().Unmap() == ap.Addr() {
					return "", errors.New("DNS_LOOP")
				}
			}
		}
	}
	if pool == "private" {
		if !ap.Addr().IsLoopback() && !ap.Addr().IsPrivate() {
			return "", errors.New("private resolver must be local")
		}
		if ap.Addr() == netip.MustParseAddr("127.0.0.1") && ap.Port() == 53 {
			if raw, _ := os.ReadFile(DefaultGatewayDnsmasqConfPath()); bytes.Contains(raw, []byte(gatewayTakeoverMarker)) {
				return "", errors.New("DNS_LOOP")
			}
		}
		return ap.String(), nil
	}
	if ap.Addr().IsLoopback() && ap.Port() == 53 {
		return "", errors.New("DNS_LOOP")
	}
	protected := false
	for _, ip := range cleanDNSCleanupList() {
		if ap.Addr().String() == ip {
			protected = true
			break
		}
	}
	if pool == "trusted" || ap.Port() == 53 && protected {
		if ap.Port() != 53 {
			return "", errors.New("trusted DNS requires HTTPS")
		}
		switch ap.Addr().String() {
		case "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112":
			return "https://" + ap.Addr().String() + "/dns-query", nil
		default:
			return "", errors.New("trusted DNS requires an authenticated HTTPS endpoint")
		}
	}
	return ap.String(), nil
}

func smartPublicIP(addr netip.Addr) bool {
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate() && !netip.MustParsePrefix("100.64.0.0/10").Contains(addr) && !netip.MustParsePrefix("198.18.0.0/15").Contains(addr)
}

func smartPrivateName(name string, suffixes []string) bool {
	name = normalizeDomainName(name)
	if !strings.Contains(name, ".") || smartMatches(name, suffixes) || smartMatches(name, []string{"lan", "home.arpa", "local", "localhost", "internal", "ip6.arpa", "in-addr.arpa", "invalid", "onion"}) {
		return true
	}
	return false
}
func smartMatches(name string, suffixes []string) bool {
	for _, s := range suffixes {
		s = strings.TrimSuffix(normalizeDomainName(s), ".")
		if name == s || strings.HasSuffix(name, "."+s) {
			return true
		}
	}
	return false
}

func (p SmartDNSPlan) pools() map[string][]string {
	pools := map[string][]string{}
	add := func(name, ep string) {
		if len(pools[name]) >= 8 {
			return
		}
		value, err := p.endpoint(ep, name)
		if err != nil {
			return
		}
		for _, old := range pools[name] {
			if old == value {
				return
			}
		}
		pools[name] = append(pools[name], value)
	}
	for _, ep := range p.Local {
		add("local", ep)
	}
	if len(p.Local) == 0 {
		addrs, _ := net.InterfaceAddrs()
		own := map[string]bool{}
		for _, a := range addrs {
			ip, _, e := net.ParseCIDR(a.String())
			if e == nil {
				own[ip.String()] = true
			}
		}
		for _, ep := range DetectDnsmasqUpstreams() {
			ap, e := smartDNSAddr(ep)
			if e != nil || ap.Port() == 53 && (ap.Addr().IsLoopback() || own[ap.Addr().String()]) {
				continue
			}
			add("local", ep)
		}
	}
	for _, ep := range p.Trusted {
		add("trusted", ep)
	}
	if len(p.Trusted) == 0 {
		add("trusted", "https://1.1.1.1/dns-query")
		add("trusted", "https://8.8.8.8/dns-query")
	}
	for _, ep := range p.PrivateUpstreams {
		add("private", ep)
	}
	if len(p.PrivateUpstreams) == 0 {
		for _, ep := range pools["local"] {
			add("private", ep)
		}
	}
	return pools
}

func smartBindKey(bind, pool, endpoint string) string {
	return fmt.Sprintf("%s/%s/%s", bind, pool, endpoint)
}
func smartEndpointLabel(ep string) string {
	if u, e := url.Parse(ep); e == nil && u.Scheme == "https" {
		return "https://" + u.Host
	}
	if a, e := smartDNSAddr(ep); e == nil {
		return net.JoinHostPort(a.Addr().String(), strconv.Itoa(int(a.Port())))
	}
	return "invalid"
}
