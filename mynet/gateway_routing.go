package mynet

import (
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

// GatewayRoute is a verified local assignment, not a cloud policy or an API DTO.
// Exit is a decimal node ID. The empty string retains the automatic pool.
type GatewayRoute struct {
	LAN, Source, MAC, Scope, Exit string
	Deny                          bool
	Targets                       []string
}

type GatewayRoutingPlan struct {
	SmartPrefixes      []string
	ConfDir, TunDevice string
	Fwmark             int
	Routes             []GatewayRoute
	Authorized         map[string]bool
	DNSPins            map[string]string
}

var gatewayDeviceName = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}$`)

func gatewaySource(s string) (netip.Addr, error) {
	a, err := netip.ParseAddr(s)
	if err != nil || !a.Is4() || !a.IsGlobalUnicast() || a.As4()[0] == 0 || a.String() != s {
		return netip.Addr{}, domain.ErrSourceAmbiguous
	}
	return a, nil
}

func gatewaySetName(ip netip.Addr) string {
	return fmt.Sprintf("gw_%x", ip.As4())
}

func gatewayReset(table string) string {
	return "add table inet " + table + "\ndelete table inet " + table + "\n"
}

func gatewayCompile(p GatewayRoutingPlan) (string, map[string]string, error) {
	const table = "mynet_gateway"
	pins := make(map[string]string)
	if len(p.Routes)+len(p.DNSPins) == 0 {
		return gatewayReset(table), pins, nil
	}
	if len(p.Routes)+len(p.DNSPins) > 256 || !gatewayDeviceName.MatchString(p.TunDevice) || domain.ValidateTunDevice(p.TunDevice) != nil || p.Fwmark <= 0 || uint64(p.Fwmark) > 0xffffffff {
		return "", nil, domain.ErrPinUnsupported
	}
	var rules strings.Builder
	emit := func(format string, args ...any) { fmt.Fprintf(&rules, format+"\n", args...) }
	emit("%sadd table inet %s", gatewayReset(table), table)
	emit("add chain inet mynet_gateway classify { type filter hook prerouting priority -149; policy accept; }")
	emit("add chain inet mynet_gateway dns_identity { type filter hook input priority -149; policy accept; }")
	emit("add chain inet mynet_gateway guard { type filter hook forward priority -149; policy accept; }")
	emit("add chain inet mynet_gateway verify_src { type filter hook postrouting priority 101; policy accept; }")
	rule := func(chain, expr string) { emit("add rule inet mynet_gateway %s %s", chain, expr) }
	mark := fmt.Sprintf("0x%x", p.Fwmark)
	tun := strconv.Quote(p.TunDevice)
	if len(p.SmartPrefixes) > 0 {
		for _, s := range p.SmartPrefixes {
			a, e := netip.ParsePrefix(s)
			if e != nil || !a.Addr().Is4() || a.Bits() == 0 {
				return "", nil, domain.ErrPinUnsupported
			}
		}
		emit("add set inet mynet_gateway region { type ipv4_addr; flags interval; auto-merge; }")
		emit("add element inet mynet_gateway region { %s }", strings.Join(p.SmartPrefixes, ", "))
	}
	seen := map[string]bool{}
	addPin := func(src, exit string) error {
		id, e := strconv.ParseUint(exit, 10, 64)
		if e != nil || id == 0 || strconv.FormatUint(id, 10) != exit || !p.Authorized[exit] {
			return domain.ErrExitUnauthorized
		}
		pins[src] = exit
		// A source NAT in front of TUN would erase the only driver identity.
		rule("verify_src", "oifname "+tun+" ct direction original ct original ip saddr "+src+" ip saddr != "+src+" counter drop")
		return nil
	}

	// Leave LAN-local management and DHCP reachable. Guard applies to
	// forwarded traffic only, including packets whose mark was cleared later.
	rule("classify", "ct direction reply return")
	rule("classify", "fib daddr type { local, broadcast, multicast } return")
	// Check both directions of the binding before any per-address return.
	// A restricted MAC may have several verified addresses. A newly leased
	// address must wait for reconciliation, even if it is otherwise unclaimed.
	type binding struct{ lan, mac string }
	allowed := map[binding][]string{}
	var ordered []binding
	macs := map[string]string{}
	for _, r := range p.Routes {
		_, e := gatewaySource(r.Source)
		if e != nil || seen[r.Source] || !gatewayDeviceName.MatchString(r.LAN) || r.LAN == "lo" || r.LAN == p.TunDevice {
			return "", nil, domain.ErrSourceAmbiguous
		}
		seen[r.Source] = true
		if r.MAC == "" {
			if r.Deny || r.Exit != "" || r.Scope != "local" && r.Scope != "smart" {
				return "", nil, domain.ErrSourceAmbiguous
			}
			continue
		}
		hw, err := net.ParseMAC(r.MAC)
		if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
			return "", nil, domain.ErrSourceAmbiguous
		}
		macs[r.Source] = hw.String()
		if !r.Deny && r.Exit == "" && (r.Scope == "local" || r.Scope == "smart") {
			continue
		}
		key := binding{r.LAN, hw.String()}
		if allowed[key] == nil {
			ordered = append(ordered, key)
		}
		allowed[key] = append(allowed[key], r.Source)
	}
	for _, k := range ordered {
		rule("guard", "iifname "+strconv.Quote(k.lan)+" ether saddr "+k.mac+" ip saddr != { "+strings.Join(allowed[k], ", ")+" } counter drop")
	}
	for _, r := range p.Routes {
		src := netip.MustParseAddr(r.Source) // validated above
		lan := "iifname " + strconv.Quote(r.LAN)
		base := lan + " ip saddr " + r.Source
		if mac := macs[r.Source]; mac != "" {
			// The protected resolver also accepts redirected public DNS.
			// Do not let a different VLAN reuse this address's DNS view.
			rule("dns_identity", "iifname != "+strconv.Quote(r.LAN)+" ip saddr "+r.Source+" meta l4proto { udp, tcp } th dport { 15353, 15354 } counter drop")
			rule("guard", base+" ether saddr != "+mac+" counter drop")
			if r.Deny || r.Exit != "" || r.Scope != "local" {
				// Do not let an unhandled address family bypass a restricted plan.
				rule("guard", lan+" ether saddr "+mac+" meta nfproto ipv6 counter drop")
			}
		}
		if r.Deny {
			rule("guard", base+" counter drop")
			continue
		}
		if r.Exit != "" {
			if r.Scope == "local" {
				return "", nil, domain.ErrExitUnauthorized
			}
			if e := addPin(r.Source, r.Exit); e != nil {
				return "", nil, e
			}
			rule("guard", "iifname != "+strconv.Quote(r.LAN)+" ip saddr "+r.Source+" counter drop")
		}
		// Do not override management or RFC1918/LAN traffic. Clearing the
		// MyNet mark here also cancels an inverted global baseline.
		private := "ip daddr { 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 }"
		rule("classify", base+" "+private+" meta mark "+mark+" meta mark set 0 return")
		rule("classify", base+" "+private+" return")
		rule("guard", base+" "+private+" return")
		local := "meta mark " + mark + " meta mark set 0 return"
		proxy := "meta mark set " + mark + " return"
		guard := "oifname != " + tun + " counter drop"
		switch r.Scope {
		case "local":
			rule("classify", base+" "+local)
			rule("guard", base+" oifname "+tun+" counter drop")
		case "smart":
			if len(p.SmartPrefixes) > 0 {
				rule("classify", base+" ip daddr @region "+proxy)
				if r.Exit != "" {
					// The mark may be cleared after prerouting.
					rule("guard", base+" ip daddr @region "+guard)
				}
			}
			if r.Exit != "" {
				rule("guard", base+" meta mark "+mark+" "+guard)
			}
		case "all_external":
			rule("classify", base+" "+proxy)
			rule("guard", base+" "+guard)
		case "only_list", "except_list":
			if len(r.Targets) > 256 {
				return "", nil, domain.ErrPinUnsupported
			}
			name := gatewaySetName(src)
			emit("add set inet mynet_gateway %s { type ipv4_addr; flags timeout; size 4096; }", name)
			matches := []string{"ip daddr @" + name}
			for _, v := range r.Targets {
				if !strings.Contains(v, "/") {
					v += "/32"
				}
				netw, e := netip.ParsePrefix(v)
				if e != nil || !netw.Addr().Is4() || netw.Bits() == 0 || netw != netw.Masked() {
					return "", nil, fmt.Errorf("invalid target %q", v)
				}
				matches = append(matches, "ip daddr "+netw.String())
			}
			for _, match := range matches {
				b := base + " " + match
				if r.Scope == "only_list" {
					rule("classify", b+" "+proxy)
					rule("guard", b+" "+guard)
				} else {
					rule("classify", b+" "+local)
					rule("classify", b+" return")
					rule("guard", b+" oifname "+tun+" counter drop")
				}
				rule("guard", b+" return")
			}
			if r.Scope == "only_list" {
				rule("classify", base+" "+local)
				rule("guard", base+" oifname "+tun+" counter drop")
			} else {
				rule("classify", base+" "+proxy)
				rule("guard", base+" "+guard)
			}
		default:
			return "", nil, fmt.Errorf("unknown gateway scope %q", r.Scope)
		}
	}
	if len(p.DNSPins) > 0 {
		emit("add chain inet mynet_gateway dns_route { type route hook output priority -149; policy accept; }")
		emit("add chain inet mynet_gateway dns_guard { type filter hook output priority 50; policy accept; }")
		for _, src := range sortedGatewayPins(p.DNSPins) {
			if _, e := gatewaySource(src); e != nil || seen[src] {
				return "", nil, domain.ErrSourceAmbiguous
			}
			if e := addPin(src, p.DNSPins[src]); e != nil {
				return "", nil, e
			}
			// The alias belongs to local DNS sockets only.
			rule("guard", "ip saddr "+src+" counter drop")
			rule("dns_route", "ip saddr "+src+" meta mark set "+mark)
			rule("dns_guard", "ip saddr "+src+" oifname != "+tun+" counter drop")
		}
	}
	return rules.String(), pins, nil
}

func sortedGatewayPins(m map[string]string) []string {
	src := make([]string, 0, len(m))
	for s := range m {
		src = append(src, s)
	}
	sort.Strings(src)
	return src
}
