//go:build linux && !android

package mynet

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
)

var gatewayApplyLock sync.Mutex

const gatewayPinMagic = "gateway-pins-v1"

func gatewayPinRecord(pins map[string]string) ([]byte, string, error) {
	var nonce [16]byte
	if _, e := rand.Read(nonce[:]); e != nil {
		return nil, "", e
	}
	token := hex.EncodeToString(nonce[:])
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s %d\n", gatewayPinMagic, token, len(pins))
	for _, src := range sortedGatewayPins(pins) {
		fmt.Fprintf(&b, "%s %s\n", src, pins[src])
	}
	return []byte(b.String()), token, nil
}

func gatewayOldPins(path string) (map[string]string, error) {
	m := map[string]string{}
	st, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() || st.Size() > 12000 {
		return nil, domain.ErrPinUnsupported
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	head := strings.Fields(lines[0])
	if len(head) != 3 || head[0] != gatewayPinMagic || len(head[1]) != 32 || head[2] != strconv.Itoa(len(lines)-1) {
		return nil, domain.ErrPinUnsupported
	}
	for _, line := range lines[1:] {
		fields := strings.Fields(line)
		if len(fields) != 2 || m[fields[0]] != "" {
			return nil, domain.ErrPinUnsupported
		}
		if _, e := gatewaySource(fields[0]); e != nil {
			return nil, e
		}
		m[fields[0]] = fields[1]
	}
	return m, nil
}

func gatewayPublishPins(path string, pins map[string]string) error {
	data, token, e := gatewayPinRecord(pins)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".gateway-pins-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	if ec := f.Close(); e == nil {
		e = ec
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) {
		if b, e := os.ReadFile(path + ".ack"); e == nil && strings.TrimSpace(string(b)) == token {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("%w: GNB did not acknowledge gateway.pins", domain.ErrPinUnsupported)
}

func gatewayStagePins(old, next map[string]string) string {
	affected := map[string]string{}
	for src, id := range old {
		if next[src] != id {
			affected[src] = id
		}
	}
	for src, id := range next {
		if old[src] != id {
			affected[src] = id
		}
	}
	if len(affected) == 0 {
		return ""
	}
	addrs := strings.Join(sortedGatewayPins(affected), ", ")
	var b strings.Builder
	// Append to an interrupted transition guard. All generations are retired
	// together by the final successful nft transaction.
	b.WriteString("add table inet mynet_gateway_hold\n")
	for _, hook := range []string{"forward", "output"} {
		fmt.Fprintf(&b, "add chain inet mynet_gateway_hold protect_%s { type filter hook %s priority -155; policy accept; }\n", hook, hook)
		fmt.Fprintf(&b, "add rule inet mynet_gateway_hold protect_%s ip saddr { %s } counter drop\n", hook, addrs)
	}
	return b.String()
}

const (
	gatewayDNSPinCIDR     = "198.18.254.0/24"
	gatewayDNSPinRulePrio = proxyPrio - 1
)

func gatewayPolicyTable() int {
	if policy := EffectiveProxyPolicy(); policy != nil {
		return policy.EffectiveTable()
	}
	return domain.DefaultProxyTable
}

func cleanupGatewayDNSPinRule() {
	table := gatewayPolicyTable()
	_, _ = runProxyFirewall(false, []string{"ip", "-4", "rule", "del", "from", gatewayDNSPinCIDR, "lookup", strconv.Itoa(table), "prio", strconv.Itoa(gatewayDNSPinRulePrio)}, "")
}

func ensureGatewayPolicyRoute(tun string, fwmark int, hasDNSPins bool) error {
	if fwmark == 0 {
		fwmark = domain.DefaultProxyFwmark
	}
	table := gatewayPolicyTable()
	if _, err := runProxyFirewall(false, []string{"ip", "-4", "route", "replace", "default", "dev", tun, "table", strconv.Itoa(table)}, ""); err != nil {
		return fmt.Errorf("gateway policy route: %w", err)
	}
	markHex := fmt.Sprintf("%#x", fwmark)
	rules, err := runProxyFirewall(false, []string{"ip", "-4", "rule", "show"}, "")
	if err != nil {
		return fmt.Errorf("gateway policy rule list: %w", err)
	}
	wantTable := fmt.Sprintf("lookup %d", table)
	hasMarkRule := false
	hasDNSRule := false
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "fwmark "+markHex) && strings.Contains(line, wantTable) {
			hasMarkRule = true
		}
		if strings.Contains(line, "from "+gatewayDNSPinCIDR) && strings.Contains(line, wantTable) {
			hasDNSRule = true
		}
	}
	if !hasMarkRule {
		if _, err := runProxyFirewall(false, []string{"ip", "-4", "rule", "add", "fwmark", markHex, "lookup", strconv.Itoa(table), "prio", strconv.Itoa(proxyPrio)}, ""); err != nil {
			return fmt.Errorf("gateway policy rule: %w", err)
		}
	}
	if hasDNSPins && !hasDNSRule {
		if _, err := runProxyFirewall(false, []string{"ip", "-4", "rule", "add", "from", gatewayDNSPinCIDR, "lookup", strconv.Itoa(table), "prio", strconv.Itoa(gatewayDNSPinRulePrio)}, ""); err != nil {
			return fmt.Errorf("gateway dns pin rule: %w", err)
		}
	} else if !hasDNSPins && hasDNSRule {
		cleanupGatewayDNSPinRule()
	}
	// Best-effort kernel forwarding & loose/disabled rp_filter for asymmetric TUN return traffic.
	_ = os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/all/rp_filter", []byte("0\n"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+tun+"/rp_filter", []byte("0\n"), 0644)
	return nil
}

func verifyGatewayPolicyRoute(tun string, fwmark int, hasDNSPins bool) error {
	if fwmark == 0 {
		fwmark = domain.DefaultProxyFwmark
	}
	table := gatewayPolicyTable()
	routes, err := runProxyFirewall(false, []string{"ip", "-4", "route", "show", "table", strconv.Itoa(table)}, "")
	if err != nil {
		return fmt.Errorf("gateway policy route missing: %w", err)
	}
	hasDefault := false
	for _, line := range strings.Split(routes, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "default ") && strings.Contains(line, "dev "+tun) {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		return fmt.Errorf("gateway policy route missing default dev %s in table %d", tun, table)
	}
	rules, err := runProxyFirewall(false, []string{"ip", "-4", "rule", "show"}, "")
	if err != nil {
		return fmt.Errorf("gateway policy rule check: %w", err)
	}
	markHex := fmt.Sprintf("%#x", fwmark)
	wantTable := fmt.Sprintf("lookup %d", table)
	hasMarkRule := false
	hasDNSRule := false
	for _, line := range strings.Split(rules, "\n") {
		if strings.Contains(line, "fwmark "+markHex) && strings.Contains(line, wantTable) {
			hasMarkRule = true
		}
		if strings.Contains(line, "from "+gatewayDNSPinCIDR) && strings.Contains(line, wantTable) {
			hasDNSRule = true
		}
	}
	if !hasMarkRule {
		return fmt.Errorf("gateway policy rule missing fwmark %s lookup %d", markHex, table)
	}
	if hasDNSPins && !hasDNSRule {
		return fmt.Errorf("gateway dns pin rule missing from %s lookup %d", gatewayDNSPinCIDR, table)
	}
	return nil
}

// ApplyGatewayRouting is called by the privileged single writer only.
// On a driver failure the changed sources stay closed until the caller
// restores a validated snapshot using this same function.
func ApplyGatewayRouting(p GatewayRoutingPlan) error {
	gatewayApplyLock.Lock()
	defer gatewayApplyLock.Unlock()
	batch, pins, e := gatewayCompile(p)
	if e != nil {
		return e
	}
	if !filepath.IsAbs(p.ConfDir) || filepath.Clean(p.ConfDir) == "/" {
		return domain.ErrPinUnsupported
	}
	path := filepath.Join(p.ConfDir, "gateway.pins")
	old, e := gatewayOldPins(path)
	if e != nil {
		return e
	}
	if len(p.Routes) > 0 || len(p.DNSPins) > 0 {
		if _, e = net.InterfaceByName(p.TunDevice); e != nil {
			return fmt.Errorf("gateway tunnel: %w", e)
		}
		seen := map[string]bool{}
		for _, r := range p.Routes {
			if !seen[r.LAN] {
				if _, e = net.InterfaceByName(r.LAN); e != nil {
					return fmt.Errorf("gateway LAN: %w", e)
				}
				seen[r.LAN] = true
			}
		}
		if e = ensureGatewayPolicyRoute(p.TunDevice, p.Fwmark, len(p.DNSPins) > 0); e != nil {
			return e
		}
	} else {
		cleanupGatewayDNSPinRule()
	}
	batch += gatewayReset("mynet_gateway_hold")
	if _, e = runProxyFirewall(false, []string{"nft", "-c", "-f", "-"}, batch); e != nil {
		return e
	}
	if stage := gatewayStagePins(old, pins); stage != "" {
		if _, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, stage); e != nil { // GUARD-OK smart-gateway dedicated nft table writer
			return e
		}
	}
	if len(old) != 0 || len(pins) != 0 {
		if e = gatewayPublishPins(path, pins); e != nil {
			return e
		}
	}
	_, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, batch) // GUARD-OK smart-gateway dedicated nft table writer
	return e
}

// GatewayRoutingAddTargets updates only the source's own dynamic set. A
// missing set is a hard error, never a fallback to a global destination set.
func GatewayRoutingAddTargets(source string, ips []string, ttl time.Duration) error {
	src, err := gatewaySource(source)
	if err != nil {
		return err
	}
	if ttl < time.Second || len(ips) == 0 || len(ips) > 128 {
		return domain.ErrPinUnsupported
	}
	if ttl > 24*time.Hour {
		ttl = 24 * time.Hour
	}
	var rows strings.Builder
	name := gatewaySetName(src)
	seen := map[netip.Addr]bool{}
	for _, s := range ips {
		a, e := gatewaySource(s)
		if e != nil {
			return e
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		// nft add is idempotent but does not refresh an existing timeout.
		// Replace in one transaction so readers never see an empty interval.
		fmt.Fprintf(&rows, "add element inet mynet_gateway %s { %s }\n", name, a)
		fmt.Fprintf(&rows, "delete element inet mynet_gateway %s { %s }\n", name, a)
		fmt.Fprintf(&rows, "add element inet mynet_gateway %s { %s timeout %ds }\n", name, a, ttl/time.Second)
	}
	gatewayApplyLock.Lock()
	defer gatewayApplyLock.Unlock()
	_, err = runProxyFirewall(false, []string{"nft", "-f", "-"}, rows.String()) // GUARD-OK smart-gateway dedicated nft set writer
	return err
}
