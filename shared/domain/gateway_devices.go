package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// GatewayDevice is local evidence only. A MAC, a DHCP name or a reused IP
// alone must never authorize a fixed exit. Timestamps are Unix seconds.
type GatewayDevice struct {
	DeviceID     string   `json:"device_id"`
	LANID        string   `json:"lan_id"`
	Alias        string   `json:"alias"`
	MAC          string   `json:"mac"`
	Evidence     string   `json:"evidence"`
	Addresses    []string `json:"addresses"`
	ObservedAt   int64    `json:"observed_at"`
	ValidUntil   int64    `json:"valid_until"`
	BindingEpoch string   `json:"binding_epoch"`
	Conflict     bool     `json:"conflict"`
	Verified     bool     `json:"verified"`
}

type GatewayGroup struct {
	GroupID   string `json:"group_id"`
	Name      string `json:"name"`
	PolicyRef string `json:"policy_ref"`
}

type GatewayAssignment struct {
	DeviceID  string `json:"device_id"`
	GroupID   string `json:"group_id,omitempty"`
	PolicyRef string `json:"policy_ref"`
	Alias     string `json:"alias,omitempty"`
}

var gatewayObjectID = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,95}$`)

func gatewayLabel(s string) bool {
	return s != "" && strings.TrimSpace(s) == s && utf8.ValidString(s) &&
		utf8.RuneCountInString(s) <= 64 && strings.IndexFunc(s, unicode.IsControl) < 0
}

// ValidateGatewayGroups validates one complete replacement, including moves
// and deletions. Offline assignments survive as long as their references do.
func ValidateGatewayGroups(groups []GatewayGroup, assignments []GatewayAssignment, policies map[string]bool) error {
	if len(groups) > 128 || len(assignments) > 4096 {
		return fmt.Errorf("最多管理 128 个设备组和 4096 台设备")
	}
	valid := func(ref string) bool { return ref == "inherit" || (ref != "" && policies[ref]) }
	ids, names := map[string]bool{}, map[string]bool{}
	for _, g := range groups {
		name := strings.ToLower(g.Name)
		if !gatewayObjectID.MatchString(g.GroupID) || ids[g.GroupID] || !gatewayLabel(g.Name) || names[name] {
			return fmt.Errorf("设备组编号或名称无效或重复")
		}
		if !valid(g.PolicyRef) {
			return fmt.Errorf("设备组引用了未知方案")
		}
		ids[g.GroupID], names[name] = true, true
	}
	assigned := map[string]bool{}
	for _, a := range assignments {
		if !gatewayObjectID.MatchString(a.DeviceID) || assigned[a.DeviceID] {
			return fmt.Errorf("设备编号无效或重复")
		}
		if a.GroupID != "" && !ids[a.GroupID] {
			return fmt.Errorf("设备仍引用已删除的组")
		}
		if !valid(a.PolicyRef) || (a.Alias != "" && !gatewayLabel(a.Alias)) {
			return fmt.Errorf("设备方案或别名无效")
		}
		assigned[a.DeviceID] = true
	}
	return nil
}

// ResolveGatewayPolicy is called after snapshot validation and ACL checks.
// It selects a whole policy. Group changes never override explicit choices.
func ResolveGatewayPolicy(deviceID, defaultPolicy string, groups []GatewayGroup, assignments []GatewayAssignment) (policyRef, source string) {
	for _, a := range assignments {
		if a.DeviceID != deviceID {
			continue
		}
		if a.PolicyRef != "" && a.PolicyRef != "inherit" {
			return a.PolicyRef, "device"
		}
		if a.GroupID != "" {
			for _, g := range groups {
				if g.GroupID == a.GroupID && g.PolicyRef != "" && g.PolicyRef != "inherit" {
					return g.PolicyRef, "group"
				}
			}
		}
		break
	}
	return defaultPolicy, "default"
}

// GatewayObservation is populated by the system executor, never a UI request.
// A permanent entry is an administrator-configured neighbour binding.
type GatewayObservation struct {
	LAN, IP, MAC, Hostname string
	LeaseUntil             int64
	Neighbor               string
}

func gatewayDigest(parts ...string) string {
	hash := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(hash[:16])
}

// BuildGatewayDevices merges observations independently of file/table order.
// Conflicting views are displayed but are never eligible for compilation.
// Every runtime address must be refreshed at least once per minute.
func BuildGatewayDevices(scope string, now int64, observations []GatewayObservation) ([]GatewayDevice, error) {
	if scope == "" || now <= 0 || len(observations) > 16384 {
		return nil, fmt.Errorf("设备发现作用域、时间或记录数量无效")
	}
	type evidence struct {
		lease             int64
		active, permanent bool
	}
	type device struct {
		GatewayDevice
		ips map[string]*evidence
	}
	devs := map[string]*device{}
	owners := map[gatewayOrigin]*device{}
	for _, obs := range observations {
		ip, err := netip.ParseAddr(obs.IP)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || !sourceInterface.MatchString(obs.LAN) || obs.LAN == "lo" {
			continue
		}
		hw, err := net.ParseMAC(obs.MAC)
		if err != nil || len(hw) != 6 || hw[0]&1 != 0 || hw.String() == "00:00:00:00:00:00" {
			continue
		}
		switch obs.Neighbor {
		case "REACHABLE", "PERMANENT", "STALE", "DELAY", "PROBE":
		default:
			if obs.LeaseUntil <= now {
				continue
			}
		}
		id := "dev_" + gatewayDigest(scope, obs.LAN, hw.String())
		d := devs[id]
		if d == nil {
			d = &device{GatewayDevice: GatewayDevice{
				DeviceID: id, LANID: obs.LAN, MAC: hw.String(), ObservedAt: now,
				Verified: true, ValidUntil: now + 60,
			}, ips: map[string]*evidence{}}
			devs[id] = d
		}
		origin := gatewayOrigin{obs.LAN, ip}
		if other := owners[origin]; other != nil && other != d {
			d.Conflict, other.Conflict = true, true
		}
		owners[origin] = d
		e := d.ips[obs.IP]
		if e == nil {
			e = &evidence{}
			d.ips[obs.IP] = e
			d.Addresses = append(d.Addresses, obs.IP)
		}
		e.active = e.active || obs.Neighbor == "REACHABLE" || obs.Neighbor == "STALE" || obs.Neighbor == "DELAY"
		e.permanent = e.permanent || obs.Neighbor == "PERMANENT"
		if obs.LeaseUntil > now {
			if e.lease == 0 || obs.LeaseUntil < e.lease {
				e.lease = obs.LeaseUntil
			}
			if obs.Hostname != "*" && gatewayLabel(obs.Hostname) && (d.Alias == "" || obs.Hostname < d.Alias) {
				d.Alias = obs.Hostname
			}
		}
	}
	out := make([]GatewayDevice, 0, len(devs))
	for _, d := range devs {
		sort.Strings(d.Addresses)
		epoch := []string{d.DeviceID}
		var hasLease, hasNeighbor, hasStatic bool
		for _, addr := range d.Addresses {
			e := d.ips[addr]
			hasLease = hasLease || e.lease > 0
			hasNeighbor = hasNeighbor || e.active
			hasStatic = hasStatic || e.permanent
			if e.lease > 0 && e.lease < d.ValidUntil {
				d.ValidUntil = e.lease
			}
			if !e.permanent && !(e.active && e.lease > now) {
				d.Verified = false
			}
			epoch = append(epoch, fmt.Sprintf("%s/%d/%t/%t", addr, e.lease, e.active, e.permanent))
		}
		switch {
		case d.Conflict:
			d.Evidence = "conflict"
			d.Verified = false
		case hasStatic && d.Verified:
			d.Evidence = "static"
		case hasLease && hasNeighbor && d.Verified:
			d.Evidence = "dhcp+neighbor"
		case hasLease:
			d.Evidence = "dhcp"
		default:
			d.Evidence = "neighbor"
		}
		d.BindingEpoch = gatewayDigest(append(epoch, d.Evidence)...)
		out = append(out, d.GatewayDevice)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].DeviceID < out[j].DeviceID })
	return out, nil
}
