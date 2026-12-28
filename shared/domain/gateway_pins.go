package domain

import (
	"errors"
	"fmt"
	"net/netip"
)

// GatewayBinding is a verified lease for the fixed-exit subset of a plan.
// Zero on a layer means inherit. Callers must validate the ingress and lease
// before compiling, and replace the snapshot on lease or permission changes.
type GatewayBinding struct {
	LAN, Device                        string
	Source                             netip.Addr
	DefaultExit, GroupExit, DeviceExit uint64
	Deny                               bool
}

type gatewayOrigin struct {
	lan string
	ip  netip.Addr
}

type GatewayPin struct {
	Exit uint64
	View string
}

// GatewayPins is immutable after construction. A miss on this restricted
// ingress must never be interpreted as permission to use the automatic pool.
type GatewayPins struct {
	byOrigin map[gatewayOrigin]GatewayPin
}

var (
	ErrSourceAmbiguous  = errors.New("SOURCE_AMBIGUOUS")
	ErrExitUnauthorized = errors.New("EXIT_UNAUTHORIZED")
	ErrPinUnsupported   = errors.New("EXIT_PIN_UNSUPPORTED")
)

// NewGatewayPins accepts only explicit, already authorized fixed bindings.
// revision must change on every policy, identity, or authorization change.
func NewGatewayPins(revision uint64, bindings []GatewayBinding) (*GatewayPins, error) {
	if revision == 0 || len(bindings) == 0 {
		return nil, ErrPinUnsupported
	}
	p := &GatewayPins{byOrigin: make(map[gatewayOrigin]GatewayPin, len(bindings))}
	devices := make(map[string]uint64)
	for i, b := range bindings {
		if b.LAN == "" || b.Device == "" || !b.Source.Is4() || !b.Source.IsGlobalUnicast() {
			return nil, ErrSourceAmbiguous
		}
		key := gatewayOrigin{b.LAN, b.Source}
		if _, exists := p.byOrigin[key]; exists {
			return nil, ErrSourceAmbiguous
		}
		exit := b.DeviceExit
		if exit == 0 {
			exit = b.GroupExit
		}
		if exit == 0 {
			exit = b.DefaultExit
		}
		if b.Deny || exit == 0 {
			return nil, ErrExitUnauthorized
		}
		if prev, ok := devices[b.Device]; ok && prev != exit {
			return nil, ErrSourceAmbiguous
		}
		devices[b.Device] = exit
		p.byOrigin[key] = GatewayPin{Exit: exit, View: fmt.Sprintf("%d/%d/%d", revision, i, exit)}
	}
	return p, nil
}

func (p *GatewayPins) Lookup(lan string, source netip.Addr) (GatewayPin, bool) {
	if p == nil {
		return GatewayPin{}, false
	}
	pin, ok := p.byOrigin[gatewayOrigin{lan, source}]
	return pin, ok
}

// DriverPins projects a snapshot onto a single TUN that preserves source IP.
// Even if two overlapping LANs currently use the same exit, their identities
// cannot be recovered on that TUN. Refuse the whole projection in that case.
func (p *GatewayPins) DriverPins(preservesSource bool, authorized map[uint64]bool) (map[netip.Addr]uint64, error) {
	if p == nil || len(p.byOrigin) == 0 || !preservesSource {
		return nil, ErrPinUnsupported
	}
	out := make(map[netip.Addr]uint64, len(p.byOrigin))
	for k, pin := range p.byOrigin {
		if _, exists := out[k.ip]; exists {
			return nil, ErrSourceAmbiguous
		}
		if !authorized[pin.Exit] {
			return nil, ErrExitUnauthorized
		}
		out[k.ip] = pin.Exit
	}
	return out, nil
}
