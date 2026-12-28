//go:build sglab && !android

package mynet

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mynet-club/mynet_agent/shared/domain"
	"testing"
)

// This fixture supplies two disposable GNB peers and their DoH trust anchors.
// The browser supplies the intent. Discovery, policy resolution, transaction
// journal, nftables, pin acknowledgement and packet forwarding are real.
type sgUIFixture struct {
	*sgContext
	round   int
	sockets []*net.UDPConn
}

func (x *sgUIFixture) plans(g domain.GatewayIntent) (GatewayRoutingPlan, SmartDNSPlan, error) {
	rp := GatewayRoutingPlan{ConfDir: x.dir + "/1", TunDevice: "p1561", Fwmark: 0x5300, Authorized: x.auth, DNSPins: map[string]string{}}
	dp := SmartDNSPlan{Generation: 1, Listen: "0.0.0.0:15353", ProtectedListen: "0.0.0.0:15354", Sources: map[string]SmartDNSSource{}, Trusted: []string{"https://203.0.113.55/dns-query"}, Local: []string{"192.168.99.1:5553"}}
	return x.compileSources(g, rp, dp)
}
func (x *sgUIFixture) inspect(g domain.GatewayIntent) (map[string]any, error) {
	if err := g.Validate(x.auth); err != nil {
		return nil, err
	}
	if _, _, err := x.plans(g); err != nil {
		return nil, err
	}
	return x.preview(g), nil
}
func (x *sgUIFixture) verify(g domain.GatewayIntent) error {
	if !g.Enabled {
		return nil
	}
	return sgNF("list", "table", "inet", "mynet_gateway")
}
func (x *sgUIFixture) probe(undo bool) error {
	path := fmt.Sprintf("%s/probe-%d", x.dir, x.round)
	if undo {
		path += "-revert"
	}
	if e := os.WriteFile(path, []byte("go"), 0600); e != nil {
		return e
	}
	if undo {
		path += "-undo"
	}
	for n := 0; n < 120; n++ {
		_, a := os.Stat(path + "-0")
		_, b := os.Stat(path + "-1")
		if a == nil && b == nil {
			fmt.Println("UI_TRAFFIC_PASS", x.round, "undo", undo)
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return fmt.Errorf("client probe failed round %d undo %t", x.round, undo)
}
func (x *sgUIFixture) apply(g domain.GatewayIntent, force bool) error {
	rp, dp, e := x.plans(g)
	if e != nil {
		return e
	}
	for _, s := range x.sockets {
		s.Close()
	}
	x.sockets = nil
	if !g.Enabled {
		if e = ApplyGatewayRouting(rp); e != nil {
			return e
		}
		if _, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, gatewayReset("mynet_gateway_dns")); e != nil {
			return e
		}
		if x.round > 0 {
			return x.probe(true)
		}
		return nil
	}
	// Map the allocated aliases to addresses already routed by the lab peers.
	aliases := map[string]string{"2": "192.168.99.21", "3": "192.168.99.22"}
	for ip, src := range dp.Sources {
		id := rp.DNSPins[src.Bind]
		if id == "" || src.Scope != "all_external" {
			return fmt.Errorf("scenario requires two fixed all_external policies")
		}
		src.Bind = aliases[id]
		dp.Sources[ip] = src
	}
	rp.DNSPins = map[string]string{}
	for _, src := range dp.Sources {
		for id, a := range aliases {
			if src.Bind == a {
				rp.DNSPins[a] = id
			}
		}
	}
	if e = ApplyGatewayRouting(rp); e != nil {
		return e
	}
	runtime := newSmartDNSRuntime(dp, nil)
	for id, bind := range aliases {
		raw, err := os.ReadFile(x.dir + "/ca" + id + ".der")
		if err != nil {
			return err
		}
		leaf, err := x509.ParseCertificate(raw)
		if err != nil {
			return err
		}
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		tr := runtime.transports[bind]
		if tr == nil {
			return fmt.Errorf("missing exit %s", id)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	for i := 0; i < 2; i++ {
		sock, err := net.ListenUDP("udp4", &net.UDPAddr{Port: 15353 + i})
		if err != nil {
			return err
		}
		x.sockets = append(x.sockets, sock)
		go runtime.udp(context.Background(), sock, i == 1)
	}
	if _, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, x.dnsRules(g, dp)); e != nil {
		return e
	}
	x.round++
	return x.probe(false)
}
func TestGatewayUILab(t *testing.T) {
	if os.Getenv("SG_UI_LAB") != "1" {
		t.Skip("isolated only")
	}
	root := os.Getenv("SG_ROOT")
	self, e := os.Stat("/proc/self/ns/net")
	if e != nil {
		t.Fatal(e)
	}
	initial, e := os.Stat("/proc/1/ns/net")
	if e != nil || os.SameFile(self, initial) || !filepath.IsAbs(root) || !strings.HasPrefix(filepath.Base(root), "sglive-") {
		t.Fatal("private namespace required")
	}
	lans, e := GatewayLANs(context.Background())
	if e != nil || strings.Join(lans, ",") != "sglan0,sglan1" {
		t.Fatal(lans, e)
	}
	x := &sgUIFixture{sgContext: &sgContext{dir: root, scope: "lab/1", lans: lans, auth: map[string]bool{"2": true, "3": true}, exits: []domain.ProxyExit{{NodeID: "2", Enabled: true}, {NodeID: "3", Enabled: true}}, state: sgJournal{Version: 1, Active: domain.DefaultGatewayIntent()}}}
	checks := `add table inet sg_checks
add chain inet sg_checks guard { type filter hook forward priority 1; policy accept; }
add rule inet sg_checks guard ip daddr 203.0.113.55 meta mark != 0x5300 drop
add chain inet sg_checks dns { type filter hook input priority 1; policy accept; }
add rule inet sg_checks dns ct original ip daddr 8.8.8.8 udp dport != 15354 drop
add rule inet sg_checks dns ct original ip daddr { 192.168.99.3, 192.168.99.4 } udp dport != 15353 drop
`
	if _, e = runProxyFirewall(false, []string{"nft", "-f", "-"}, checks); e != nil {
		t.Fatal(e)
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: os.Getenv("SG_UI_SOCKET"), Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	fmt.Println("UI_READY")
	for {
		l.SetDeadline(time.Now().Add(time.Second))
		conn, err := l.Accept()
		x.now = time.Now().Unix()
		if err != nil {
			if n, ok := err.(net.Error); ok && n.Timeout() {
				if tr := x.state.Trial; tr != nil && tr.Deadline <= x.now {
					if err = x.rollback(x); err != nil {
						t.Fatal(err)
					}
				}
				continue
			}
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(35 * time.Second))
		var req struct {
			Op   string
			Body sgRequest
		}
		dec := json.NewDecoder(conn)
		dec.DisallowUnknownFields()
		err = dec.Decode(&req)
		var out any
		if err == nil {
			x.devices, err = DiscoverGatewayDevices(context.Background(), x.scope, lans)
			if err == nil && len(x.devices) != 2 {
				err = fmt.Errorf("discovered %d devices", len(x.devices))
			}
			if err == nil {
				switch req.Op {
				case "stop":
				case "state", "devices", "plan", "trial", "revert", "confirm", "explain":
					out, err = x.execute(x, req.Op, req.Body)
				default:
					err = fmt.Errorf("unsupported lab op")
				}
			}
		}
		fmt.Println("UI_OP", req.Op, "devices", len(x.devices), "error", err)
		if err != nil {
			out = map[string]string{"failure": err.Error()}
		} else if out == nil {
			out = map[string]bool{"success": true}
		}
		json.NewEncoder(conn).Encode(out)
		conn.Close()
		if req.Op == "stop" {
			os.WriteFile(root+"/stop", []byte("stop"), 0600)
			time.Sleep(3 * time.Second)
			return
		}
	}
}
