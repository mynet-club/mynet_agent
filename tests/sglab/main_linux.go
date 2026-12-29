// Run as root: sglab /absolute/path/to/lab-binaries [--swap].
// No host routes, named namespaces, shared DNS services or real credentials.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	target = "203.0.113.55"

	question = "\x04shop\x04test\x00\x00\x01\x00\x01"
)

var lan = "192.0.2."
var uiCommand func([]string) bool

func uiLab() bool { return os.Getenv("SG_UI_LAB") == "1" }
func check(e error) {
	if e != nil {
		panic(e)
	}
}
func require(ok bool, msg string, args ...any) {
	if !ok {
		panic(fmt.Errorf(msg, args...))
	}
}
func str(n int) string        { return strconv.Itoa(n) }
func text(path string) string { b, e := os.ReadFile(path); check(e); return string(b) }
func private() {
	a, e := os.Stat("/proc/self/ns/net")
	check(e)
	b, e := os.Stat("/proc/1/ns/net")
	check(e)
	require(!os.SameFile(a, b), "refusing initial network namespace")
	ifs, e := net.Interfaces()
	check(e)
	require(len(ifs) == 1 && ifs[0].Name == "lo", "not a fresh namespace: %v", ifs)
}
func command(bin string, args ...string) *exec.Cmd {
	cmd := exec.Command(bin, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	return cmd
}
func ip(args ...string) {
	cmd := command("ip", args...)
	b, e := cmd.CombinedOutput()
	require(e == nil, "ip %v: %v %s", args, e, b)
}
func wait(label string, duration time.Duration, pred func() bool) {
	end := time.Now().Add(duration)
	for !pred() {
		require(time.Now().Before(end), "timeout waiting for %s", label)
		time.Sleep(100 * time.Millisecond)
	}
}
func udp(host string, port int) *net.UDPConn {
	c, e := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(host), Port: port})
	check(e)
	return c
}
func serveHTTPS(i int) {
	priv, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(e)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i)), IPAddresses: []net.IP{net.ParseIP(target)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	check(e)
	check(os.WriteFile(filepath.Join(os.Getenv("SG_ROOT"), "ca"+str(i)+".der"), der, 0600))
	ln, e := tls.Listen("tcp4", target+":443", &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}})
	check(e)
	go func() {
		check(http.Serve(ln, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			src, _, e := net.SplitHostPort(r.RemoteAddr)
			check(e)
			if r.URL.Path == "/shop" {
				fmt.Println("HTTPS", i, src)
				fmt.Fprint(w, i)
				return
			}
			q, e := io.ReadAll(io.LimitReader(r.Body, 1024))
			check(e)
			require(r.URL.Path == "/dns-query" && len(q) >= 12 && string(q[12:]) == question, "unexpected DoH request")
			out := append([]byte{q[0], q[1], 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0}, question...)
			for _, addr := range []string{target, "198.51.100." + str(i)} {
				out = append(out, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4)
				out = append(out, net.ParseIP(addr).To4()...)
			}
			fmt.Println("DNS", i, src)
			w.Header().Set("Content-Type", "application/dns-message")
			_, e = w.Write(out)
			check(e)
		})))
	}()
}
func serve(c *net.UDPConn, i int) {
	var buf [2048]byte
	for {
		n, peer, e := c.ReadFromUDP(buf[:])
		check(e)
		fmt.Println("ECHO", i, peer.IP, string(buf[:n]))
		_, e = c.WriteToUDP(append([]byte{byte(i)}, buf[:n]...), peer)
		check(e)
	}
}
func endpoint(i int) {
	private()
	dev := "p156" + str(i)
	ip("link", "set", "lo", "up")
	fmt.Println("waiting")
	wait(dev, 15*time.Second, func() bool { _, e := net.InterfaceByName(dev); return e == nil })
	ip("link", "set", dev, "up")
	ip("addr", "add", target+"/32", "dev", "lo")
	ip("route", "replace", lan+"0/24", "dev", dev)
	serveHTTPS(i)
	echo := udp(target, 8080)
	fmt.Println("ready")
	serve(echo, i)
}
func exchange(src string, port int, dst string, dport int, q []byte) []byte {
	c, e := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(src), Port: port}, &net.UDPAddr{IP: net.ParseIP(dst), Port: dport})
	check(e)
	defer c.Close()
	check(c.SetDeadline(time.Now().Add(6 * time.Second)))
	_, e = c.Write(q)
	check(e)
	b := make([]byte, 2048)
	n, e := c.Read(b)
	check(e)
	return b[:n]
}
func query(src string, id int) (string, string) {
	q := append([]byte{0, byte(id), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...)
	dst := lan + "1"
	if ethernet() {
		dst = lan + str(id/10-8)
		if id%2 == 0 {
			dst = "8.8.8.8"
		}
		fmt.Println("LAN_DNS", src, dst)
	}
	a := exchange(src, 0, dst, 53, q)
	require(len(a) >= 12 && bytes.Equal(a[:2], q[:2]) && a[2]&128 != 0, "bad DNS response %x", a)
	if id == 99 {
		require(a[3]&15 == 2 && binary.BigEndian.Uint16(a[6:]) == 0, "unknown source accepted: %x", a)
		fmt.Println("DENIED", src, "SERVFAIL")
		return "", ""
	}
	require(len(a) == len(q)+32 && a[3]&15 == 0 && binary.BigEndian.Uint16(a[6:]) == 2 && string(a[12:len(q)]) == question, "DNS source %s id %d: %x", src, id, a)
	return net.IP(a[len(a)-20 : len(a)-16]).String(), net.IP(a[len(a)-4:]).String()
}
func client(n, expected int, root string, done chan<- any) {
	defer func() { done <- recover() }()
	src := lan + str(n)
	for step := 0; step < 2; step++ {
		dst, marker := query(src, n*10+step)
		require(dst == target && marker == "198.51.100."+str(expected), "wrong DNS for %s: %s %s", src, dst, marker)
		q := []byte(fmt.Sprintf("shop-%d-%d", n, step))
		ans := exchange(src, 43000+step, dst, 8080, q)
		require(bytes.Equal(ans, append([]byte{byte(expected)}, q...)), "wrong relay for %s: %x", src, ans)
		raw, e := os.ReadFile(filepath.Join(root, "ca"+str(expected)+".der"))
		check(e)
		leaf, e := x509.ParseCertificate(raw)
		check(e)
		pool := x509.NewCertPool()
		pool.AddCert(leaf)
		d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(src)}}
		httpClient := http.Client{Timeout: 6 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: d.DialContext, TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
		resp, e := httpClient.Get("https://" + dst + "/shop")
		check(e)
		body, e := io.ReadAll(resp.Body)
		resp.Body.Close()
		check(e)
		require(string(body) == str(expected), "wrong HTTPS exit")
		fmt.Println("ROUNDTRIP", src, dst, marker, ans[0], step, "HTTPS", string(body))
	}
}

type child struct {
	name, path string
	cmd        *exec.Cmd
	done       chan struct{}
	err        error
}

func (p *child) alive() {
	select {
	case <-p.done:
		panic(fmt.Errorf("%s stopped: %v", p.name, p.err))
	default:
	}
}
func (p *child) expect(word string) {
	wait(p.name+" "+word, 15*time.Second, func() bool { p.alive(); return strings.Contains(text(p.path), word+"\n") })
}
func (p *child) stop() {
	_ = p.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-p.done:
	case <-time.After(2 * time.Second):
		_ = p.cmd.Process.Kill()
		<-p.done
	}
}
func configs(bins, root string) {
	for i := 1; i <= 3; i++ {
		d := filepath.Join(root, str(i))
		check(os.MkdirAll(d+"/security", 0700))
		check(os.Mkdir(d+"/ed25519", 0700))
		check(command(bins+"/gnb_crypto", "-c", "-p", d+"/security/"+str(i)+".private", "-k", d+"/security/"+str(i)+".public").Run())
		node := fmt.Sprintf("nodeid %d\nsafe-index off\nlisten 3910%d\nifname p156%d\nctl-block %s/gnb.map\npid-file %s/gnb.pid\nipv4-only on\nunified-forwarding off\nfile-log-level 0\nmtu 1280\n", i, i, i, d, d)
		var routes, peers string
		for j := 1; j <= 3; j++ {
			routes += fmt.Sprintf("%d|10.156.56.%d|255.255.255.0\n", j, j)
			if i != j {
				peers += fmt.Sprintf("n|%d|127.0.0.1|3910%d\n", j, j)
			}
		}
		routes += "1|" + lan + "0|255.255.255.0\n"
		proxy := "role server\nproxy on\ningress_open on\n"
		if i == 1 {
			proxy = "role client\nproxy on\n[default]\nexit 2 w=50 order=0\nexit 3 w=50 order=0\n"
		}
		for name, body := range map[string]string{"node": node, "route": routes, "address": peers, "proxy": proxy} {
			check(os.WriteFile(d+"/"+name+".conf", []byte(body), 0600))
		}
	}
	for i := 1; i <= 3; i++ {
		for j := 1; j <= 3; j++ {
			if i != j {
				check(os.Link(root+"/"+str(j)+"/security/"+str(j)+".public", root+"/"+str(i)+"/ed25519/"+str(j)+".public"))
			}
		}
	}
}
func run(bins, root, swap string) {
	private()
	ip("link", "set", "lo", "up")
	for _, n := range []int{1, 11, 12, 13, 21, 22} {
		if ethernet() && (n == 11 || n == 12) {
			continue
		}
		ip("addr", "add", lan+str(n)+"/32", "dev", "lo")
	}
	var children []*child
	defer func() {
		for _, p := range children {
			p.stop()
		}
		for _, p := range children {
			if !strings.HasPrefix(p.name, "node") {
				fmt.Printf("%s:\n%s", p.name, text(p.path))
			}
		}
	}()
	launch := func(name string, cmd *exec.Cmd) *child {
		p := &child{name: name, path: root + "/" + name, cmd: cmd, done: make(chan struct{})}
		f, e := os.OpenFile(p.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		check(e)
		defer f.Close()
		cmd.Stdout = f
		cmd.Stderr = f
		check(cmd.Start())
		children = append(children, p)
		go func() { p.err = cmd.Wait(); close(p.done) }()
		return p
	}
	first, second := 2, 3
	if swap == "1" {
		first, second = 3, 2
	}
	dns := command(bins+"/sgdns", "-test.run=^TestGatewayLabService$", "-test.v")
	dns.Env = append(os.Environ(), "SG_LAB=isolated", "SG_SWAP="+swap)
	pins := fmt.Sprintf("192.0.2.11=%d,192.0.2.12=%d,192.0.2.21=2,192.0.2.22=3", first, second)

	fmt.Println("PLAN", pins)
	configs(bins, root)
	token := "0123456789abcdef0123456789abcdef" // GUARD-OK deterministic sglab test pin token
	if !ethernet() {
		check(os.WriteFile(root+"/1/gateway.pins", []byte("gateway-pins-v1 "+token+" 4\n"+strings.NewReplacer("=", " ", ",", "\n").Replace(pins)+"\n"), 0600))
	}
	for i := 1; i <= 3; i++ {
		cmd := command(bins+"/gnb", "-c", root+"/"+str(i))

		launch("node"+str(i), cmd)
	}
	wait("TUNs and both GNB ingresses", 115*time.Second, func() bool {
		for _, p := range children {
			p.alive()
		}
		for i := 1; i <= 3; i++ {
			if _, e := net.InterfaceByName("p156" + str(i)); e != nil {
				return false
			}
		}
		info, e := command(bins+"/gnb_ctl", "-b", root+"/1/gnb.map", "-c", "-s").Output()
		return e == nil && bytes.Count(info, []byte("proxy_ingress:open")) >= 2 && !bytes.Contains(info, []byte("proxy_stale:"))
	})
	ip("route", "replace", target+"/32", "dev", "p1561")
	for i := 2; i <= 3; i++ {
		cmd := command("/proc/self/exe", "__exit", str(i))
		cmd.Env = append(os.Environ(), "SG_ROOT="+root)
		cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWNET
		p := launch("exit"+str(i), cmd)
		p.expect("waiting")
		ip("link", "set", "dev", "p156"+str(i), "netns", str(cmd.Process.Pid))
		p.expect("ready")
	}
	if ethernet() {
		check(os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1\n"), 0600))
		ip("rule", "add", "priority", "800", "fwmark", "0x5300", "table", "198")
		ip("route", "add", "default", "dev", "p1561", "table", "198")
		for j, exit := range []int{first, second} {
			name := "sglan" + str(j)
			peer := "sgpeer" + str(j)
			cmd := command("/proc/self/exe", "__client", str(j), str(exit), root)
			cmd.SysProcAttr.Cloneflags = syscall.CLONE_NEWNET
			p := launch("client"+str(j), cmd)
			p.expect("waiting")
			ip("link", "add", name, "type", "veth", "peer", "name", peer)
			ip("link", "set", name, "up")
			prefix := "/32"
			if uiLab() {
				prefix = "/24"
			}
			if uiLab() {
				ip("addr", "add", lan+str(j+3)+prefix, "dev", name, "noprefixroute")
			} else {
				ip("addr", "add", lan+str(j+3)+prefix, "dev", name)
			}
			ip("route", "add", lan+str(11+j)+"/32", "dev", name)
			ip("link", "set", peer, "netns", str(cmd.Process.Pid))
			p.expect("ready")
			if uiLab() {
				ip("neigh", "replace", lan+str(11+j), "lladdr", "02:00:00:00:00:"+str(11+j), "nud", "permanent", "dev", name)
			}
		}
	} else {
		require(text(root+"/1/gateway.pins.ack") == token, "missing pin acknowledgement")
	}
	dns.Env = append(dns.Env, "SG_ROOT="+root)
	if uiLab() {
		dns.Args[1] = "-test.run=^TestGatewayUILab$"
		dns.Env = append(dns.Env, "SG_UI_SOCKET="+bins+"/sg.sock")
		svc := launch("ui", dns)
		svc.expect("UI_READY")
		fmt.Println("UI_READY")
		for {
			svc.alive()
			if _, e := os.Stat(root + "/stop"); e == nil {
				return
			}
			time.Sleep(200 * time.Millisecond)
		}
	}
	svc := launch("dns", dns)
	svc.expect("PINS " + pins)
	svc.expect("DNS_READY")
	done := make(chan any, 2)
	if ethernet() {
		check(os.WriteFile(root+"/start", []byte("1"), 0600))
		for _, p := range children {
			if strings.HasPrefix(p.name, "client") {
				p.expect("finished")
			}
		}
	} else {
		go client(11, first, root, done)
		go client(12, second, root, done)
		for i := 0; i < 2; i++ {
			if e := <-done; e != nil {
				panic(e)
			}
		}
	}
	unknownPort := 53
	if ethernet() {
		unknownPort = 15353
	}
	unknown := udp(lan+"13", 0)
	check(unknown.SetDeadline(time.Now().Add(time.Second)))
	_, e := unknown.WriteToUDP(append([]byte{0, 99, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}, question...), &net.UDPAddr{IP: net.ParseIP(lan + "1"), Port: unknownPort})
	check(e)
	var buf [1024]byte
	_, _, e = unknown.ReadFromUDP(buf[:])
	unknown.Close()
	timeout, ok := e.(net.Error)
	require(ok && timeout.Timeout(), "unexpected reply to unknown source")
	fmt.Println("DENIED unknown source")
	for _, p := range children {
		p.alive()
	}
	for i := 2; i <= 3; i++ {
		n := 11
		if i != first {
			n = 12
		}
		want := fmt.Sprintf("waiting\nready\nDNS %d 192.0.2.%d\nECHO %d 192.0.2.%d shop-%d-0\nHTTPS %d 192.0.2.%d\nECHO %d 192.0.2.%d shop-%d-1\nHTTPS %d 192.0.2.%d\n", i, 19+i, i, n, n, i, n, i, n, n, i, n)
		got := text(root + "/exit" + str(i))
		require(got == want, "exit %d unexpected packet count or source: %q", i, got)
	}
	fmt.Println("PASS SG live swap=", swap)
	if ethernet() {
		fmt.Println("PASS SG veth + nft + protected DNS")
		return
	}
	nft := command(bins+"/sgdns", "-test.run=^TestGatewayRoutingLive$", "-test.v")
	nft.Env = append(os.Environ(), "SG_CONF_DIR="+root+"/1")
	nft.Stdout = os.Stdout
	nft.Stderr = os.Stderr
	check(nft.Run())
}
func main() {
	require(os.Geteuid() == 0, "root required")
	args := os.Args[1:]
	if uiCommand != nil && uiCommand(args) {
		return
	}
	if uiLab() {
		require(ethernet(), "UI requires ethernet")
		lan = "192.168.99."
	}
	if len(args) == 4 && args[0] == "__client" {
		j, e := strconv.Atoi(args[1])
		check(e)
		exit, e := strconv.Atoi(args[2])
		check(e)
		lanClient(j, exit, args[3])
		return
	}
	if len(args) == 2 && args[0] == "__exit" && (args[1] == "2" || args[1] == "3") {
		i, e := strconv.Atoi(args[1])
		check(e)
		endpoint(i)
		return
	}
	if len(args) == 4 && args[0] == "__lab" {
		run(args[1], args[2], args[3])
		return
	}
	require((len(args) == 1 || len(args) == 2 && args[1] == "--swap") && filepath.IsAbs(args[0]), "usage: sglab /absolute/bin/dir [--swap]")
	swap := "0"
	if len(args) == 2 {
		swap = "1"
	}
	root, e := os.MkdirTemp("", "sglive-")
	check(e)
	defer func() { check(os.RemoveAll(root)) }()
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, labTimeout())
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "__lab", args[0], root, swap)
	cmd.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET, Pdeathsig: syscall.SIGKILL}
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	check(cmd.Run())
}
func ethernet() bool { return os.Getenv("SG_ETH_LAB") == "1" }

// The peer is moved only after the child has verified an empty namespace.
func lanClient(j, exit int, root string) {
	private()
	dev := "sgpeer" + str(j)
	ip("link", "set", "lo", "up")
	fmt.Println("waiting")
	wait(dev, 15*time.Second, func() bool { _, e := net.InterfaceByName(dev); return e == nil })
	ip("link", "set", dev, "address", "02:00:00:00:00:"+str(11+j))
	ip("link", "set", dev, "up")
	ip("addr", "add", lan+str(11+j)+"/24", "dev", dev)
	ip("route", "add", "default", "via", lan+str(3+j))
	fmt.Println("ready")
	if uiLab() {
		for round := 1; ; round++ {
			path := root + "/probe-" + str(round)
			wait("probe", labTimeout(), func() bool { _, e := os.Stat(path); return e == nil })
			done := make(chan any, 1)
			client(11+j, exit, root, done)
			if e := <-done; e != nil {
				panic(e)
			}
			check(os.WriteFile(path+"-"+str(j), []byte("ok"), 0600))
			wait("revert", labTimeout(), func() bool { _, e := os.Stat(path + "-revert"); return e == nil })
			d := net.Dialer{Timeout: time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(lan + str(11+j))}}
			conn, err := d.Dial("tcp", target+":443")
			if err == nil {
				conn.Close()
				panic("unexpected route after undo")
			}
			fmt.Println("REVERT verified", j, round)
			check(os.WriteFile(path+"-revert-undo-"+str(j), []byte("ok"), 0600))
		}
	}
	wait("DNS and routing", 25*time.Second, func() bool { _, e := os.Stat(root + "/start"); return e == nil })
	done := make(chan any, 1)
	client(11+j, exit, root, done)
	if e := <-done; e != nil {
		panic(e)
	}
	fmt.Println("finished")
	time.Sleep(time.Minute)
}

func labTimeout() time.Duration {
	if uiLab() {
		return 45 * time.Minute
	}
	return 170 * time.Second
}
