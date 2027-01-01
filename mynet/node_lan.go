package mynet

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func attachLANNeighbors(st *NodeStatus) {
	dir := gnbProjectionDir(st.Home)
	if st.ConfigMismatch || filepath.Base(dir) != st.NodeID || st.ProcessPID <= 0 {
		return
	}
	f, err := os.Open(filepath.Join(dir, "lan.status"))
	if err != nil {
		return
	}
	defer f.Close()
	_, err = os.Stat(filepath.Join(dir, "lan.disabled"))
	if err != nil && !os.IsNotExist(err) {
		return
	}
	readLANStatus(st, f, time.Now().Unix(), os.IsNotExist(err))
}

// Discovery describes a directional relationship. Only the existing GNB
// link parser owns connectivity, transport, latency and traffic counters.
func readLANStatus(st *NodeStatus, r io.Reader, now int64, enabled bool) {
	scan := bufio.NewScanner(io.LimitReader(r, 2<<20))
	var pid int
	var local, extra string
	var published int64
	if !scan.Scan() {
		return
	}
	if n, _ := fmt.Sscanf(scan.Text(), "lan2 %d %s %d %s", &pid, &local, &published, &extra); n != 3 || local != st.NodeID || pid != st.ProcessPID || pid <= 0 || published > now || published <= 0 {
		return
	}
	st.LANDiscoveryEnabled = &enabled
	if !enabled || now-published > 6 {
		return
	}
	peers := map[string]*PeerRow{}
	for i := range st.Peers {
		p := &st.Peers[i]
		if !p.IsSelf && p.LocalNodeID == local && p.NodeID != "" && p.NodeID != local && p.Transport == "" && p.ConnectionStatus != "unknown" {
			peers[p.NodeID] = p
		}
	}
	for scan.Scan() {
		var id string
		var ip, index uint32
		var port uint16
		var confirmed int64
		if n, _ := fmt.Sscan(scan.Text(), &id, &ip, &port, &index, &confirmed, &extra); n != 5 {
			continue
		}
		p := peers[id]
		addr := net.IPv4(byte(ip>>24), byte(ip>>16), byte(ip>>8), byte(ip))
		if p == nil || !addr.IsPrivate() || port == 0 || index == 0 || confirmed <= 0 || confirmed > published || now-confirmed > 6 {
			continue
		}
		iface, err := net.InterfaceByIndex(int(index))
		if err != nil {
			continue
		}
		p.LANVerifiedAt = confirmed
		p.LANInterface = iface.Name
		p.LANEndpoint = net.JoinHostPort(addr.String(), strconv.Itoa(int(port)))
		p.LANDirect = p.ConnectionStatus == "direct" && p.directEndpoint == p.LANEndpoint
		p.LANEndpointVerified = p.LANDirect
	}
}

// A LAN neighbour alone says nothing about the endpoint carrying the link.
func onConnectedLAN(ip net.IP, nets []*net.IPNet) bool {
	if ip.To4() == nil || !ip.IsPrivate() {
		return false
	}
	matches := 0
	for _, network := range nets {
		ones, bits := network.Mask.Size()
		if bits != 32 || ones < 8 || ones > 30 || !network.Contains(ip) {
			continue
		}
		base := network.IP.Mask(network.Mask)
		broadcast := make(net.IP, net.IPv4len)
		for i := range broadcast {
			broadcast[i] = base[i] | ^network.Mask[i]
		}
		if ip.Equal(network.IP) || ip.Equal(base) || ip.Equal(broadcast) {
			return false
		}
		matches++
	}
	return matches == 1
}
