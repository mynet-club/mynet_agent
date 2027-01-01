//go:build linux && !android

package mynet

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"syscall"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// Keep gateway observation bounded on small routers. Never return a
// partial dump: missing a default egress could classify a WAN as a LAN.
func gatewayNetlink(ctx context.Context, kind uint16, family byte) (string, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return "", err
	}
	defer unix.Close(fd)
	req := make([]byte, unix.NLMSG_HDRLEN+12) // rtmsg and ndmsg are both 12 bytes
	order := binary.NativeEndian
	order.PutUint32(req, uint32(len(req)))
	order.PutUint16(req[4:], kind)
	order.PutUint16(req[6:], unix.NLM_F_REQUEST|unix.NLM_F_DUMP)
	order.PutUint32(req[8:], 1)
	req[unix.NLMSG_HDRLEN] = family
	if err := unix.Sendto(fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return "", err
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return "", err
	}
	names := map[uint32]string{}
	for _, i := range ifs {
		names[uint32(i.Index)] = i.Name
	}
	buf := make([]byte, 65536)
	var out strings.Builder
	for remaining := 2 << 20; remaining > 0; {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		deadline, ok := ctx.Deadline()
		if !ok {
			return "", fmt.Errorf("gateway dump requires deadline")
		}
		ms := time.Until(deadline).Milliseconds()
		if ms <= 0 {
			return "", context.DeadlineExceeded
		}
		n, err := unix.Poll([]unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}, int(min(ms, 100)))
		if err == unix.EINTR || err == nil && n == 0 {
			continue
		}
		if err != nil {
			return "", err
		}
		n, from, err := unix.Recvfrom(fd, buf, unix.MSG_TRUNC|unix.MSG_DONTWAIT)
		if err != nil {
			return "", err
		}
		peer, ok := from.(*unix.SockaddrNetlink)
		if !ok || peer.Pid != 0 || n <= 0 || n > len(buf) || n > remaining {
			return "", fmt.Errorf("invalid gateway dump")
		}
		remaining -= n
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return "", err
		}
		for _, m := range msgs {
			if m.Header.Seq != 1 || m.Header.Flags&unix.NLM_F_DUMP_INTR != 0 {
				return "", fmt.Errorf("interrupted gateway dump")
			}
			if m.Header.Type == unix.NLMSG_DONE {
				if len(m.Data) >= 4 && order.Uint32(m.Data) != 0 {
					return "", fmt.Errorf("gateway dump failed")
				}
				return out.String(), nil
			}
			if err := gatewayRecord(&out, kind, family, names, m); err != nil {
				return "", err
			}
		}
	}
	return "", fmt.Errorf("gateway observation too large")
}

func gatewayRecord(out *strings.Builder, kind uint16, family byte, names map[uint32]string, m syscall.NetlinkMessage) error {
	data := m.Data
	expected := uint16(unix.RTM_NEWNEIGH)
	if kind == unix.RTM_GETROUTE {
		expected = unix.RTM_NEWROUTE
	}
	if len(data) < 12 || data[0] != family || m.Header.Type != expected {
		return fmt.Errorf("unexpected gateway message")
	}
	ad, err := netlink.NewAttributeDecoder(data[12:])
	if err != nil {
		return err
	}
	var index uint32
	if kind == unix.RTM_GETROUTE {
		if data[1] != 0 {
			return nil
		}
		const rtaNextHopID = 30 // RTA_NH_ID
		table := uint32(data[4])
		for ad.Next() {
			switch ad.Type() {
			case unix.RTA_TABLE:
				table = ad.Uint32()
			case unix.RTA_OIF:
				index = ad.Uint32()
			case unix.RTA_MULTIPATH, rtaNextHopID:
				return fmt.Errorf("complex default route requires iproute2")
			}
		}
		if err := ad.Err(); err != nil {
			return err
		}
		if table != unix.RT_TABLE_MAIN || data[7] != unix.RTN_UNICAST {
			return nil
		}
		if names[index] == "" {
			return fmt.Errorf("unknown default interface")
		}
		fmt.Fprintln(out, "default dev", names[index])
		return nil
	}
	index = binary.NativeEndian.Uint32(data[4:])
	state := map[uint16]string{unix.NUD_REACHABLE: "REACHABLE", unix.NUD_STALE: "STALE", unix.NUD_DELAY: "DELAY", unix.NUD_PROBE: "PROBE", unix.NUD_PERMANENT: "PERMANENT"}[binary.NativeEndian.Uint16(data[8:])]
	if state == "" || names[index] == "" {
		return nil
	}
	var ip netip.Addr
	var mac net.HardwareAddr
	for ad.Next() {
		switch ad.Type() {
		case unix.NDA_DST:
			ip, _ = netip.AddrFromSlice(ad.Bytes())
		case unix.NDA_LLADDR:
			mac = ad.Bytes()
		}
	}
	if err := ad.Err(); err != nil {
		return err
	}
	if ip.Is4() && len(mac) == 6 {
		fmt.Fprintln(out, ip, "dev", names[index], "lladdr", mac, state)
	}
	return nil
}
