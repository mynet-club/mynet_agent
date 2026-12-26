package nodehttp

import (
	"encoding/binary"
	"net"
	"strconv"
	"strings"
	"time"
)

// mapping reads two rounds of verified ECHOs in POST order. Only the
// classification and expiry leave the device. Missing replies prove nothing.
func mapping(sample string, local []net.Addr, now time.Time) (string, int64) {
	parts := strings.Split(sample, ",")
	if len(parts) < 7 || len(parts) > 11 || len(parts)%2 == 0 {
		return "", 0
	}
	var v [11]int64
	for i, s := range parts {
		n, e := strconv.ParseUint(s, 10, 32)
		if e != nil || n == 0 || i >= 2 && n > 65535 {
			return "", 0
		}
		v[i] = int64(n)
	}
	until := v[0] + 75
	if v[0] > now.Unix()+1 || until <= now.Unix() {
		return "", 0
	}
	ip := make(net.IP, 4)
	binary.BigEndian.PutUint32(ip, uint32(v[1]))
	if !ip.IsGlobalUnicast() {
		return "", 0
	}
	fixed := true
	for _, p := range v[4:len(parts)] {
		fixed = fixed && p == v[3]
	}
	if fixed {
		return fixedMapping(ip, local, v[2] == v[3], until)
	}
	if len(parts) != 11 {
		return "", 0
	}
	var delta [2]int64
	var irregular [2]bool
	for r := 0; r < 2; r++ {
		d := v[5+r] - v[3+r]
		for i := 5 + r; i < 11; i += 2 {
			for j := 3 + r; j < i; j += 2 {
				if v[i] == v[j] {
					return "", 0
				}
			}
			if v[i]-v[i-2] != d {
				irregular[r] = true
			}
		}
		delta[r] = d
	}
	if irregular[0] && irregular[1] {
		return "SYM_RAND", until
	}
	if irregular[0] || irregular[1] || delta[0] != delta[1] {
		return "", 0
	}

	if delta[0] >= -32 && delta[0] <= 32 {
		return "SYM_SEQ", until
	}
	return "", 0
}

func fixedMapping(ip net.IP, local []net.Addr, samePort bool, until int64) (string, int64) {
	for _, a := range local {
		if addr, ok := a.(*net.IPNet); ok && addr.IP.Equal(ip) && !ip.IsPrivate() && ip[0] != 0 && !(ip[0] == 100 && ip[1]&192 == 64) && samePort {
			return "PUBLIC", until
		}
	}
	return "CONE", until
}
