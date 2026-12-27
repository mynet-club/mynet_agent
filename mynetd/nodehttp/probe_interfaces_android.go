//go:build android && cgo

package nodehttp

/*
#cgo LDFLAGS: -llog
#include <android/log.h>
#include <ifaddrs.h>
#include <netinet/in.h>
#include <string.h>
static int probe_interfaces(unsigned char *dst, int cap) {
    struct ifaddrs *list = NULL;
    if (getifaddrs(&list)) return -1;
    int n = 0;
    for (struct ifaddrs *a = list; a; a = a->ifa_next) {
        if (!a->ifa_addr) continue;
        int f = a->ifa_addr->sa_family;
        if (f != AF_INET && f != AF_INET6) continue;
        if (n == cap) { n = -1; break; }
        unsigned char *p = dst + 17*n++;
        if (f == AF_INET) {
            *p=4;
            memcpy(p+1,&((struct sockaddr_in*)a->ifa_addr)->sin_addr,4);
        } else {
            *p=16;
            memcpy(p+1,&((struct sockaddr_in6*)a->ifa_addr)->sin6_addr,16);
        }
    }
    freeifaddrs(list);
    return n;
}
static void probe_note(int fallback, int count, int need, int nat) {
 __android_log_print(ANDROID_LOG_INFO,"MyNetProbe","libc_fallback=%d addresses=%d need=%d nat=%d",fallback,count,need,nat);
}
*/
import "C"
import (
	"net"
	"sync/atomic"
	"time"
)

var usedLibc atomic.Int32
var lastNote atomic.Int64

// Android restricts route netlink dumps from app UIDs. Bionic provides a
// supported address enumeration API from API 24. Never invent a network epoch.
func probeInterfaces() ([]net.Addr, error) {
	a, err := net.InterfaceAddrs()
	if err == nil && len(a) > 0 {
		usedLibc.Store(0)
		return a, nil
	}
	usedLibc.Store(1)
	var buf [128 * 17]C.uchar
	n := int(C.probe_interfaces(&buf[0], 128))
	if n <= 0 {
		probeNote(n, 0, "")
		return nil, net.ErrClosed
	}
	out := make([]net.Addr, 0, n)
	for i := 0; i < n; i++ {
		off := i * 17
		ip := make(net.IP, int(buf[off]))
		for j := range ip {
			ip[j] = byte(buf[off+j+1])
		}
		out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(len(ip)*8, len(ip)*8)})
	}
	return out, nil
}
func probeNote(count, need int, nat string) {
	now := time.Now().Unix()
	old := lastNote.Load()
	if now-old < 5 || !lastNote.CompareAndSwap(old, now) {
		return
	}
	C.probe_note(C.int(usedLibc.Load()), C.int(count), C.int(need), C.int(map[string]int{"PUBLIC": 1, "CONE": 2, "SYM_SEQ": 3, "SYM_RAND": 4, "UDP_BLOCKED": 5}[nat]))
}
