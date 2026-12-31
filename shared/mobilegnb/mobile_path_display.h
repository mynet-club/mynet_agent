#pragma once
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string.h>

#ifdef __ANDROID__
static inline int mobile_android_disallowed_iface(const char *name) {
    if (!name || !name[0]) return 1;
    return !strncmp(name, "p2p-", 4) || !strncmp(name, "ap", 2) ||
           !strncmp(name, "swlan", 5) || !strncmp(name, "softap", 6) ||
           !strncmp(name, "tun", 3) || !strncmp(name, "tap", 3) ||
           !strncmp(name, "ppp", 3) || !strncmp(name, "rmnet", 5) ||
           !strncmp(name, "wwan", 4) || !strncmp(name, "ccmni", 5) ||
           !strncmp(name, "ncm", 3) || !strncmp(name, "rndis", 5) ||
           !strncmp(name, "usb", 3) || !strncmp(name, "dummy", 5) ||
           !strcmp(name, "lo");
}
#endif

// UI snapshot only. Inspect the measured UDP endpoint, never a discovery
// candidate, the tunnel address, a public fallback or the neighbour badge.
static inline int mobile_wifi_endpoint_on(const struct ifaddrs *list, struct sockaddr_in endpoint,
                                          const char *wifi_ifname) {
    uint32_t ip = ntohl(endpoint.sin_addr.s_addr);
    if (!endpoint.sin_port || !(ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8)) return 0;
    int matches = 0;
    for (const struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_name || !i->ifa_addr || !i->ifa_netmask || i->ifa_addr->sa_family != AF_INET ||
            !(i->ifa_flags & IFF_UP) || !(i->ifa_flags & IFF_RUNNING) ||
            (i->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT))) continue;
#ifdef __ANDROID__
        if (mobile_android_disallowed_iface(i->ifa_name)) continue;
        if (wifi_ifname && wifi_ifname[0]) {
            if (strcmp(i->ifa_name, wifi_ifname)) continue;
        } else {
            if (!(i->ifa_flags & IFF_BROADCAST)) continue;
        }
#else
        if (wifi_ifname && wifi_ifname[0]) {
            if (strcmp(i->ifa_name, wifi_ifname)) continue;
        } else if (strcmp(i->ifa_name, "en0")) {
            continue;
        }
#endif
        uint32_t local = ntohl(((const struct sockaddr_in *)i->ifa_addr)->sin_addr.s_addr);
        uint32_t mask = ntohl(((const struct sockaddr_in *)i->ifa_netmask)->sin_addr.s_addr);
        uint32_t host = ~mask;
        if (host < 3 || host > 0xffffff || (host & (host+1)) || ((ip ^ local) & mask)) continue;
        if (ip == local || !(ip & host) || (ip & host) == host) return 0;
        matches++;
    }
    return matches == 1;
}

static inline int mobile_wifi_endpoint(const struct ifaddrs *list, struct sockaddr_in endpoint) {
    return mobile_wifi_endpoint_on(list, endpoint, NULL);
}
