#pragma once
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <string.h>

// UI snapshot only. Inspect the measured UDP endpoint, never a discovery
// candidate, the tunnel address, a public fallback or the neighbour badge.
static inline int mobile_wifi_endpoint(const struct ifaddrs *list, struct sockaddr_in endpoint) {
    uint32_t ip = ntohl(endpoint.sin_addr.s_addr);
    if (!endpoint.sin_port || !(ip >> 24 == 10 || ip >> 20 == 0xac1 || ip >> 16 == 0xc0a8)) return 0;
    int matches = 0;
    for (const struct ifaddrs *i = list; i; i = i->ifa_next) {
        if (!i->ifa_name || !i->ifa_addr || !i->ifa_netmask || i->ifa_addr->sa_family != AF_INET ||
            !(i->ifa_flags & IFF_UP) || !(i->ifa_flags & IFF_RUNNING) ||
            (i->ifa_flags & (IFF_LOOPBACK | IFF_POINTOPOINT))) continue;
#ifdef __ANDROID__
        if (strncmp(i->ifa_name, "wlan", 4)) continue;
#else
        if (strcmp(i->ifa_name, "en0")) continue;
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
