#pragma once
#include "gnb.h"

// GNB 1.7 aliases STATIC and PONG bits. Match the native measured-path lifetime.
static inline int mynet_mobile_measured_family(const gnb_node_t *node, uint64_t now) {
    if ((node->udp_addr_status & GNB_NODE_STATUS_IPV4_PONG) &&
        node->addr4_ping_latency_usec > 0 && node->addr4_update_ts_sec &&
        now >= node->addr4_update_ts_sec && now - node->addr4_update_ts_sec <= 75) return 4;
    if ((node->udp_addr_status & GNB_NODE_STATUS_IPV6_PONG) &&
        node->addr6_ping_latency_usec > 0 && node->addr6_update_ts_sec &&
        now >= node->addr6_update_ts_sec && now - node->addr6_update_ts_sec <= 75) return 6;
    return 0;
}

static inline uint64_t mynet_mobile_fresh_rx(uint64_t ts, uint64_t now) {
    return ts && ts <= now && now - ts <= 75 ? ts : 0;
}

// Match Android's evidence rule. A stale route or missing ping is not a relay.
static inline int mynet_mobile_relay_active(const gnb_node_t *n, uint64_t now) {
    uint64_t v4 = (n->udp_addr_status & GNB_NODE_STATUS_IPV4_PONG) && n->addr4_ping_latency_usec > 0
        ? mynet_mobile_fresh_rx(n->addr4_update_ts_sec, now) : 0;
    uint64_t v6 = (n->udp_addr_status & GNB_NODE_STATUS_IPV6_PONG) && n->addr6_ping_latency_usec > 0
        ? mynet_mobile_fresh_rx(n->addr6_update_ts_sec, now) : 0;
    uint64_t direct = v4 > v6 ? v4 : v6;
    return (n->last_relay_nodeid && mynet_mobile_fresh_rx(n->last_relay_node_ts_sec, now) > direct) ||
           mynet_mobile_fresh_rx(n->relay_receive_ts_sec, now) > direct;
}

// Do not replace an in-flight challenge or start discovery from a static
// address alone. During startup, a verified incoming DETECT or PING
// sets PING before we have an echo timestamp. It permits a measurement
// but does not count as a confirmed direct path.
static inline int mynet_mobile_exit_due(const gnb_node_t *n, uint64_t now) {
    if ((n->type & GNB_NODE_TYPE_SLIENCE) || (n->node_relay_mode & GNB_NODE_RELAY_FORCE) ||
        mynet_mobile_measured_family(n, now) || mynet_mobile_relay_active(n, now) ||
        now < n->ping_ts_sec || (n->ping_ts_usec && now - n->ping_ts_sec < 3)) return 0;
    return (((n->udp_addr_status & GNB_NODE_STATUS_IPV4_PING) ||
             ((n->udp_addr_status & GNB_NODE_STATUS_IPV4_PONG) &&
              mynet_mobile_fresh_rx(n->addr4_update_ts_sec, now))) &&
            n->udp_sockaddr4.sin_port && n->udp_sockaddr4.sin_addr.s_addr) ||
           (((n->udp_addr_status & GNB_NODE_STATUS_IPV6_PING) ||
             ((n->udp_addr_status & GNB_NODE_STATUS_IPV6_PONG) &&
              mynet_mobile_fresh_rx(n->addr6_update_ts_sec, now))) &&
            n->udp_sockaddr6.sin6_port && !IN6_IS_ADDR_UNSPECIFIED(&n->udp_sockaddr6.sin6_addr));
}
