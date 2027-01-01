// Compile with the target toolchain and -I <release-source>/src.
// Inspect the layout array in the object file when cross-compiling.
#include <stddef.h>
#include "gnb_node_type.h"
#define O(x) offsetof(gnb_node_t, x)
const unsigned layout[] = {
 sizeof(gnb_node_t), O(uuid64), O(in_bytes), O(out_bytes), O(tun_addr4), O(tun_ipv6_addr),
 O(ping_ts_sec), O(udp_addr_status), O(addr4_ping_latency_usec), O(addr4_update_ts_sec),
 O(addr6_update_ts_sec), O(last_relay_nodeid), O(last_relay_node_ts_sec), O(relay_receive_ts_sec),
 O(udp_sockaddr4.sin_port), O(udp_sockaddr4.sin_addr), O(node_relay_mode)
};

const unsigned transport_layout[] = {
 O(static_address_block), O(dynamic_address_block), O(resolv_address_block),
 O(push_address_block), O(available_address6_list3_block), O(available_address4_list3_block),
 O(detect_address4_block), sizeof(gnb_address_list_t), offsetof(gnb_address_list_t, num),
 sizeof(gnb_address_t), offsetof(gnb_address_t, address), offsetof(gnb_address_t, port)
};
