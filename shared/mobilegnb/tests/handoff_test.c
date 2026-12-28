#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "gnb.h"
#include "gnb_utc.h"

static gnb_node_t *nodes;
static int blocked;
gnb_utc_action_t gnb_utc_action(gnb_core_t *core, uint64_t id) {
    assert(core);
    return (int)id == blocked ? GNB_UTC_BLOCK : GNB_UTC_NATIVE;
}
#undef GNB_HASH32_UINT64_GET_PTR
#define GNB_HASH32_UINT64_GET_PTR(map, id) ((id) <= 5 && (id) ? &nodes[(id)-1] : NULL)
#include "../mobile_handoff.h"

int main(void) {
    gnb_ctl_block_t ctl = {0};
    ctl.node_zone = calloc(1, sizeof(*ctl.node_zone) + 5 * sizeof(*nodes));
    assert(ctl.node_zone);
    ctl.node_zone->node_num = 5;
    nodes = ctl.node_zone->node;
    gnb_conf_t conf = {.direct_forwarding = 1};
    gnb_core_t core = {.conf = &conf, .local_node = nodes, .ctl_block = &ctl, .now_time_sec = 100};
    for (int i = 0; i < 5; i++) nodes[i].uuid64 = nodes[i].public_key[0] = i + 1;
    mobile_handoff cache = {0};
    gnb_node_t *peer = &nodes[1];
    peer->unified_forwarding_nodeid = 3;
    peer->unified_forwarding_node_ts_sec = 95;
    mobile_save_hops(&cache, &core);
    assert(!cache.count);
    peer->relay_receive_ts_sec = 95;
    mobile_save_hops(&cache, &core);
    assert(cache.count == 1);
    peer->unified_forwarding_nodeid = peer->relay_receive_ts_sec = peer->unified_forwarding_node_ts_sec = 0;
    for (int i = 0; i < 3; ++i) {
        mobile_handoff copy = cache;
        nodes[i].public_key[1]++;
        mobile_restore_hops(&copy, &core);
        assert(!copy.count && !peer->unified_forwarding_nodeid);
        nodes[i].public_key[1]--;
    }
    for (blocked = 2; blocked <= 3; ++blocked) {
        mobile_handoff copy = cache;
        mobile_restore_hops(&copy, &core);
        assert(!peer->unified_forwarding_nodeid);
    }
    blocked = 0;
    for (int i = 0; i < 2; ++i) {
        mobile_handoff copy = cache;
        core.now_time_sec = i ? 111 : 94;
        mobile_restore_hops(&copy, &core);
        assert(!peer->unified_forwarding_nodeid);
    }
    core.now_time_sec = 110;
    mobile_restore_hops(&cache, &core);
    assert(!cache.count && peer->unified_forwarding_nodeid == 3);
    assert(peer->unified_forwarding_node_ts_sec == 95 && !peer->relay_receive_ts_sec && !peer->udp_addr_status);
    peer->unified_forwarding_nodeid = 0;
    gnb_unified_forwarding_node_t *slot = peer->unified_forwarding_node_array;
    slot->uuid64 = 3;
    slot->last_ts_sec = 40;
    mobile_save_hops(&cache, &core);
    assert(cache.count == 1 && cache.hops[0].candidate);
    memset(slot, 0, sizeof *slot);
    mobile_handoff copy = cache;
    core.now_time_sec = 131;
    assert(!mobile_restore_hops(&copy, &core));
    core.now_time_sec = 130;
    blocked = 3;
    copy = cache;
    assert(!mobile_restore_hops(&copy, &core));
    blocked = 0;
    assert(mobile_restore_hops(&cache, &core) == 1);
    assert(slot->uuid64 == 3 && slot->last_ts_sec == 40);
    assert(!peer->unified_forwarding_nodeid && !peer->relay_receive_ts_sec);
    assert(!mobile_restore_hops(&cache, &core));
    assert(!mobile_select_measured_hop(&core, peer, 0));
    nodes[2].udp_addr_status = GNB_NODE_STATUS_IPV4_PONG;
    nodes[2].addr4_ping_latency_usec = 100;
    nodes[2].addr4_update_ts_sec = 125;
    blocked = 3;
    assert(!mobile_select_measured_hop(&core, peer, 0));
    blocked = 0;
    core.now_time_sec = 131;
    assert(!mobile_select_measured_hop(&core, peer, 0));
    core.now_time_sec = 129;
    assert(mobile_select_measured_hop(&core, peer, 0));
    assert(peer->unified_forwarding_nodeid == 3 && !peer->relay_receive_ts_sec);
    core.now_time_sec = 130;
    assert(mobile_select_measured_hop(&core, peer, 0));
    assert(peer->unified_forwarding_node_ts_sec == 129 && slot->last_ts_sec == 40);
    slot[1].uuid64 = 4;
    slot[1].last_ts_sec = 126;
    nodes[3].udp_addr_status = GNB_NODE_STATUS_IPV4_PONG;
    nodes[3].addr4_ping_latency_usec = 200;
    nodes[3].addr4_update_ts_sec = 128;
    mobile_save_hops(&cache, &core);
    assert(cache.count == 2);
    memset(slot, 0, 2 * sizeof *slot);
    assert(mobile_restore_hops(&cache, &core) == 2);
    assert(slot[0].uuid64 == 3 && slot[1].uuid64 == 4);
    assert(mobile_select_measured_hop(&core, peer, 3) && peer->unified_forwarding_nodeid == 3);
    blocked = 4;
    assert(mobile_select_measured_hop(&core, peer, 4) && peer->unified_forwarding_nodeid == 3);
    blocked = 0;
    assert(mobile_select_measured_hop(&core, peer, 4) && peer->unified_forwarding_nodeid == 4);
    assert(!peer->relay_receive_ts_sec);

    // 1-candidate rotate keeps the sole measured relay.
    mobile_hop_diag diag = {0};
    blocked = 3;
    core.now_time_sec = 131;
    assert(mobile_select_measured_hop_diag(&core, peer, 4, &diag) && peer->unified_forwarding_nodeid == 4);
    assert(diag.measured == 1 && diag.total == 1);
    blocked = 0;

    // 3-candidate round-robin: must visit candidate #3 instead of ping-ponging between top 2.
    slot[0].uuid64 = 3; slot[0].last_ts_sec = 130;
    slot[1].uuid64 = 4; slot[1].last_ts_sec = 128;
    slot[2].uuid64 = 5; slot[2].last_ts_sec = 126;
    nodes[4].udp_addr_status = GNB_NODE_STATUS_IPV4_PONG;
    nodes[4].addr4_ping_latency_usec = 150;
    nodes[4].addr4_update_ts_sec = 129;
    peer->unified_forwarding_nodeid = 0;
    peer->unified_forwarding_node_ts_sec = 0;
    core.now_time_sec = 132;
    assert(mobile_select_measured_hop_diag(&core, peer, 1, &diag) && peer->unified_forwarding_nodeid == 3);
    assert(diag.measured == 3 && diag.total == 3);
    // Same second with missed=4 must not rotate twice.
    assert(mobile_select_measured_hop_diag(&core, peer, 4, &diag) && peer->unified_forwarding_nodeid == 3);
    // Next seconds rotate 3 -> 4 -> 5 -> 3 with zero starvation.
    core.now_time_sec = 136;
    assert(mobile_select_measured_hop_diag(&core, peer, 4, &diag) && peer->unified_forwarding_nodeid == 4);
    core.now_time_sec = 140;
    assert(mobile_select_measured_hop_diag(&core, peer, 8, &diag) && peer->unified_forwarding_nodeid == 5);
    core.now_time_sec = 144;
    assert(mobile_select_measured_hop_diag(&core, peer, 12, &diag) && peer->unified_forwarding_nodeid == 3);

    // Idle >15s: keep current relay if it is still a measured unexpired candidate.
    peer->unified_forwarding_nodeid = 5;
    peer->unified_forwarding_node_ts_sec = 100;
    core.now_time_sec = 144;
    assert(mobile_select_measured_hop_diag(&core, peer, 1, &diag) && peer->unified_forwarding_nodeid == 5);
    assert(peer->unified_forwarding_node_ts_sec == 144);
    // If that kept relay stalls at missed=4, rotate moves to the next candidate (3).
    core.now_time_sec = 148;
    assert(mobile_select_measured_hop_diag(&core, peer, 4, &diag) && peer->unified_forwarding_nodeid == 3);

    // Fresh inbound UF return hop (relay_receive_ts_sec == since) is preserved before PONG completes.
    nodes[4].udp_addr_status = 0;
    nodes[4].udp_sockaddr4.sin_port = 9001;
    peer->unified_forwarding_nodeid = 5;
    peer->unified_forwarding_node_ts_sec = 148;
    peer->relay_receive_ts_sec = 148;
    assert(mobile_select_measured_hop_diag(&core, peer, 0, &diag) && peer->unified_forwarding_nodeid == 5);
    nodes[4].udp_sockaddr4.sin_port = 0;
    peer->relay_receive_ts_sec = 0;

    // Zero measured candidates: falls back cleanly while reporting total unmeasured candidates.
    nodes[2].udp_addr_status = nodes[3].udp_addr_status = nodes[4].udp_addr_status = 0;
    peer->unified_forwarding_nodeid = 0;
    peer->unified_forwarding_node_ts_sec = 0;
    core.now_time_sec = 145;
    assert(!mobile_select_measured_hop_diag(&core, peer, 4, &diag));
    assert(diag.total == 3 && diag.measured == 0);

    free(ctl.node_zone);
    puts("PASS handoff relay identity, expiry, policy and one-shot restore");
}
