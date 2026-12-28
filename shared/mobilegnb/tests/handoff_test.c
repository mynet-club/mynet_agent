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
#define GNB_HASH32_UINT64_GET_PTR(map, id) ((id) <= 3 && (id) ? &nodes[(id)-1] : NULL)
#include "../mobile_handoff.h"

int main(void) {
    gnb_ctl_block_t ctl = {0};
    ctl.node_zone = calloc(1, sizeof(*ctl.node_zone) + 3 * sizeof(*nodes));
    assert(ctl.node_zone);
    ctl.node_zone->node_num = 3;
    nodes = ctl.node_zone->node;
    gnb_conf_t conf = {.direct_forwarding = 1};
    gnb_core_t core = {.conf = &conf, .local_node = nodes, .ctl_block = &ctl, .now_time_sec = 100};
    for (int i = 0; i < 3; i++) nodes[i].uuid64 = nodes[i].public_key[0] = i + 1;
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
    free(ctl.node_zone);
    puts("PASS handoff relay identity, expiry, policy and one-shot restore");
}
