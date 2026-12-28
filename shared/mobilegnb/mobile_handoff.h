#pragma once
#include <string.h>
#include "gnb_node.h"
#include "gnb_utc.h"

// Transfer only a recent return hop, never a socket, UDP address, PONG,
// traffic counter or grant. Both calls run under the host lifecycle lock,
// after joining old workers and before starting the new workers respectively.
typedef struct {
    uint64_t id;
    uint8_t public_key[32];
} mobile_identity;

typedef struct {
    mobile_identity peer, via;
    uint64_t learned;
} mobile_hop;

typedef struct {
    mobile_identity local;
    mobile_hop hops[64];
    size_t count;
} mobile_handoff;

static inline mobile_identity mobile_identity_of(const gnb_node_t *n) {
    mobile_identity who = { .id = n->uuid64 };
    memcpy(who.public_key, n->public_key, sizeof who.public_key);
    return who;
}

static inline int mobile_matches(const gnb_node_t *n, const mobile_identity *who) {
    static const uint8_t empty[32];
    return n && who->id && n->uuid64 == who->id &&
        memcmp(who->public_key, empty, sizeof empty) &&
        !memcmp(who->public_key, n->public_key, sizeof empty);
}

static inline int mobile_hop_allowed(gnb_core_t *core, gnb_node_t *peer, gnb_node_t *via,
                                     uint64_t learned, uint64_t now) {
    return learned && learned <= now && now - learned <= GNB_UNIFIED_FORWARDING_NODE_EXPIRED_SEC &&
        peer && via && via != peer && peer != core->local_node && via != core->local_node &&
        !core->conf->lite_mode && core->conf->direct_forwarding &&
        core->conf->unified_forwarding == GNB_UNIFIED_FORWARDING_OFF && !core->fwd_node_ring.num &&
        !((core->local_node->type | via->type) & GNB_NODE_TYPE_SLIENCE) &&
        !(peer->node_relay_mode & GNB_NODE_RELAY_FORCE) &&
        gnb_utc_action(core, peer->uuid64) == GNB_UTC_NATIVE &&
        gnb_utc_action(core, via->uuid64) == GNB_UTC_NATIVE;
}

static inline void mobile_save_hops(mobile_handoff *cache, gnb_core_t *core) {
    cache->count = 0;
    if (!core->local_node) return;
    cache->local = mobile_identity_of(core->local_node);
    for (size_t i = 0; i < core->ctl_block->node_zone->node_num &&
         cache->count < sizeof cache->hops / sizeof cache->hops[0]; ++i) {
        gnb_node_t *peer = &core->ctl_block->node_zone->node[i];
        uint64_t learned = peer->unified_forwarding_node_ts_sec;
        if (!peer->unified_forwarding_nodeid || peer->relay_receive_ts_sec != learned) continue;
        gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, peer->unified_forwarding_nodeid);
        if (mobile_hop_allowed(core, peer, via, learned, core->now_time_sec))
            cache->hops[cache->count++] = (mobile_hop){ mobile_identity_of(peer), mobile_identity_of(via), learned };
    }
}

static inline void mobile_restore_hops(mobile_handoff *cache, gnb_core_t *core) {
    size_t count = cache->count;
    cache->count = 0;
    if (!count || !mobile_matches(core->local_node, &cache->local)) return;
    for (size_t i = 0; i < count; ++i) {
        mobile_hop *h = &cache->hops[i];
        gnb_node_t *peer = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, h->peer.id);
        gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, h->via.id);
        if (!mobile_matches(peer, &h->peer) || !mobile_matches(via, &h->via) ||
            peer->unified_forwarding_nodeid ||
            !mobile_hop_allowed(core, peer, via, h->learned, core->now_time_sec)) continue;
        peer->unified_forwarding_nodeid = h->via.id;
        peer->unified_forwarding_node_ts_sec = h->learned;
    }
}
