#pragma once
#include <string.h>
#include "gnb_node.h"
#include "gnb_utc.h"
#include "mobile_link.h"

// Transfer recent return hops and signed candidates, never a socket, UDP address, PONG,
// traffic counter or grant. Both calls run under the host lifecycle lock,
// after joining old workers and before starting the new workers respectively.
typedef struct {
    uint64_t id;
    uint8_t public_key[32];
} mobile_identity;

typedef struct {
    mobile_identity peer, via;
    uint64_t learned;
    int candidate;
} mobile_hop;

typedef struct {
    mobile_identity local;
    mobile_hop hops[128];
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
                                     uint64_t learned, int candidate) {
    uint64_t now = core->now_time_sec;
    uint64_t ttl = candidate ? GNB_UNIFIED_FORWARDING_NODE_ARRAY_EXPIRED_SEC :
                               GNB_UNIFIED_FORWARDING_NODE_EXPIRED_SEC;
    return learned && learned <= now && now - learned <= ttl &&
        peer && via && via != peer && peer != core->local_node && via != core->local_node &&
        !core->conf->lite_mode && core->conf->direct_forwarding &&
        core->conf->unified_forwarding == GNB_UNIFIED_FORWARDING_OFF && !core->fwd_node_ring.num &&
        !((core->local_node->type | via->type) & GNB_NODE_TYPE_SLIENCE) &&
        !(peer->node_relay_mode & GNB_NODE_RELAY_FORCE) &&
        gnb_utc_action(core, peer->uuid64) == GNB_UTC_NATIVE &&
        gnb_utc_action(core, via->uuid64) == GNB_UTC_NATIVE;
}

typedef struct {
    unsigned total;
    unsigned measured;
    const char *reason;
} mobile_hop_diag;

// Require both an unexpired announcement and a measured path on this
// bearer. A recovered return hop keeps priority until requests stall.
// Rotate round-robin across all measured candidates so candidate #3+ is never starved.
static inline int mobile_select_measured_hop_diag(gnb_core_t *core, gnb_node_t *peer,
                                                  unsigned missed, mobile_hop_diag *diag) {
    uint64_t now = core->now_time_sec;
    uint64_t current = peer->unified_forwarding_nodeid;
    uint64_t since = peer->unified_forwarding_node_ts_sec;
    int rotate = missed >= 4 && missed % 4 == 0 && since != now;
    int live = 0;
    if (diag) {
        diag->total = 0;
        diag->measured = 0;
        diag->reason = "none";
    }
    if (current && since && since <= now && now - since <= GNB_UNIFIED_FORWARDING_NODE_EXPIRED_SEC) {
        gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, current);
        int measured = via && mynet_mobile_measured_family(via, now);
        int recent_rx = via && peer->relay_receive_ts_sec == since &&
            (measured || via->udp_sockaddr4.sin_port != 0);
        live = via && (measured || recent_rx) && mobile_hop_allowed(core, peer, via, since, 0);
        if (live && !rotate) {
            if (diag) diag->reason = measured ? "keep" : "keep_rx";
            return 1;
        }
    }
    struct {
        uint64_t id;
        uint64_t ts;
    } cands[GNB_UNIFIED_FORWARDING_NODE_ARRAY_SIZE];
    size_t count = 0;
    unsigned total = 0;
    for (size_t j = 0; j < GNB_UNIFIED_FORWARDING_NODE_ARRAY_SIZE; ++j) {
        gnb_unified_forwarding_node_t entry = peer->unified_forwarding_node_array[j];
        if (!entry.uuid64) break;
        gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, entry.uuid64);
        if (!via || !mobile_hop_allowed(core, peer, via, entry.last_ts_sec, 1)) continue;
        total++;
        if (!mynet_mobile_measured_family(via, now)) continue;
        size_t k = 0;
        while (k < count && cands[k].id != entry.uuid64) ++k;
        if (k < count) {
            if (entry.last_ts_sec > cands[k].ts) cands[k].ts = entry.last_ts_sec;
        } else {
            cands[count].id = entry.uuid64;
            cands[count].ts = entry.last_ts_sec;
            count++;
        }
    }
    if (diag) {
        diag->total = total;
        diag->measured = (unsigned)count;
    }
    if (!count) {
        if (diag) diag->reason = live ? "keep_only" : "none";
        return live;
    }
    // Sort measured candidates by freshness descending, tie-breaking by id ascending.
    for (size_t i = 1; i < count; ++i) {
        uint64_t id = cands[i].id, ts = cands[i].ts;
        size_t p = i;
        while (p > 0 && (cands[p - 1].ts < ts ||
               (cands[p - 1].ts == ts && cands[p - 1].id > id))) {
            cands[p] = cands[p - 1];
            --p;
        }
        cands[p].id = id;
        cands[p].ts = ts;
    }
    uint64_t best = cands[0].id;
    size_t idx = count;
    for (size_t i = 0; i < count; ++i) {
        if (cands[i].id == current) {
            idx = i;
            break;
        }
    }
    if (rotate) {
        if (idx < count) {
            if (count == 1) {
                if (diag) diag->reason = "only_one";
                return live;
            }
            best = cands[(idx + 1) % count].id;
        }
        if (diag) diag->reason = "rotate";
    } else if (idx < count) {
        best = cands[idx].id;
        if (diag) diag->reason = "keep_cand";
    } else if (diag) {
        diag->reason = "pick";
    }
    peer->unified_forwarding_nodeid = best;
    peer->unified_forwarding_node_ts_sec = now;
    return 1;
}

static inline int mobile_select_measured_hop(gnb_core_t *core, gnb_node_t *peer, unsigned missed) {
    return mobile_select_measured_hop_diag(core, peer, missed, NULL);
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
        if (mobile_hop_allowed(core, peer, via, learned, 0))
            cache->hops[cache->count++] = (mobile_hop){ mobile_identity_of(peer), mobile_identity_of(via), learned, 0 };
    }
    // Keep alternatives. Losing all but the freshest Wi-Fi announcement
    // can strand a peer until the next 35-second advertisement on LTE.
    const size_t capacity = sizeof cache->hops / sizeof cache->hops[0];
    for (size_t i = 0; i < core->ctl_block->node_zone->node_num && cache->count < capacity; ++i) {
        gnb_node_t *peer = &core->ctl_block->node_zone->node[i];
        size_t begin = cache->count;
        for (size_t j = 0; j < GNB_UNIFIED_FORWARDING_NODE_ARRAY_SIZE &&
             cache->count < capacity && cache->count - begin < 8; ++j) {
            gnb_unified_forwarding_node_t entry = peer->unified_forwarding_node_array[j];
            if (!entry.uuid64) break;
            gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, entry.uuid64);
            if (!mobile_hop_allowed(core, peer, via, entry.last_ts_sec, 1)) continue;
            size_t k = begin;
            while (k < cache->count && cache->hops[k].via.id != entry.uuid64) ++k;
            if (k < cache->count) {
                if (entry.last_ts_sec > cache->hops[k].learned) cache->hops[k].learned = entry.last_ts_sec;
                continue;
            }
            cache->hops[cache->count++] = (mobile_hop){
                mobile_identity_of(peer), mobile_identity_of(via), entry.last_ts_sec, 1 };
        }
    }
}

static inline size_t mobile_restore_hops(mobile_handoff *cache, gnb_core_t *core) {
    size_t count = cache->count;
    cache->count = 0;
    if (!count || !mobile_matches(core->local_node, &cache->local)) return 0;
    size_t restored = 0;
    for (size_t i = 0; i < count; ++i) {
        mobile_hop *h = &cache->hops[i];
        gnb_node_t *peer = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, h->peer.id);
        gnb_node_t *via = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, h->via.id);
        if (!mobile_matches(peer, &h->peer) || !mobile_matches(via, &h->via) ||
            !mobile_hop_allowed(core, peer, via, h->learned, h->candidate)) continue;
        if (h->candidate) {
            gnb_unified_forwarding_node_t *slot = peer->unified_forwarding_node_array;
            size_t k = 0;
            while (k < GNB_UNIFIED_FORWARDING_NODE_ARRAY_SIZE && slot[k].uuid64 &&
                   slot[k].uuid64 != h->via.id) ++k;
            if (k == GNB_UNIFIED_FORWARDING_NODE_ARRAY_SIZE || slot[k].uuid64) continue;
            slot[k].uuid64 = h->via.id;
            slot[k].last_ts_sec = h->learned;
            restored++;
            continue;
        }
        if (peer->unified_forwarding_nodeid) continue;
        restored++;
        peer->unified_forwarding_nodeid = h->via.id;
        peer->unified_forwarding_node_ts_sec = h->learned;
    }
    return restored;
}
