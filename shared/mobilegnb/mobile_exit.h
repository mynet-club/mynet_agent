#pragma once
// Include once in the mobile host that owns the single native core.
// Worker hooks retain requests only for the current startup window.
#include "gnb_udp.h"
#include "gnb_node.h"
#include "gnb_proxy.h"
#include "gnb_utc.h"
#include "gnb_probe_hooks.h"
#include "ed25519/ed25519.h"
#include "mobile_link.h"
#include "mobile_discovery.h"

// Written before starting any worker and immutable until all have joined.
typedef struct {
    uint64_t ids[GNB_PROXY_MAX_EXITS];
    size_t count;
} mobile_exit_list;
static mobile_exit_list g_exits;
// Explicitly paused UTC has no path table. Serialize just the retry slots
// in that case. Only the native node worker can request a measurement.
static pthread_mutex_t mobile_slot_lock = PTHREAD_MUTEX_INITIALIZER;
static void mobile_probe_lock(gnb_core_t *core) {
    if (core->utc_policy) gnb_path_lock(core->utc_policy);
    else pthread_mutex_lock(&mobile_slot_lock);
}
static void mobile_probe_unlock(gnb_core_t *core) {
    if (core->utc_policy) gnb_path_unlock(core->utc_policy);
    else pthread_mutex_unlock(&mobile_slot_lock);
}

// Never carry an address or a signed request across a socket restart.
static mobile_exit_probe exit_probes[GNB_PROXY_MAX_EXITS];
static int accepting_probes;
enum { EXIT_STARTUP_SECONDS = 30 };

// Retain the native ordinary query only for the active default exits.
// A bearer change can lose the first PUSH and otherwise cost 39 seconds.
static void remember_exit_query(gnb_core_t *core, const gnb_address_t *addresses,
                                size_t count, const gnb_payload16_t *payload) {
    if (!core->local_node || !count || !core->conf->direct_forwarding ||
        core->conf->lite_mode || (core->local_node->type & GNB_NODE_TYPE_SLIENCE)) return;
    uint64_t id = mobile_query_target(payload, core->local_node->uuid64);
    if (!id) return;
    for (size_t j = 0; j < g_exits.count; ++j) {
        if (g_exits.ids[j] != id) continue;
        mobile_probe_lock(core);
        mobile_exit_probe *slot = &exit_probes[j];
        if (accepting_probes) {
            memcpy(slot->query, payload, sizeof(slot->query));
            slot->index_count = count > 2 ? 2 : count;
            memcpy(slot->indexes, addresses, slot->index_count * sizeof(*addresses));
        }
        mobile_probe_unlock(core);
        break;
    }
}

void mynet_mobile_index_list_send(gnb_core_t *core, gnb_address_list_t *list,
                             gnb_payload16_t *payload, uint32_t interval_usec) {
    if (core->ctl_block->core_zone->gnb_core_flag != GNB_CORE_FLAG_START) return;
    gnb_send_address_list_through_all_sockets(core, list, payload, interval_usec);
    remember_exit_query(core, list->array, list->num, payload);
}

// Index workers check their stop flag only between batches. Skip pending
// paced sends once the extension requests stop, including a socket rebind.
// The core remains alive until every worker has actually exited.
void mynet_mobile_index_send(gnb_core_t *core, gnb_address_t *address,
                        gnb_payload16_t *payload, uint32_t interval_usec) {
    if (core->ctl_block->core_zone->gnb_core_flag != GNB_CORE_FLAG_START) {
        return;
    }
    gnb_send_to_address_through_all_sockets(core, address, payload, interval_usec);
    if (payload->type == GNB_PAYLOAD_TYPE_INDEX)
        remember_exit_query(core, address, 1, payload);
}

static void remember_exit_probe(gnb_core_t *core, uint64_t peer, const gnb_address_t *address,
                                const gnb_payload16_t *payload) {
    if (!core->local_node || !peer || address->type != AF_INET ||
        !address->port || !core->conf->direct_forwarding || core->conf->lite_mode ||
        (core->local_node->type & GNB_NODE_TYPE_SLIENCE) ||
        !mobile_ordinary_request(payload, core->local_node->uuid64, peer)) return;
    for (size_t j = 0; j < g_exits.count; ++j) {
        if (g_exits.ids[j] != peer) continue;
        mobile_probe_lock(core);
        mobile_exit_probe *slot = &exit_probes[j];
        // Allow one final compatibility send only after a new index
        // response, never by replaying an expired DETECT.
        if (accepting_probes && (slot->attempts < 2 || (slot->queries && slot->attempts == 2))) {
            memcpy(slot->bytes, payload, sizeof(slot->bytes));
            slot->address = *address;
            slot->pending = 1;
        }
        mobile_probe_unlock(core);
        break;
    }
}

// Preserve the peer ID so managed discovery still enforces its per-peer budget.
void mynet_mobile_detect_send(gnb_core_t *core, uint64_t peer, gnb_address_t *address,
                         gnb_payload16_t *payload, uint32_t interval_usec) {
    if (core->ctl_block->core_zone->gnb_core_flag == GNB_CORE_FLAG_START) {
        // Managed sends already consume the shared 20/s budget per socket.
        // Sleeping here also stalls ordinary replies and signed PUSH processing
        // on the same index worker until the grant has expired.
#ifdef GNB_NO_PROBE
        const uint32_t delay = interval_usec;
#else
        const uint32_t delay = (core->probe && peer) ? 0 : interval_usec;
#endif
        gnb_send_detect_probe(core, peer, address, payload, delay);
        remember_exit_probe(core, peer, address, payload);
    }
}

// Index PUSH bursts share two packets of credit. Retry after refill on
// the existing keepalive loop. First use the original request, then the
// signed 1.6.9.2 layout already supported by the native receive path.
static void retry_exit_probe(gnb_core_t *core, size_t j, unsigned tick) {
    uint64_t id = g_exits.ids[j];
    if (!core->local_node || !gnb_proxy_is_client()) return;
    mobile_probe_lock(core);
    mobile_exit_probe *slot = &exit_probes[j];
    // A PUSH alone proves neither direction of reachability. Keep the
    // original query until a path is confirmed. Give a pending DETECT
    // priority so a query cannot consume its socket budget.
    int query = mobile_query_due(slot, tick);
    if ((!slot->pending && !query) || !g_running ||
        core->ctl_block->core_zone->gnb_core_flag != GNB_CORE_FLAG_START) goto done;
    gnb_node_t *peer = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, id);
    if (!peer || ((peer->type | core->local_node->type) & GNB_NODE_TYPE_SLIENCE) ||
        (peer->node_relay_mode & GNB_NODE_RELAY_FORCE) || id == core->local_node->uuid64 ||
        mynet_mobile_measured_family(peer, core->now_time_sec) || mynet_mobile_relay_active(peer, core->now_time_sec) ||
        gnb_utc_action(core, id) != GNB_UTC_NATIVE || !gnb_ext_probe_discovery(core, id) ||
        gnb_ext_probe_ticket(core, core->local_node->uuid64, id)) {
        slot->pending = 0;
        slot->index_count = 0;
        goto done;
    }
    if (query) {
        // A single socket per index. Do not fan out across all UDP sockets.
        for (size_t i = 0; i < slot->index_count; ++i) {
            if (!gnb_ext_probe_consume_budget(core, id)) break;
            gnb_send_to_address(core, &slot->indexes[i], (gnb_payload16_t *)slot->query);
            if (!i) mobile_query_sent(slot, tick);
        }
        goto done;
    }
    if (!mobile_probe_fresh(slot, core->now_time_sec)) {
        slot->pending = 0;
        goto done;
    }
    unsigned char bytes[GNB_PAYLOAD16_HEAD_SIZE + GNB_DETECT_169_SIZE] = {0};
    gnb_payload16_t *request = (gnb_payload16_t *)slot->bytes;
    if (++slot->attempts >= 2) {
        slot->pending = 0;
        memcpy(bytes, request, GNB_PAYLOAD16_HEAD_SIZE + sizeof(struct detect_addr_frame_data));
        request = (gnb_payload16_t *)bytes;
        gnb_payload16_set_data_len(request, GNB_DETECT_169_SIZE);
        size_t len = gnb_detect_signed_size(GNB_DETECT_169_SIZE);
        ed25519_sign(request->data + len, request->data, len,
                     core->ed25519_public_key, core->ed25519_private_key);
    }
    // This performs the native budget and UTC checks for every socket.
    // A PUSH can include several candidates. Prefer the verified incoming
    // address to an arbitrary last candidate from the index response.
    gnb_address_t target = slot->address;
    if ((peer->udp_addr_status & GNB_NODE_STATUS_IPV4_PING) &&
        peer->udp_sockaddr4.sin_port && peer->udp_sockaddr4.sin_addr.s_addr &&
        (!peer->addr4_update_ts_sec || mynet_mobile_fresh_rx(peer->addr4_update_ts_sec, core->now_time_sec))) {
        gnb_address4_set(&target, &peer->udp_sockaddr4);
    }
    gnb_send_detect_probe(core, id, &target, request, 0);
done:
    mobile_probe_unlock(core);
}

// Ask the native worker to measure an already discovered exit. Only move
// the heartbeat deadline. The signed challenge, path and RTT belong to GNB.
static int request_exit_measurement(gnb_core_t *core, uint64_t id, uint64_t now) {
    if (!core->utc_policy || !core->local_node || !core->node_worker ||
        core->conf->lite_mode || !core->conf->direct_forwarding ||
        id == core->local_node->uuid64 || !gnb_proxy_is_client()) return 0;

    int requested = 0;
    mobile_probe_lock(core);
    gnb_node_t *peer = GNB_HASH32_UINT64_GET_PTR(core->uuid_node_map, id);
    if (peer && !(core->local_node->type & GNB_NODE_TYPE_SLIENCE) &&
        mynet_mobile_exit_due(peer, now) &&
        gnb_utc_action(core, id) == GNB_UTC_NATIVE && gnb_ext_probe_discovery(core, id)) {
        peer->ping_ts_sec = 0;
        core->utc_policy->sync_requested = 1;
        requested = 1;
    }
    mobile_probe_unlock(core);
    return requested;
}

typedef struct {
    unsigned attempts[GNB_PROXY_MAX_EXITS];
    unsigned next[GNB_PROXY_MAX_EXITS];
} mobile_exit_schedule;

static void mobile_exit_begin(const uint64_t *ids, size_t count) {
    if (!ids || count > GNB_PROXY_MAX_EXITS) count = 0;
    memset(exit_probes, 0, sizeof(exit_probes));
    accepting_probes = count > 0;
    g_exits.count = count;
    if (count) memcpy(g_exits.ids, ids, count * sizeof(*ids));
}

static void mobile_exit_tick(gnb_core_t *core, mobile_exit_schedule *schedule, unsigned tick) {
    // Reuse the one-second keepalive loop. No recurring probes after startup.
    if (tick > 0 && tick < EXIT_STARTUP_SECONDS) {
        for (size_t j = 0; j < g_exits.count; ++j) {
            if (tick >= schedule->next[j] && schedule->attempts[j] < 2 &&
                request_exit_measurement(core, g_exits.ids[j], core->now_time_sec)) {
                ++schedule->attempts[j];
                schedule->next[j] = tick + 6;
            }
        }
    }
    if (tick == EXIT_STARTUP_SECONDS) {
        mobile_probe_lock(core);
        accepting_probes = 0;
        memset(exit_probes, 0, sizeof(exit_probes));
        mobile_probe_unlock(core);
    }
}
