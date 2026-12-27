// Endpoint-only adapter for the Android and iOS hosts. Leave native UF off:
// turning it on also advertises the phone as a relay to other peers.
#include "gnb.h"
#include "gnb_pf.h"
#include "gnb_payload16.h"
#include "gnb_route_frame.h"
#include "gnb_unified_forwarding.h"
#include "gnb_address.h"
#include "gnb_utc.h"

// In silent mode STD names no return hop. A peer with an empty UF cache
// would wait for the next relay announcement before it could reply. Keep
// the selected next hop and native send path, adding the single-path UF
// footer without enabling UF advertisements or transit on this endpoint.
static int mobile_relay_request(gnb_core_t *core, gnb_pf_ctx_t *ctx) {
    gnb_node_t *via = ctx->fwd_node, *dst = ctx->dst_node;
    gnb_payload16_t *p = ctx->fwd_payload;
    if (!via || !dst || via == dst || via != core->select_fwd_node ||
        !(via->type & GNB_NODE_TYPE_FWD) || !ctx->std_forwarding ||
        ctx->direct_forwarding || ctx->relay_forwarding || ctx->universal_udp4_relay ||
        !p || !(p->sub_type & GNB_PAYLOAD_SUB_TYPE_IPFRAME_STD) ||
        core->conf->lite_mode || core->conf->unified_forwarding != GNB_UNIFIED_FORWARDING_OFF ||
        gnb_utc_action(core, dst->uuid64) != GNB_UTC_NATIVE ||
        gnb_utc_action(core, via->uuid64) != GNB_UTC_NATIVE)
        return ctx->pf_status;

    size_t size = GNB_PAYLOAD16_FRAME_SIZE(p);
    gnb_unified_forwarding_frame_foot_t foot;
    if (size < GNB_PAYLOAD16_HEAD_SIZE + sizeof(gnb_route_frame_head_t))
        return GNB_PF_ERROR;
    if (size + sizeof(foot) > core->conf->payload_block_size ||
        size + sizeof(foot) > UINT16_MAX)
        return ctx->pf_status; // Keep a valid full-size STD packet intact.

    if (dst->unified_forwarding_send_seq < core->now_time_usec)
        dst->unified_forwarding_send_seq = core->now_time_usec;
    foot.src_nodeid = gnb_htonll(core->local_node->uuid64);
    foot.dst_nodeid = gnb_htonll(dst->uuid64);
    foot.unified_forwarding_nodeid = gnb_htonll(via->uuid64);
    foot.unified_forwarding_seq = gnb_htonll(++dst->unified_forwarding_send_seq);
    memcpy((unsigned char *)p + size, &foot, sizeof(foot));
    p->sub_type = (p->sub_type & ~GNB_PAYLOAD_SUB_TYPE_IPFRAME_STD) |
                  GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED;
    gnb_payload16_set_size(p, size + sizeof(foot));
    return ctx->pf_status;
}

// Last TUN filter, after the normal route, compression and encryption filters.
// Native UF learns the return hop on verified inbound frames and also caches
// signed reachability announcements. Reuse its expiry and path-policy checks.
static int mobile_return_path(gnb_core_t *core, gnb_pf_t *filter, gnb_pf_ctx_t *ctx) {
    (void)filter;
    if (core->local_node->type & GNB_NODE_TYPE_SLIENCE)
        return mobile_relay_request(core, ctx);
    gnb_node_t *dst = ctx->dst_node;
    if (!dst || ctx->fwd_node || ctx->relay_forwarding || ctx->universal_udp4_relay ||
        core->fwd_node_ring.num || core->conf->lite_mode ||
        !core->conf->direct_forwarding || core->conf->unified_forwarding != GNB_UNIFIED_FORWARDING_OFF ||
        (dst->node_relay_mode & GNB_NODE_RELAY_FORCE) ||
        gnb_utc_action(core, dst->uuid64) != GNB_UTC_NATIVE)
        return ctx->pf_status;

    size_t size = GNB_PAYLOAD16_FRAME_SIZE(ctx->fwd_payload);
    if (size < GNB_PAYLOAD16_HEAD_SIZE + sizeof(gnb_route_frame_head_t) ||
        size + sizeof(gnb_unified_forwarding_frame_foot_t) > core->conf->payload_block_size ||
        size + sizeof(gnb_unified_forwarding_frame_foot_t) > UINT16_MAX)
        return GNB_PF_ERROR;

    // fwd_node stays NULL. No ordinary path will send the packet again.
    return gnb_unified_forwarding_tun(core, ctx) > 0 ? GNB_PF_FINISH : GNB_PF_DROP;
}

static int mobile_local_only(gnb_core_t *core, gnb_pf_t *filter, gnb_pf_ctx_t *ctx) {
    (void)filter;
    return ctx->dst_uuid64 == core->local_node->uuid64 ? ctx->pf_status : GNB_PF_DROP;
}

static gnb_pf_t endpoint = {
    .name = "mynet_mobile_endpoint",
    .pf_tun_route = mobile_return_path,
    .pf_inet_frame = mobile_local_only,
};

void mynet_mobile_pf_configure(gnb_core_t *core, gnb_pf_core_t *filters) {
    gnb_pf_core_conf(core, filters);
    gnb_pf_install(filters->pf_tun_route_array, &endpoint);
    gnb_pf_install(filters->pf_inet_frame_array, &endpoint);
}

// UF transit is handled before the ordinary INET filters, even with UF off.
// Only pass a UF frame addressed to this phone to the native verifier.
void mynet_mobile_pf_receive(gnb_core_t *core, gnb_pf_core_t *filters,
                             gnb_payload16_t *packet, gnb_sockaddress_t *source) {
    const unsigned flags = GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED |
                           GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED_MULTI_PATH;
    if (packet->sub_type & flags) {
        size_t size = GNB_PAYLOAD16_FRAME_SIZE(packet);
        gnb_unified_forwarding_frame_foot_t foot;
        if ((packet->sub_type & flags) == flags ||
            size < GNB_PAYLOAD16_HEAD_SIZE + sizeof(gnb_route_frame_head_t) + sizeof(foot) ||
            size > core->conf->payload_block_size)
            return;
        memcpy(&foot, (const unsigned char *)packet + size - sizeof(foot), sizeof(foot));
        if (gnb_ntohll(foot.dst_nodeid) != core->local_node->uuid64) return;
    }
    gnb_pf_inet(core, filters, packet, source);
}
