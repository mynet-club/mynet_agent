// Run with tests/run.sh. The transport stub counts handoffs, never sends traffic.
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include "../endpoint.c"

static int sends, received;
static gnb_utc_action_t action;

gnb_utc_action_t gnb_utc_action(gnb_core_t *core, uint64_t peer) {
    assert(core && (peer == 2 || peer == 3));
    return action;
}

int gnb_unified_forwarding_tun(gnb_core_t *core, gnb_pf_ctx_t *ctx) {
    assert(core && ctx->dst_node->uuid64 == 2 && !ctx->fwd_node);
    sends++;
    return 1;
}

void gnb_pf_inet(gnb_core_t *core, gnb_pf_core_t *filters,
                 gnb_payload16_t *packet, gnb_sockaddress_t *source) {
    assert(core && filters && packet && !source);
    received++;
}

void gnb_pf_core_conf(gnb_core_t *core, gnb_pf_core_t *filters) {
    assert(core && filters);
}

int gnb_pf_install(gnb_pf_array_t *a, gnb_pf_t *p) {
    assert(a->num < a->size);
    a->pf[a->num++] = p;
    return 0;
}

unsigned long long gnb_ntohll(unsigned long long x) {
    return __builtin_bswap64(x);
}

unsigned long long gnb_htonll(unsigned long long x) {
    return __builtin_bswap64(x);
}

int main(void) {
    static gnb_node_t me = {.uuid64=1}, peer = {.uuid64=2};
    static gnb_conf_t conf = {.direct_forwarding=1, .payload_block_size=256};
    static gnb_core_t core = {.conf=&conf, .local_node=&me};
    unsigned char buf[256] = {0};
    gnb_payload16_t *p = (void *)buf;
    p->size = htons(100);
    gnb_pf_ctx_t ctx = {.dst_node=&peer, .fwd_payload=p, .pf_status=GNB_PF_DROP};
    gnb_pf_array_t *tun = calloc(1, sizeof(*tun)+2*sizeof(gnb_pf_t *));
    gnb_pf_array_t *inet = calloc(1, sizeof(*inet)+2*sizeof(gnb_pf_t *));
    tun->size = inet->size = 2;
    tun->num = inet->num = 1;
    gnb_pf_core_t filters = {.pf_tun_route_array=tun, .pf_inet_frame_array=inet};
    mynet_mobile_pf_configure(&core, &filters);
    assert(tun->num==2 && inet->num==2);
    gnb_pf_chain_cb_t out = tun->pf[1]->pf_tun_route;
    assert(out(&core,0,&ctx)==GNB_PF_FINISH && sends==1);
    assert(!conf.standard_forwarding && !conf.unified_forwarding);
    ctx.fwd_node=&peer;
    ctx.pf_status=GNB_PF_NEXT;
    assert(out(&core,0,&ctx)==GNB_PF_NEXT);
    ctx.fwd_node=NULL;
    ctx.pf_status=GNB_PF_DROP;
    action=GNB_UTC_FORWARD;
    out(&core,0,&ctx);
    action=GNB_UTC_BLOCK;
    out(&core,0,&ctx);
    action=GNB_UTC_NATIVE;
    me.type=GNB_NODE_TYPE_SLIENCE;
    out(&core,0,&ctx);
    static gnb_node_t relay={.uuid64=3,.type=GNB_NODE_TYPE_FWD};
    core.select_fwd_node=ctx.fwd_node=&relay;
    ctx.std_forwarding=1;
    ctx.pf_status=GNB_PF_NEXT;
    p->sub_type=GNB_PAYLOAD_SUB_TYPE_IPFRAME_STD;
    action=GNB_UTC_BLOCK;
    assert(out(&core,0,&ctx)==GNB_PF_NEXT && ntohs(p->size)==100);
    action=GNB_UTC_NATIVE;
    p->size=htons(255);
    assert(out(&core,0,&ctx)==GNB_PF_NEXT && ntohs(p->size)==255);
    p->size=htons(100);
    assert(out(&core,0,&ctx)==GNB_PF_NEXT && sends==1);
    gnb_unified_forwarding_frame_foot_t hop;
    memcpy(&hop,buf+100,sizeof(hop));
    assert(ntohs(p->size)==100+sizeof(hop) && p->sub_type==GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED);
    assert(gnb_ntohll(hop.src_nodeid)==1 && gnb_ntohll(hop.dst_nodeid)==2 &&
           gnb_ntohll(hop.unified_forwarding_nodeid)==3 && gnb_ntohll(hop.unified_forwarding_seq)==1);
    core.select_fwd_node=ctx.fwd_node=NULL;
    ctx.std_forwarding=0;
    ctx.pf_status=GNB_PF_DROP;
    me.type=0;
    core.fwd_node_ring.num=1;
    out(&core,0,&ctx);
    core.fwd_node_ring.num=0;
    peer.node_relay_mode=GNB_NODE_RELAY_FORCE;
    out(&core,0,&ctx);
    peer.node_relay_mode=0;
    p->size=htons(255);
    assert(out(&core,0,&ctx)==GNB_PF_ERROR && sends==1);
    puts("PASS missing next hop, direct, managed/blocked, silent, explicit and size guards");
    ctx.pf_status=GNB_PF_NEXT;
    ctx.dst_uuid64=2;
    assert(inet->pf[1]->pf_inet_frame(&core,0,&ctx)==GNB_PF_DROP);
    ctx.dst_uuid64=1;
    assert(inet->pf[1]->pf_inet_frame(&core,0,&ctx)==GNB_PF_NEXT);
    for (int mode=0;mode<2;mode++) {
        p->sub_type=mode ? GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED : GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED_MULTI_PATH;
        p->size=htons(100);
        gnb_unified_forwarding_frame_foot_t *foot = (void *)(buf+100-sizeof(*foot));
        foot->dst_nodeid=gnb_ntohll(2);
        mynet_mobile_pf_receive(&core,&filters,p,NULL);
        assert(received==mode);
        foot->dst_nodeid=gnb_ntohll(1);
        mynet_mobile_pf_receive(&core,&filters,p,NULL);
        assert(received==mode+1);
        p->size=htons(4);
        mynet_mobile_pf_receive(&core,&filters,p,NULL);
        assert(received==mode+1);
    }
    puts("PASS local delivery, reject ordinary/explicit and both UF transit forms, reject truncated footer");
    free(tun);
    free(inet);
}
