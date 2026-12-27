// Native filter chain, independent UDP sockets for the peer and the relay.
#include "gnb.h"
#include "gnb_pf.h"
#include "gnb_hash32.h"
#include "gnb_address.h"
#include "gnb_route_frame.h"
#include <assert.h>
#include <poll.h>
#include <stdlib.h>
#include <stdio.h>

extern gnb_pf_t gnb_pf_route;
void mynet_mobile_pf_configure(gnb_core_t *,gnb_pf_core_t *);
void mynet_mobile_pf_receive(gnb_core_t *,gnb_pf_core_t *,gnb_payload16_t *,gnb_sockaddress_t *);

static gnb_conf_t conf;
static gnb_core_t c;
static gnb_node_t me, peer, relay;
static struct pollfd sockets[2];

static void receiver(int i, gnb_node_t *n) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in a={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t len=sizeof(a);
    assert(fd>=0 && !bind(fd,(struct sockaddr *)&a,len));
    assert(!getsockname(fd,(struct sockaddr *)&a,&len));
    sockets[i]=(struct pollfd){fd,POLLIN,0};
    n->udp_sockaddr4=a;
    GNB_HASH32_UINT64_SET(c.uuid_node_map,n->uuid64,n);
}

static int delivered;
static int deliver(gnb_core_t *core, void *data, size_t size) {
    assert(core==&c && size==28 && ((unsigned char *)data)[0]==0x45);
    delivered++;
    return (int)size;
}

// Feed the same relay frame through the original and mobile receive chains.
static void receive_one(gnb_pf_core_t *pf, int mobile, int transit, int standard) {
    unsigned char bytes[2048]={0};
    gnb_payload16_t *p=(void *)bytes;
    gnb_route_frame_head_t *route=(void *)p->data;
    route->magic[0]='S';
    route->magic[1]='U';
    route->ttl=4;
    route->src_uuid64=gnb_htonll(peer.uuid64);
    route->dst_uuid64=gnb_htonll(me.uuid64);
    unsigned char *ip=p->data+sizeof(*route);
    ip[0]=0x45;
    ip[3]=28;
    ip[9]=1;
    memcpy(ip+12,&peer.tun_addr4,4);
    memcpy(ip+16,&me.tun_addr4,4);
    gnb_unified_forwarding_frame_foot_t *foot=(void *)(ip+28);
    foot->src_nodeid=route->src_uuid64;
    foot->dst_nodeid=transit ? gnb_htonll(relay.uuid64) : route->dst_uuid64;
    foot->unified_forwarding_nodeid=gnb_htonll(transit ? me.uuid64 : relay.uuid64);
    p->type=GNB_PAYLOAD_TYPE_IPFRAME;
    p->sub_type=standard ? GNB_PAYLOAD_SUB_TYPE_IPFRAME_STD : GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED;
    gnb_payload16_set_data_len(p,sizeof(*route)+28+(standard ? 0 : sizeof(*foot)));
    gnb_sockaddress_t source={.addr_type=AF_INET};
    source.addr.in=relay.udp_sockaddr4;
    if (mobile) mynet_mobile_pf_receive(&c,pf,p,&source);
    else gnb_pf_inet(&c,pf,p,&source);
}

static void send_one(gnb_pf_core_t *pf,int expected) {
    unsigned char bytes[2048]={0};
    gnb_payload16_t *p=(void *)bytes;
    unsigned char *ip=p->data+sizeof(gnb_route_frame_head_t);
    ip[0]=0x45;
    ip[3]=28;
    ip[9]=1;
    memcpy(ip+12,&me.tun_addr4,4);
    memcpy(ip+16,&peer.tun_addr4,4);
    gnb_payload16_set_data_len(p,sizeof(gnb_route_frame_head_t)+28);
    gnb_pf_tun(&c,pf,p);
    if(expected>=0) {
        assert(poll(sockets,2,500)==1 && sockets[expected].revents==POLLIN);
        ssize_t n=recv(sockets[expected].fd,bytes,sizeof(bytes),0);
        assert(n==GNB_PAYLOAD16_FRAME_SIZE(p));
        assert(!!(p->sub_type & GNB_PAYLOAD_SUB_TYPE_IPFRAME_UNIFIED)==expected);
    }
    assert(poll(sockets,2,25)==0);
}

int main(void) {
    gnb_tun_drv_t driver={.write_tun=deliver};
    c.drv=&driver;
    conf.activate_tun=1;
    c.conf=&conf;
    c.local_node=&me;
    c.now_time_sec=1000;
    conf.udp_socket_type=GNB_ADDR_TYPE_IPV4;
    conf.udp4_socket_num=1;
    conf.payload_block_size=2048;
    conf.direct_forwarding=1;
    conf.activate_detect_worker=0;
    conf.port_detect_range=0;
    strcpy(conf.pf_route,"gnb_pf_route");
    c.udp_ipv4_sockets[0]=socket(AF_INET,SOCK_DGRAM,0);
    c.heap=gnb_heap_create(256);
    c.uuid_node_map=gnb_hash32_create(c.heap,32);
    c.ipv4_node_map=gnb_hash32_create(c.heap,32);
    c.fwdu0_address_ring.address_list=calloc(1,sizeof(gnb_address_list_t));
    me.uuid64=1; peer.uuid64=2; relay.uuid64=3;
    me.tun_addr4.s_addr=inet_addr("10.0.0.1");
    peer.tun_addr4.s_addr=inet_addr("10.0.0.2");
    receiver(0,&peer);
    receiver(1,&relay);
    relay.udp_addr_status=GNB_NODE_STATUS_IPV4_PONG;
    GNB_HASH32_UINT32_SET(c.ipv4_node_map,me.tun_addr4.s_addr,&me);
    GNB_HASH32_UINT32_SET(c.ipv4_node_map,peer.tun_addr4.s_addr,&peer);
    GNB_HASH32_UINT64_SET(c.uuid_node_map,me.uuid64,&me);
    gnb_pf_core_t *pf=gnb_pf_core_init(c.heap,32);
    assert(!gnb_pf_install(pf->pf_install_array,&gnb_pf_route));
    gnb_pf_core_conf(&c,pf);
    gnb_pf_init(&c,pf->pf_install_array);
    gnb_pf_conf(&c,pf->pf_install_array);
    receive_one(pf,0,0,0);
    assert(delivered==1 && peer.unified_forwarding_nodeid==relay.uuid64);
    send_one(pf,-1);
    puts("BASELINE confirmed: no egress without direct/FWD despite fresh return relay");
    mynet_mobile_pf_configure(&c,pf);
    peer.unified_forwarding_nodeid=0;
    peer.unified_forwarding_node_ts_sec=0;
    receive_one(pf,1,0,1);
    assert(delivered==2 && peer.unified_forwarding_nodeid==0);
    send_one(pf,-1);
    puts("BASELINE STD reaches TUN without learning a reverse route");
    receive_one(pf,1,0,0);
    assert(delivered==3 && peer.unified_forwarding_nodeid==relay.uuid64);
    peer.udp_addr_status=GNB_NODE_STATUS_IPV4_PONG;
    receive_one(pf,1,1,0);
    assert(delivered==3 && poll(sockets,2,25)==0);
    peer.udp_addr_status=0;
    send_one(pf,1);
    peer.udp_addr_status=GNB_NODE_STATUS_IPV4_PONG;
    send_one(pf,0);
    peer.udp_addr_status=0;
    c.now_time_sec+=100;
    send_one(pf,-1);
    peer.unified_forwarding_node_array[0].uuid64=relay.uuid64;
    peer.unified_forwarding_node_array[0].last_ts_sec=c.now_time_sec;
    send_one(pf,1);
    memset(peer.unified_forwarding_node_array,0,sizeof(peer.unified_forwarding_node_array));
    peer.unified_forwarding_nodeid=0;
    me.type=GNB_NODE_TYPE_SLIENCE;
    c.fwd_node_ring.nodes[0]=&relay;
    c.fwd_node_ring.num=1;
    relay.type|=GNB_NODE_TYPE_FWD;
    send_one(pf,1);
    assert(!conf.activate_detect_worker && !conf.port_detect_range &&
           !conf.unified_forwarding && !conf.standard_forwarding);
    puts("PASS return relay, P2P priority, expiry, announced path, no duplicates, unchanged probing");
}
