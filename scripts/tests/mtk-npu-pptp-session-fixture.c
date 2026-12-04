/* SPDX-License-Identifier: GPL-2.0-only */
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>

enum { DEV_PATH_PPTP = 1, NPU_NETWORK_IP, NPU_MAC_ETH, NPU_TUNNEL_PPTP, ETH_P_IP = 0x800 };
struct net { struct { unsigned inum; } ns; };
static struct net init_net = { .ns.inum = 1 };
struct pptp_offload_key {
	uint64_t cookie;
	uint32_t netns, local_addr, peer_addr;
	uint16_t local_id, peer_id;
};
struct pptp_seq { struct pptp_offload_key key; bool closed; };
struct net_device_path {
	int type;
	struct net *dev;
	struct {
		unsigned char h_dest[6], h_source[6], ttl, tos;
		struct { uint32_t ip; } sip, dip;
		struct { unsigned call_id, peer_call_id, seq_sent; uint64_t cookie; } pptp;
	} tunnel;
};
struct npu_params {
	struct { int type; struct { unsigned char h_dest[6], h_source[6]; uint16_t h_proto; } eth; } mac;
	struct { int type; struct { uint32_t sip, dip; unsigned char ttl, tos, proto; } ip; } network;
	struct { int type; struct { uint16_t ul_call_id, dl_call_id; } pptp; } tunnel;
};
struct npu_tnl_input {
	struct { const struct net_device_path *path; } flow;
	uint64_t session_cookie;
};
#define dev_net(dev) (dev)
#define ether_addr_copy(dest, src) memcpy(dest, src, 6)
#define spin_lock_irqsave(lock, flags) ((flags) = 0)
#define spin_unlock_irqrestore(lock, flags) ((void)(flags))
#define IS_ERR(ptr) ((uintptr_t)(ptr) >= (uintptr_t)-4095)
#define PTR_ERR(ptr) ((intptr_t)(ptr))

static struct pptp_seq record;
static bool existing;
static int create_error;
static struct pptp_seq *pptp_seq_find(uint64_t cookie)
{
	return existing && record.key.cookie == cookie ? &record : NULL;
}
static struct pptp_seq *pptp_seq_create(const struct pptp_offload_key *key, unsigned last)
{
	assert(key->cookie == 5 && last == 44);
	if (create_error)
		return (struct pptp_seq *)(intptr_t)create_error;
	existing = true;
	record.key = *key;
	return &record;
}

/* @PRODUCTION_FUNCTIONS@ */

int main(void)
{
	struct net_device_path path = {
		.type = DEV_PATH_PPTP, .dev = &init_net,
		.tunnel = { .sip.ip = 1, .dip.ip = 2, .ttl = 60, .tos = 8,
			    .pptp = { .call_id = 321, .peer_call_id = 123, .seq_sent = 44, .cookie = 5 } },
	};
	struct npu_tnl_input input = { .flow.path = &path };
	struct npu_params params = {};

	assert(!pptp_tnl_flow_param_setup(&path, &params));
	assert(params.network.ip.sip == 1 && params.network.ip.dip == 2);
	assert(params.network.ip.proto == IPPROTO_GRE && params.network.ip.ttl == 60 && params.network.ip.tos == 8);
	assert(params.tunnel.pptp.ul_call_id == htons(123) && params.tunnel.pptp.dl_call_id == htons(321));
	create_error = -ENOMEM;
	assert(pptp_flow_session_prepare(&input, &params) == -ENOMEM && !input.session_cookie);
	create_error = -ENOTCONN;
	assert(pptp_flow_session_prepare(&input, &params) == -ENOTCONN && !input.session_cookie);
	create_error = 0;
	assert(!pptp_flow_session_prepare(&input, &params) && input.session_cookie == 5);
	input.session_cookie = 0;
	record.closed = true;
	assert(pptp_flow_session_prepare(&input, &params) == -ESTALE && !input.session_cookie);
	record.closed = false;
	params.tunnel.pptp.ul_call_id = htons(124);
	assert(pptp_flow_session_prepare(&input, &params) == -ESTALE && !input.session_cookie);
	return 0;
}
