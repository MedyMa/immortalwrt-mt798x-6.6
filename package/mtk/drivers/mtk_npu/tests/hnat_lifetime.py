#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Run with a fully patched kernel tree as the sole argument."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

src = Path(sys.argv[1]) / 'drivers/net/ethernet/mediatek/mtk_hnat'
hooks = (src/'hnat_nf_hook.c').read_text()
owner = (src/'hnat.c').read_text()
account = (src/'hnat_account.c').read_text()


def fn(name, source=hooks):
    i = source.index(name)
    return source[i:source.index('\n}', i)+2] + '\n'


c = r"""
#include <assert.h>
#include <stdlib.h>
#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#define MAX_EXT_DEVS 63
#define MAX_IF_NUM 64
#define MAX_EXT_PREFIX_NUM 3
#define IFNAMSIZ 16
#define IFF_UP 1
#define NETREG_REGISTERED 1
#define READ_ONCE(v) (v)
#define WRITE_ONCE(v,x) ((v)=(x))
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p,x) (*(p)=(x))
#define ARRAY_SIZE(a) (sizeof(a)/sizeof(a[0]))
#define kzalloc(n,g) calloc(1,n)
#define kfree free
#define dev_put(d) assert(--(d)->refs>=0)
#define dev_hold(d) ((d)->refs++)
#define pr_info(...)
#define net_eq(n,m) 1
#define spin_lock_bh(x) assert(!(*(x))++)
#define spin_unlock_bh(x) assert(!--(*(x)))
#define netif_carrier_ok(dev) ((dev)->carrier)
#define netdev_for_each_lower_dev(br,dev,pos) for(dev=lower_port;dev;dev=NULL)
#define __dev_get_by_name(net,name) lookup(name)
struct list_head {int n;};
struct net_device {char name[16];int ifindex,reg_state,flags,carrier,refs;};
struct extdev_entry {char name[16]; struct net_device *dev;};
static struct net_device all[65], *ppd_dev, *lower_port;
static struct net_device *lookup(const char *name) {
    for(int i=0;i<65;i++) if(!strcmp(all[i].name,name)) return &all[i];
    return NULL;
}
static struct {int whnat;} data={1};
static struct {
    typeof(data) *data;
    struct net_device *wifi_hook_if[64], *g_ppdev, *g_wandev;
    struct extdev_entry *ext_if[63];
    char *ext_if_prefix[3],*wan,*ppd;
    int guest_en;
} h={.data=&data,.guest_en=1,.wan="eth0",.ppd="eth0",.ext_if_prefix={"ra"}},*hnat_priv=&h;
static int hnat_ext_lock,live=1;
#define hnat_external_callback_enter() live
#define hnat_external_callback_exit()
int ext_if_add(struct extdev_entry *);
""" + hooks[hooks.index('static inline uint8_t get_wifi_hook_if_index_from_dev'):hooks.index('/* Match a real MAC')] + fn(
    'int ext_if_del(') + fn('static void ppd_dev_setting(') + hooks[
    hooks.index('static void mtk_ppe_dev_register_hook_body('):hooks.index('static unsigned int mtk_hnat_accel_type(')] + fn(
    'static void hnat_release_netdev(', owner) + r"""
#include <arpa/inet.h>
typedef uint32_t u32;
#define U32_MAX UINT32_MAX
#define IPS_DST_NAT 1
#define IP_CT_DIR_ORIGINAL 0
#define IP_CT_DIR_REPLY 1
struct nf_conntrack_tuple { struct {int protonum;union {uint16_t all;} u;} dst,src; };
struct nf_conn {struct {struct nf_conntrack_tuple tuple;} tuplehash[2];u32 mark,status;bool dying,templ;};
#define nf_ct_is_template(c) ((c)->templ)
#define nf_ct_is_dying(c) ((c)->dying)
#define CONFIG_NF_CONNTRACK_MARK 1
""" + fn('static bool passwall_skip(', account) + r"""
static void check_passwall(void) {
    u32 m=0x50005731;
    struct nf_conn c={0};
    assert(!passwall_skip(0,NULL,m));
    assert(passwall_skip(m,NULL,0));
    for(int udp=0;udp<=1;udp++) {
        c.tuplehash[0].tuple.dst.protonum=udp?IPPROTO_UDP:IPPROTO_TCP;
        c.tuplehash[0].tuple.dst.u.all=htons(443);
        assert(!passwall_skip(m,&c,0));
        assert(passwall_skip(U32_MAX,&c,0));
        assert(passwall_skip(m,&c,m));
        assert(passwall_skip(m,&c,0x1ff));
        c.mark=m;assert(passwall_skip(m,&c,0));
        c.mark=0xff;assert(passwall_skip(m,&c,0));c.mark=0;
        c.status=IPS_DST_NAT;assert(passwall_skip(m,&c,0));c.status=0;
        c.tuplehash[0].tuple.dst.u.all=htons(53);assert(passwall_skip(m,&c,0));
        c.tuplehash[0].tuple.dst.u.all=htons(443);
        c.tuplehash[1].tuple.src.u.all=htons(53);assert(passwall_skip(m,&c,0));
        c.tuplehash[1].tuple.src.u.all=htons(443);
        c.dying=true;assert(passwall_skip(m,&c,0));c.dying=false;
        c.templ=true;assert(passwall_skip(m,&c,0));c.templ=false;
    }
    puts("PASS HNAT PassWall policy: TCP/UDP marks, connection marks, NAT, DNS, transition guard and direct control");
}
int main(void) {
    check_passwall();
    struct net_device *eth=&all[63],*d=all;
    *eth=(struct net_device){"eth0",64,1,1,1,0};
    all[64]=(struct net_device){"br-lan",65,1,1,1,0};
    for(int i=0;i<63;i++){
        all[i]=(struct net_device){"",i+1,1,1,1,0};
        snprintf(all[i].name,16,"ra%d",i);
    }
    lower_port=d;
    for(int i=0;i<2048;i++) {
        live=1;
        if(i%2) extif_set_dev(d,1);
        mtk_ppe_dev_register_hook(d);
        mtk_ppe_dev_register_hook(d);
        extif_set_dev(d,1);
        assert(get_ext_device_number()==1 && d->refs==2);
        ppd_dev_setting(NULL);
        assert(ppd_dev==d && h.g_ppdev==eth && h.g_wandev==eth);
        ppd_dev_setting(eth);assert(h.g_ppdev==d && !h.g_wandev);
        ppd_dev_setting(d);assert(!ppd_dev && h.g_ppdev==eth);
        assert(get_dev_from_index(1)==d && !get_dev_from_index(327));
        live=i%2;
        mtk_ppe_dev_unregister_hook(d);
        mtk_ppe_dev_unregister_hook_body(d);
        assert(!get_dev_from_index(1) && !d->refs && !eth->refs);
    }
    live=1;
    d->reg_state=2;mtk_ppe_dev_register_hook(d);assert(!d->refs);
    d->reg_state=1;
    for(int i=0;i<63;i++) mtk_ppe_dev_register_hook(&all[i]);
    assert(get_ext_device_number()==63);
    hnat_release_netdev();hnat_release_netdev();
    assert(!get_ext_device_number() && !ppd_dev && !h.g_ppdev && !h.g_wandev);
    for(int i=0;i<65;i++) assert(!all[i].refs);
    puts("PASS 2048 Wi-Fi registration orders and restarts, disabled callbacks, PPD withdrawal, full table and repeat cleanup");
}
"""
assert 'mtk_ppe_dev_unregister_hook_body(dev);' in hooks.split('case NETDEV_UNREGISTER:')[1].split('break;')[0]
with tempfile.TemporaryDirectory() as tmp:
    out = Path(tmp) / 'hnat'
    subprocess.run([os.getenv('HOSTCC','cc'), '-std=gnu11', '-x', 'c', '-O1',
                    '-fsanitize=address,undefined', '-fno-sanitize-recover=all',
                    '-no-pie', '-', '-o', out], input=c, text=True, check=True)
    subprocess.run([out], check=True, timeout=30)
