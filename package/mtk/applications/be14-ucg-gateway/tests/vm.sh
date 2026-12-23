#!/bin/sh
# Run ONLY as /work/run.sh in a disposable, networkless test initramfs.
grep -qw be14test=isolated /proc/cmdline && [ -f /work/.be14-lab ] && [ "$(ls /sys/class/net)" = lo ] || exit 97
set -e
export PATH=/usr/bin:/usr/sbin:/bin:/sbin
mkdir -p /etc/netns
mkdir -p /run/netns
/usr/bin/ip link set lo up
/usr/bin/ip link add br-wan type bridge
/usr/bin/ip link set br-wan up
/usr/bin/ip addr add 192.168.1.6/24 dev br-wan
/usr/bin/ip link add br-lan type bridge
/usr/bin/ip link add lan1 type veth peer name wired
/usr/bin/ip link set lan1 master br-lan
/usr/bin/ip link set lan1 up
/usr/bin/ip link set wired up
/usr/bin/ip link set br-lan up
/usr/bin/ip addr add 192.168.2.1/24 dev br-lan
/usr/bin/ip netns add ucg
/usr/bin/ip link add eth2 type veth peer name port6 netns ucg
/usr/bin/ip link set eth2 master br-wan
/usr/bin/ip link set eth2 up
/usr/bin/ip -n ucg link set lo up
/usr/bin/ip -n ucg link set port6 up
/usr/bin/ip -n ucg addr add 192.168.1.1/24 dev port6
/usr/bin/ip route add default via 192.168.1.1
/usr/bin/ip -n ucg link add link port6 name vlan222 type vlan id 222
/usr/bin/ip -n ucg link set vlan222 up
/usr/bin/ip -n ucg addr add 192.168.222.1/24 dev vlan222
umask 077
mkdir -p /etc/be14-gateway /tmp/bin
cd /etc/be14-gateway
export PATH=/tmp/bin:$PATH
cat >/tmp/bin/uci <<'SCRIPT'
#!/bin/sh
case "$3" in
*ipv6) cat /tmp/ipv6;;
*mode) cat /tmp/mode;;
*managed) [ -f peer ] && echo 1 || echo 0;;
*enabled) echo 1;;
*acl_enable) cat /tmp/acl;;
*) exit 1;;
esac
SCRIPT
chmod 700 /tmp/bin/uci
echo 0 >/tmp/acl
echo restricted >/tmp/mode
echo 0 >/tmp/ipv6
python3 -B /work/gateway.py keygen >server.pub
python3 -B /work/gateway.py keygen >again.pub
cmp server.pub again.pub
wg genkey >/tmp/client.key
wg pubkey </tmp/client.key >peer
echo 151.101.194.132 >targets
ucg() { /usr/bin/ip netns exec ucg "$@"; }
ucg /usr/bin/ip link add wc type wireguard
ucg wg set wc private-key /tmp/client.key peer "$(cat server.pub)" endpoint 192.168.1.6:51821 allowed-ips 0.0.0.0/0,::/0
ucg /usr/bin/ip address add 10.222.254.2/32 dev wc
ucg /usr/bin/ip link set wc up
ucg /usr/bin/ip route add 10.222.254.1/32 dev wc
ucg /usr/bin/ip route add 151.101.194.132/32 dev wc table 222
ucg /usr/bin/ip route add 223.5.5.5/32 dev wc table 222
ucg /usr/bin/ip rule add iif vlan222 lookup 222
ucg /usr/bin/ip addr add 151.101.194.132/32 dev lo
ucg /usr/bin/ip rule del priority 0
ucg /usr/bin/ip rule add priority 32765 lookup local
ucg sh -c 'echo 1 >/proc/sys/net/ipv4/ip_forward;echo 0 >/proc/sys/net/ipv4/conf/all/rp_filter;echo 0 >/proc/sys/net/ipv4/conf/wc/rp_filter'
ucg nft -f - <<'NFT'
table ip ucg {
 chain nat {
  type nat hook postrouting priority 100; policy accept;
  oifname "wc" ip saddr 192.168.222.0/24 counter snat to 10.222.254.2
 }
}
NFT
/bin/sh /work/backhaul.sh
/usr/bin/ip netns add station
/usr/bin/ip link add link br-wan name v222 netns station type vlan id 222
/usr/bin/ip -n station link set lo up
/usr/bin/ip -n station link add br-test type bridge
/usr/bin/ip -n station link set v222 master br-test
/usr/bin/ip -n station link set v222 up
/usr/bin/ip -n station link set br-test up
/usr/bin/ip -n station addr add 192.168.222.96/24 dev br-test
/usr/bin/ip -n station route add default via 192.168.222.1
# Routing and source translation are confined to the VM. The documentation
# prefix is the uplink. The mock service and both DNS addresses are local.
v6() { /usr/bin/ip -6 "$@"; }
v6 addr add 2001:db8:1::6/64 dev br-wan nodad
ucg /usr/bin/ip -6 addr add 2001:db8:1::1/64 dev port6 nodad
ucg /usr/bin/ip -6 addr add fd42:be14:222::2/128 dev wc nodad
ucg /usr/bin/ip -6 addr add fd42:222::1/64 dev vlan222 nodad
/usr/bin/ip netns add outside
/usr/bin/ip -n ucg link add mock-wan type veth peer name remote netns outside
/usr/bin/ip -n ucg link set mock-wan up
/usr/bin/ip -n outside link set remote up
/usr/bin/ip -n outside link set lo up
/usr/bin/ip -n ucg -6 addr add 2606:4700:4700::1/64 dev mock-wan nodad
/usr/bin/ip -n outside -6 addr add 2606:4700:4700::1111/64 dev remote nodad
/usr/bin/ip -n outside -6 route add default via 2606:4700:4700::1
v6 route add default via 2001:db8:1::1 dev br-wan
/usr/bin/ip -n station -6 addr add fd42:222::96/64 dev br-test nodad
/usr/bin/ip -n station -6 route add default via fd42:222::1
ucg /usr/bin/ip -6 rule add priority 100 iif vlan222 lookup 222
ucg /usr/bin/ip -6 route add default dev wc table 222
ucg sh -c 'echo 1 >/proc/sys/net/ipv6/conf/all/forwarding'
ucg nft -f - <<'NFT'
table ip6 ucg {
 chain nat {
  type nat hook postrouting priority 100; policy accept;
  oifname "wc" ip6 saddr fd42:222::/64 counter snat to fd42:be14:222::2
 }
}
NFT
v6 rule add priority 999 fwmark 0x50005731 table 999
v6 route add local default dev lo table 999
echo 1 >/proc/sys/net/ipv6/conf/all/forwarding
/usr/bin/ip rule add priority 999 fwmark 0x50005731 table 999
/usr/bin/ip route add local default dev lo table 999
echo 1 >/proc/sys/net/ipv4/ip_forward
nft -f - <<'NFT'
table inet fw4 {
 chain input {
  type filter hook input priority 0; policy drop;
  icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept
  ct state established,related accept
  iifname lo accept
 }
 chain forward {
  type filter hook forward priority 0; policy drop;
 }
}
table inet passwall {
 set psw_white { type ipv4_addr; elements = { 151.101.194.132 } }
 set psw_white6 { type ipv6_addr; elements = { 2606:4700:4700::1111 } }
 chain PSW_MANGLE_V6 {
  iifname != "r4ucgwg" return
  ct direction reply return
  ip6 daddr fc00::/7 return
  tcp dport 8443 ip6 daddr @psw_white6 counter return
  meta l4proto tcp counter meta mark set 0x50005731 tproxy ip6 to :1042 accept
  meta l4proto udp counter meta mark set 0x50005731 tproxy ip6 to :1042 accept
 }
 chain PSW_MANGLE {
  iifname != "r4ucgwg" return
  iifname "lo" return
  ct direction reply return
  ip daddr 10.0.0.0/8 return
  ip daddr 192.168.0.0/16 counter return
  tcp dport 8443 ip daddr @psw_white return
  ip protocol tcp meta mark set 0x50005731 tproxy ip to :1041 accept
  ip protocol udp meta mark set 0x50005731 tproxy ip to :1041 accept
 }
 chain mangle_prerouting {
  type filter hook prerouting priority -151; policy accept;
  meta nfproto { ipv6 } counter jump PSW_MANGLE_V6
  ip protocol tcp counter jump PSW_MANGLE
  ip protocol udp counter jump PSW_MANGLE
 }
}
NFT
dnsmasq --no-resolv --no-hosts --address=/downloads.openwrt.org/151.101.194.132 --user=root --group=nogroup --no-daemon --log-queries &
cat >/tmp/proxy.json <<'JSON'
{"log":{"level":"error"},"inbounds":[{"type":"tproxy","listen":"0.0.0.0","listen_port":1041},{"type":"tproxy","listen":"::","listen_port":1042}],"outbounds":[{"type":"direct"}]}
JSON
sing-box run -c /tmp/proxy.json &
ucg python3 /work/echo.py &
/usr/bin/ip netns exec outside python3 /work/echo.py ipv6 &
sleep 1
python3 /work/integration.py
