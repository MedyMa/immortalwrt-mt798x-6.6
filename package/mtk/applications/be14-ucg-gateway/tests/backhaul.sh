#!/bin/sh
set -eu
grep -qw be14test=isolated /proc/cmdline && [ -f /work/.be14-lab ] || exit 97
ip() { /usr/bin/ip "$@"; }
! python3 /work/forward.py backhaul || exit 1
ip netns add satellite
ip link add r4backhaul type veth peer name peer netns satellite
ip link set r4backhaul mtu 1550 up
ip addr add 192.168.253.1/30 dev r4backhaul
ip -n satellite link set lo up
ip -n satellite link set peer mtu 1550 up
ip -n satellite addr add 192.168.253.2/30 dev peer
ip -n satellite link add vxs type vxlan id 222 dev peer local 192.168.253.2 remote 192.168.253.1 dstport 4789 nolearning ttl 1
ip -n satellite link set vxs up
ip -n satellite addr add 192.168.222.96/24 dev vxs
python3 -Bu /work/forward.py backhaul &
pid=$!
sleep 2
ip netns exec satellite /bin/busybox ping -s 1472 -c 2 -W 3 192.168.222.1
kill -TERM "$pid"
wait "$pid"
test ! -e /sys/class/net/br-r4ucg
test ! -e /sys/class/net/r4tag222
test ! -e /sys/class/net/r4vx222
ip netns del satellite
echo "PASS: isolated VXLAN 222 to VLAN 222 preserves 1500-byte IPv4 and cleans up"
