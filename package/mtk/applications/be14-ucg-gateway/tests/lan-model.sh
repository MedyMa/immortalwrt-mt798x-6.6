#!/bin/sh
# A guest-only model of the staged gateway handoff. No Wi-Fi or UCG firmware.
set -e
grep -qw be14test=isolated /proc/cmdline && [ -f /work/.be14-lab ] || exit 97
ipfull() { /usr/bin/ip "$@"; }
ucg() { ipfull netns exec ucg "$@"; }
ipfull -n ucg link add link port6 name vlan223 type vlan id 223
ipfull -n ucg addr add 192.168.2.254/24 dev vlan223
ipfull -n ucg link set vlan223 up
ipfull -n ucg rule add iif vlan223 lookup 222
ucg nft 'add rule ip ucg nat oifname "wc" ip saddr 192.168.2.0/24 counter snat to 10.222.254.2'
ipfull link add link br-wan name br-wan.223 type vlan id 223
ipfull link set br-wan.223 master br-lan
ipfull link set br-wan.223 up
nft 'add rule inet fw4 input iifname "br-lan" udp dport 67 accept'
nft 'add rule inet fw4 input iifname "br-lan" udp dport 53 accept'
nft 'add rule inet fw4 input iifname "br-lan" tcp dport 53 accept'
ipfull netns add phone
ipfull link set wired netns phone
ipfull -n phone link set lo up
ipfull -n phone link set wired address 02:11:00:00:aa:55
ipfull -n phone link set wired up
dnsmasq --log-dhcp --no-daemon --port=0 --bind-interfaces --interface=br-lan --dhcp-range=192.168.2.100,192.168.2.249,1h \
 --dhcp-host=02:11:00:00:aa:55,192.168.2.104 --dhcp-option=3,192.168.2.254 --dhcp-option=6,192.168.2.1 \
 --dhcp-leasefile=/tmp/leases --user=root --group=nogroup --pid-file=/tmp/lan.pid &
sleep 1
cat >/tmp/lease.sh <<'SCRIPT'
#!/bin/sh
case "$1" in
bound|renew) echo "$ip $router $dns" >/tmp/phone.lease ;;
esac
SCRIPT
chmod 700 /tmp/lease.sh
ipfull netns exec phone /bin/busybox udhcpc -q -n -T 2 -t 5 -i wired -s /tmp/lease.sh
test "$(cat /tmp/phone.lease)" = "192.168.2.104 192.168.2.254 192.168.2.1"
ipfull -n phone addr add 192.168.2.104/24 dev wired
ipfull -n phone route add default via 192.168.2.254
echo "PASS: reserved IPv4, option 3 and option 6 on tagged bridge"
