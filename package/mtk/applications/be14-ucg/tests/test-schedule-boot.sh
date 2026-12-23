#!/bin/bash
# Script-test with real OpenWrt config_get and config_foreach; no network or device.
set -eo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
source "${1:-$root/../../../base-files/files/lib/functions.sh}"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
cd "$scratch"
source <(sed "s|/var/run/be14-ucg-|$PWD/fixture/be14-ucg-|g" "$root/files/schedule-boot")
mkdir -p fixture
config_load(){
 CONFIG_SECTIONS=
 if [ "$1" = be14_ucg ]; then
   config agent main
   option enabled 1; option auto_provision 1;option wlan_id 42
   list section uc1; list section uc2; option provision_network wan
   return
 fi
 for k in 1 2; do
   config wifi-device radio$k;option type mtwifi;option htmode EHT80
   config wifi-iface base$k; option mode ap;option device radio$k;option network lan;option mldgroup 0
   case "$testcase" in
   collision) option mldgroup 1; option ssid Local ;;
   legacy_peer) option mldgroup ''; option mlo 1 ;;
   group_off) option mlo 1 ;;
   esac
   config wifi-iface uc$k; option mode ap;option device radio$k;option network wan;option mldgroup 1
   option be14_ucg_managed 1;option be14_ucg_mlo 42;option encryption sae;option ssid Example;option key secret-a;option ieee80211w 2
   option be14_direct ''; option mlo 0; option be14_ucg_scheduled 0
   case "$testcase" in
   mixed|failure) [ $k = 2 ] && option key secret-b ;;
   orphan) [ $k = 2 ] && option be14_ucg_mlo 45 ;;
   legacy) option mlo 1;option mldgroup '' ;;
   scheduled) option be14_ucg_scheduled 1 ;;
   badschedule) option be14_ucg_scheduled 1;option ieee80211w 0 ;;
   direct) option be14_direct yes ;;
   disabled) [ $k = 2 ] && option disabled 1 ;;
   local) option network lan;;
   esac
 done
 case "$testcase" in
 late_peer|unrelated|inactive)
   config wifi-device extra;option type mtwifi
   [ "$testcase" != unrelated ] || option type mac80211
   config wifi-iface guest;option mode ap;option device extra;option network lan;option mldgroup 1
   [ "$testcase" != inactive ] || option disabled 1 ;;
 esac
 return 0
}
uci(){
 [ "$1 $2" = "-q -t" ] || return 1
 shift 3
 echo "$*" >>fixture/uci
 if [ "$testcase" = failure ] && [ "$1" = commit ];then return 1; fi
 return 0
}
for testcase in okay collision legacy_peer group_off late_peer unrelated inactive mixed orphan legacy direct local scheduled badschedule disabled failure; do (
 rm -f fixture/be14-*
 : >fixture/uci
 if [ "$testcase" = failure ]; then
   if boot; then exit 1; fi
   grep -q "^commit wireless" fixture/uci
   [ ! -e fixture/be14-ucg-mlo-recovered ]
   echo PASS "$testcase"
   exit 0
 fi
 boot || exit 1
 ! grep -E 'base[12]|guest|key|ssid|encrypt|network' fixture/uci || exit 1
 case "$testcase" in
 okay|direct|local|unrelated|inactive|group_off) [ ! -s fixture/uci ];;
 *) grep -q '^commit wireless' fixture/uci; [ "$(grep -c ^commit fixture/uci)" = 1 ];;
 esac
 case "$testcase" in
 collision|legacy_peer|late_peer|mixed|legacy|badschedule|disabled) [ "$(grep -c mldgroup=0 fixture/uci)" = 2 ];[ "$(cat fixture/be14-ucg-mlo-recovered)" = 42 ];;
 orphan) [ "$(grep -c mldgroup=0 fixture/uci)" = 1 ] && ! grep -q uc2 fixture/uci || exit 1;;
 esac
 case "$testcase" in scheduled|badschedule) [ "$(grep -c disabled=1 fixture/uci)" = 2 ];[ "$(wc -l <fixture/be14-ucg-schedule-parked)" = 2 ];; esac
 echo PASS "$testcase"
) done
