#!/bin/sh
# Source the service with stub procd functions in the test shell.
set -eu
cd "$(dirname "$0")/.."
config_load() { test "$1" = be14_gateway; }
config_get_bool() {
	case "$1" in
		backhaul) backhaul=$tunnel_setting ;;
		managed) managed=$paired ;;
		enabled) enabled=$setting ;;
		*) exit 1 ;;
	esac
}
paired=0
tunnel_setting=0
procd_open_instance() { echo opened; }
procd_close_instance() { echo closed; }
procd_set_param() { echo "$@"; }
. ./files/init
gateway_ready() { test "$ready" = 1; }
logger() { :; }
ready=0
setting=1
test -z "$(start_service)"
echo "PASS: no worker or retries when configuration is incomplete"
ready=1
setting=0
test -z "$(start_service)"
setting=1
test "$(start_service)" = "opened
command /usr/bin/python3 -Bu /usr/sbin/be14-gateway serve
term_timeout 30
stderr 1
stdout 1
closed"
echo "PASS: disabled by default and single procd worker when enabled"
paired=1
test "$(start_service | grep respawn)" = "respawn 120 5 12"
echo "PASS: bounded retry for managed tunnel only"
setting=0
tunnel_setting=1
test "$(start_service)" = "opened
command /usr/bin/python3 -Bu /usr/sbin/be14-forward backhaul
term_timeout 20
stderr 1
closed"
echo "PASS: backhaul independent of WireGuard"
