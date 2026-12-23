#!/bin/sh
# Source the service with stub procd functions in the test shell.
set -eu
cd "$(dirname "$0")/.."
config_load() { test "$1" = be14_gateway; }
config_get_bool() { if [ "$1" = backhaul ]; then backhaul=${tunnel:-0}; else enabled=$setting; fi; }
procd_open_instance() { echo opened; }
procd_close_instance() { echo closed; }
procd_set_param() { echo "$@"; }
. ./files/init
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
setting=0
tunnel=1
test "$(start_service)" = "opened
command /usr/bin/python3 -Bu /usr/sbin/be14-forward backhaul
term_timeout 20
stderr 1
closed"
echo "PASS: backhaul independent of WireGuard"
