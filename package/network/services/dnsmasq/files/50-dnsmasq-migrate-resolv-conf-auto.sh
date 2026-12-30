#!/bin/sh

. /lib/functions.sh

# Never commit somebody else's pending changes. The defaults runner retains
# this script on failure and retries it at the next boot.
[ ! -s /tmp/.uci/dhcp ] || exit 1
config_load dhcp || exit 1
first=
multiple=0
find_dnsmasq() {
	if [ -z "$first" ]; then
		first="$1"
	else
		multiple=1
	fi
}
config_foreach find_dnsmasq dnsmasq
[ -n "$first" ] || exit 0
dns="dhcp.$first"

stock_cache() {
	local opt value
	[ "$multiple" = 0 ] || return 1
	config_get value "$first" min_cache_ttl
	[ "$value" = 3600 ] || return 1
	config_get value "$first" use_stale_cache
	[ "$value" = 3600 ] || return 1
	config_get value "$first" cachesize
	[ "$value" = 8000 ] || return 1
	config_get value "$first" nonegcache
	[ "$value" = 1 ] || return 1
	config_get value "$first" port 53
	[ "$value" = 53 ] || return 1
	for opt in disabled filter_a filter_aaaa; do
		config_get_bool value "$first" "$opt" 0
		[ "$value" = 0 ] || return 1
	done
	for opt in cache_rr filter_rr mini_ttl max_ttl max_cache_ttl neg_ttl local_ttl; do
		config_get value "$first" "$opt"
		[ -z "$value" ] || return 1
	done
	# The shipped section is anonymous. Leave named resolvers alone.
	uci -q show dhcp | grep -Fxq 'dhcp.@dnsmasq[0]=dnsmasq'
}

migrate_dnsmasq() {
	local mini minimum resolv
	config_get mini "$first" mini_ttl
	config_get minimum "$first" min_cache_ttl
	config_get resolv "$first" resolvfile

	# Only change the cache profile. PassWall owns its upstreams, rules
	# and address sets. Do not merge an existing RR list with new defaults.
	if stock_cache; then
		uci -q -t "$stage" delete "$dns.min_cache_ttl" &&
		uci -q -t "$stage" delete "$dns.use_stale_cache" &&
		uci -q -t "$stage" add_list "$dns.cache_rr=64" &&
		uci -q -t "$stage" add_list "$dns.cache_rr=65" || return 1
		[ "$(uci -q -t "$stage" get "$dns.cache_rr")" = "64 65" ] || return 1
	elif [ -n "$mini" ] && [ -z "$minimum" ]; then
		uci -q -t "$stage" rename "$dns.mini_ttl=min_cache_ttl" || return 1
	fi
	if [ "$resolv" = /tmp/resolv.conf.auto ]; then
		uci -q -t "$stage" set "$dns.resolvfile=/tmp/resolv.conf.d/resolv.conf.auto" || return 1
	fi

	[ -s "$stage/dhcp" ] || return 0
	[ ! -s /tmp/.uci/dhcp ] && uci -q -t "$stage" commit dhcp
}

stage="$(mktemp -d /tmp/dnsmasq-migrate.XXXXXX)" || exit 1
migrate_dnsmasq
result=$?
rm -f "$stage/dhcp"
rmdir "$stage"
exit "$result"
