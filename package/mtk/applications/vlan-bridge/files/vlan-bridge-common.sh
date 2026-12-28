# SPDX-License-Identifier: GPL-2.0-only
# Shared by the explicit generator and the runtime controller.
export LC_ALL=C

available_name() {
	case "$1" in
		''|[!a-zA-Z]*|*[!a-zA-Z0-9_-]*|lo|loopback|lan|wan|wan6|wan_6|\
		lan[0-9]*|wan[0-9]*|eth*|br-lan|br-wan|ra[0-9]*|rai[0-9]*|rax[0-9]*|\
		wlan[0-9]*|phy[0-9]*|pppoe-*|ifb*|docker0|globals) return 1 ;;
	esac
}

valid_network() {
	available_name "$1" && [ "${#1}" -le 12 ] || return 1
	case "$1" in *-*) return 1 ;; esac
}

valid_bridge() {
	available_name "$1" && [ "${#1}" -le 15 ]
}

valid_vid() {
	case "$1" in ''|0*|*[!0-9]*) return 1 ;; esac
	[ "${#1}" -le 4 ] && [ "$1" -ge 2 ] && [ "$1" -le 4094 ]
}

valid_gateway() {
	case "$1" in ''|*[!0-9.]*) return 1 ;; esac
	printf '%s\n' "$1" | awk -F. '
		NF != 4 { exit 1 }
		{ for (i = 1; i <= 4; i++)
			if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255) exit 1
		  if ($1 < 1 || $1 == 127 || $1 >= 224 || ($1 == 169 && $2 == 254) || $4 < 1 || $4 > 254) exit 1 }
	'
}

valid_mac() {
	[ "${#1}" -eq 17 ] || return 1
	case "$1" in *[!0-9A-Fa-f:]*) return 1 ;; esac
	[ "$1" != 00:00:00:00:00:00 ] &&
	printf '%s\n' "$1" | grep -Eq '^[[:xdigit:]][02468aAcCeE](:[[:xdigit:]]{2}){5}$'
}

valid_tag() {
	[ "$(cat "/sys/class/net/$1/iflink")" = "$(cat /sys/class/net/br-wan/ifindex)" ] &&
	ip -d link show dev "$1" | grep -Eq "vlan protocol 802\.1Q id $2( |$)"
}
