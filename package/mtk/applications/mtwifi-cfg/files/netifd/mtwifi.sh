#!/bin/sh
#
# Copyright (c) 2023, hanwckf <hanwckf@vip.qq.com>
#

. /lib/netifd/netifd-wireless.sh

init_wireless_driver "$@"

LOCK_FILE="/tmp/mtwifi.lock"

MTWIFI_MAX_AP_IDX=15
MTWIFI_MAX_APCLI_IDX=0
MTWIFI_CFG_IFNAME_KEY="mtwifi_ifname"

drv_mtwifi_init_device_config() {
	config_add_int txpower beacon_int channel2
	config_add_boolean mu_beamformer dbdc_main whnat vht_1024 acs_exclude_dfs sre_enable eht240
	config_add_string country twt eht_restricted_twt tx_burst doth tx_preamble he_ldpc dfs zw_dfs bss_color
	config_add_array chanlist acs_skiplist
}

drv_mtwifi_init_iface_config() {
	config_add_string 'ssid:string' macfilter macfile bssid kicklow assocthres 'macaddr:macaddr'
	config_add_string auth_server auth_secret ownip beacon_ap_name bawinsize
	config_add_int auth_port sae_anti_clogging sae_sync
	config_add_boolean prefer_5ghz mlo wmm hidden isolate ieee80211k bss_transition mac_repeater
	config_add_int mldgroup
	config_add_int wpa_group_rekey frag rts dtim_period ieee80211w
	config_add_array 'maclist:list(macaddr)'
	config_add_boolean mumimo_dl mumimo_ul ofdma_dl ofdma_ul amsdu autoba uapsd
}

# These WEXT handlers have no driver-specific VLAN or station attributes.
drv_mtwifi_init_vlan_config() { :; }
drv_mtwifi_init_station_config() { :; }

drv_mtwifi_cleanup() {
	return
}

mtwifi_notify() {
	local previous result
	json_set_namespace wdev previous
	"$@"
	result=$?
	json_set_namespace "$previous"
	return "$result"
}

# MT7990 keeps its primary netdev across an in-place AP reconfiguration.
# The previous netifd hotplug member then survives and wins the bridge
# claim. Release just the old membership before _wireless_set_up claims
# the new one. This also runs when rpcd restores the previous UCI file.
mtwifi_release_previous_bridge() {
	local port="$1" net="$2" bridge="$3" current old

	case "$port" in ra0|rai0|rax0) ;; *) return 0 ;; esac
	case "$net:$bridge" in
		wan:br-wan) old=lan ;;
		lan:br-lan) old=wan ;;
		*) return 0 ;;
	esac
	current="$(readlink "/sys/class/net/$port/master")" || return 0
	[ "${current##*/}" = "br-$old" ] || return 0
	[ -d "/sys/class/net/$bridge/bridge" ] || return 0
	ubus -t 2 call "network.interface.$old" remove_device \
		"{\"name\":\"$port\",\"link-ext\":true}" >/dev/null ||
		logger -t netifd-mtwifi "could not release $port from br-$old"
}

mtwifi_vif_config() {
	local name="$1"
	local ifname=""
	local disabled="" mode="" networks=""

	json_select config
	json_get_var disabled disabled
	json_get_var mode mode
	[ "$mode" != ap ] || json_get_values networks network
	json_select ..

	[ "$disabled" = "1" ] && return

	json_get_var ifname $MTWIFI_CFG_IFNAME_KEY

	if [ -n "$ifname" ]; then
		logger -t "netifd-mtwifi" "add $ifname to vifidx $name"
		if ! mtwifi_notify _wireless_add_vif "$name" "$ifname"; then
			MTWIFI_NOTIFY_FAILED=1
		elif [ "$mode" = ap ] && [ "$MTWIFI_NOTIFY_FAILED" = 0 ]; then
			mtwifi_release_previous_bridge "$ifname" "$networks" "$network_bridge"
		fi
	fi
}

mtwifi_vif_ap_set_data() {
	local ifname=""

	if [ ! $AP_IDX -gt $MTWIFI_MAX_AP_IDX ]; then
		ifname="${MTWIFI_AP_IF_PREFIX}${AP_IDX}"
		AP_IDX=$((AP_IDX+1))
	fi

	json_add_string "$MTWIFI_CFG_IFNAME_KEY" "$ifname"
}

mtwifi_vif_sta_set_data() {
	local ifname=""

	if [ ! $APCLI_IDX -gt $MTWIFI_MAX_APCLI_IDX ]; then
		ifname="${MTWIFI_APCLI_IF_PREFIX}${APCLI_IDX}"
		APCLI_IDX=$((APCLI_IDX+1))
	fi

	json_add_string "$MTWIFI_CFG_IFNAME_KEY" "$ifname"
}

# Keep fd 9 in synchronous driver operations even if netifd kills the wrapper.
# mtwifi_cfg closes it explicitly for daemons and background ubus requests.
drv_mtwifi_setup() {
	if ! flock -x 9; then
		wireless_setup_failed "MTWIFI_LOCK_FAILED"
		return 1
	fi
	mtwifi_setup_locked "$@"
} 9>>"$LOCK_FILE"

mtwifi_setup_locked() {
	local dev="$1" main_ifname wait_file result=0

	json_add_string device "$dev"
	main_ifname="$(l1util get "$dev" main_ifname)"
	case "$(l1util get "$dev" INDEX):$main_ifname" in
		MT7990:ra0|MT7990:rai0|MT7990:rax0)
			wait_file="/var/run/mtwifi-wait-$main_ifname"
			if [ ! -d "/sys/class/net/$main_ifname" ]; then
				printf '%s\n' "$dev" > "$wait_file"
				# The add event may have arrived while publishing the waiter.
				if [ ! -d "/sys/class/net/$main_ifname" ]; then
					wireless_setup_failed "MTWIFI_WAITING_FOR_NETDEVICE"
					# Distinguish a pending PCI device from a config error.
					return 76
				fi
			fi
			rm -f "$wait_file"
			;;
	esac

	logger -t "netifd-mtwifi" "up: $dev"

	MTWIFI_AP_IF_PREFIX="$(l1util get "$dev" ext_ifname)"
	MTWIFI_APCLI_IF_PREFIX="$(l1util get "$dev" apcli_ifname)"

	AP_IDX=0
	for_each_interface ap mtwifi_vif_ap_set_data

	APCLI_IDX=0
	for_each_interface sta mtwifi_vif_sta_set_data

	local owner_slot
	json_get_var owner_slot mtwifi_owner_slot
	json_dump | MTWIFI_OWNER_SLOT="$owner_slot" /sbin/mtwifi_cfg setup || result=$?
	# Keep these results distinct all the way to wdev_setup_cb().
	# 75 untouched, 77 needs primary setup, 78 unsafe to unwind.
	case "$result" in
		75|77|78) return "$result" ;;
	esac
	# A killed Lua child may have reopened a later slot. The shell
	# interprets its signal as 128 + signo, not as a waitpid signal.
	[ "$result" -lt 128 ] || return 78
	if [ "$result" != 0 ]; then
		wireless_setup_failed "MTWIFI_CFG_SETUP_FAILED"
		return 1
	fi

	MTWIFI_NOTIFY_FAILED=0
	local dot1x_pid
	if [ -r "/var/run/8021xd_${main_ifname}.pid" ]; then
		read -r dot1x_pid < "/var/run/8021xd_${main_ifname}.pid"
		mtwifi_notify _wireless_add_process "$dot1x_pid" /usr/bin/8021xd 1 || MTWIFI_NOTIFY_FAILED=1
	fi
	for_each_interface "ap sta" mtwifi_vif_config

	if [ "$MTWIFI_NOTIFY_FAILED" = 1 ] || ! mtwifi_notify _wireless_set_up; then
		# A successful Lua setup may already have reopened a later slot.
		MTWIFI_OWNER_SLOT="$owner_slot" /sbin/mtwifi_cfg unwind "$dev" || return 78
		wireless_setup_failed "MTWIFI_NETIFD_NOTIFY_FAILED"
		return 1
	fi
}

drv_mtwifi_teardown() {
	flock -x 9 || return 1
	mtwifi_teardown_locked "$@"
} 9>>"$LOCK_FILE"

mtwifi_teardown_locked() {
	local dev="$1"

	logger -t "netifd-mtwifi" "down: $dev"

	local result=0 unwind retired owner_slot op=down
	json_get_var unwind mtwifi_unwind
	json_get_var retired mtwifi_removed_slot
	[ "$unwind" = 1 ] && op=unwind
	json_get_var owner_slot mtwifi_owner_slot
	MTWIFI_REMOVED_SLOT="$retired" MTWIFI_OWNER_SLOT="$owner_slot" /sbin/mtwifi_cfg "$op" "$dev" || result=$?
	# A stale removal did not touch the radio. A new checked job owns it.
	[ "$result" != 79 ] || return 79
	[ "$result" = 0 ] || result=1
	# A disabled primary radio can still change the chip's WHNAT setting.
	/sbin/mtwifi_cfg whnat || logger -t netifd-mtwifi "WHNAT update failed"

	return "$result"
}

add_driver mtwifi
