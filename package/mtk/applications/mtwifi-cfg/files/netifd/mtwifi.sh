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
	config_add_int beacon_int channel2
	# Keep malformed percentages visible to Lua instead of losing them
	# during integer conversion and silently falling back to full power.
	config_add_string txpower
	config_add_boolean mu_beamformer dbdc_main whnat vht_1024 acs_exclude_dfs sre_enable eht240
	config_add_string eht_emlsr eht_eml_timeout eht_eml_omn eht_t2lm
	config_add_string country twt eht_restricted_twt tx_burst doth tx_preamble he_ldpc dfs zw_dfs bss_color
	config_add_array chanlist acs_skiplist
}

drv_mtwifi_init_iface_config() {
	config_add_string 'ssid:string' macfilter macfile bssid kicklow assocthres 'macaddr:macaddr'
	config_add_string auth_server auth_secret ownip beacon_ap_name bawinsize phymode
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
	local port="$1" net="$2" bridge="$3" current old attempt managed_net="" managed_br="" previous_br

	case "$port" in ra0|rai0|rax0) ;; *) return 0 ;; esac
	[ "$port" = "$main_ifname" ] || return 0
	# One primary AP, one network. Only release a stale membership
	# between verified netifd bridges. Never infer a VLAN parent or
	# manipulate an uplink, a secondary BSS or a manually owned port.
	case "$net" in ''|*[!A-Za-z0-9_]*) return 0 ;; esac
	current="$(readlink "/sys/class/net/$port/master")" || current=""
	[ "${current##*/}" != "$bridge" ] || return 0
	# A managed VLAN bridge may have an independent device name.
	# Verify both UCI bindings, including on a rollback back to LAN.
	if [ "$(uci -q get vlan_bridge.policy.enabled)" = 1 ]; then
		managed_net=$(uci -q get vlan_bridge.policy.network)
		managed_br=$(uci -q get vlan_bridge.policy.bridge)
		case "$managed_net" in ''|lan|wan|wan6|loopback|*[!A-Za-z0-9_]*) managed_net= ;; esac
		case "$managed_br" in ''|br-lan|br-wan|*[!A-Za-z0-9_-]*) managed_net= ;; esac
		if [ -z "$managed_net" ] || [ "$(uci -q get "network.$managed_net.device")" != "$managed_br" ]; then
			managed_net= managed_br=
		fi
	fi
	[ "$bridge" = "br-$net" ] ||
		{ [ "$net" = "$managed_net" ] && [ "$bridge" = "$managed_br" ]; } || return 0
	case "$net" in
		lan|wan) ;;
		*) [ "$(uci -q get "network.$net.device")" = "$bridge" ] || return 0 ;;
	esac
	mtwifi_target_bridge="$bridge"
	old="${current##*/}"
	previous_br=$old
	if [ -n "$managed_net" ] && [ "$old" = "$managed_br" ]; then
		old=$managed_net
	else
		case "$old" in br-?*) old="${old#br-}" ;; *) return 0 ;; esac
		case "$old" in
			lan|wan) ;;
			*[!A-Za-z0-9_]*) return 0 ;;
			*) [ "$(uci -q get "network.$old.device")" = "br-$old" ] || return 0 ;;
		esac
	fi
	[ -d "/sys/class/net/$bridge/bridge" ] || return 1
	ubus -t 2 call "network.interface.$old" remove_device \
		"{\"name\":\"$port\",\"link-ext\":true}" >/dev/null
	# A lost ubus reply is harmless only if the old membership is gone.
	for attempt in 0 1 2 3 4 5; do
		[ "$attempt" = 0 ] || sleep 0.1
		current="$(readlink "/sys/class/net/$port/master")" || return 0
		[ "${current##*/}" != "$previous_br" ] && return 0
	done
	logger -t netifd-mtwifi "could not release $port from $previous_br"
	return 1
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
			mtwifi_release_previous_bridge "$ifname" "$networks" "$network_bridge" || MTWIFI_NOTIFY_FAILED=1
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

# A delayed netifd claim needs the same WHNAT reconciliation as a fast
# claim. Do not hold up another band, change membership or cycle the AP.
mtwifi_late_whnat() {
	local port="$1" bridge="$2" radio="$3" slot="$4" index="$5" master="$6"
	local delay current

	for delay in 0.2 0.3 0.5 1 2 3; do
		sleep "$delay"
		{
			flock -n 9 || continue
			[ "$(cat "/sys/class/net/$port/ifindex" 2>/dev/null)" = "$index" ] || return 0
			[ "$(cat "/sys/class/net/$bridge/ifindex" 2>/dev/null)" = "$master" ] || return 0
			current="$(readlink "/sys/class/net/$port/master")" || continue
			[ "${current##*/}" = "$bridge" ] || return 0
			MTWIFI_OWNER_SLOT="$slot" MTWIFI_RECHECK_RADIO="$radio" MTWIFI_RECHECK_LINK="$index:$master" \
				/sbin/mtwifi_cfg whnat-bridge "$port" && return 0
		} 9>>"$LOCK_FILE"
	done
	logger -t netifd-mtwifi "WHNAT refresh unconfirmed on $port ($bridge)"
}

mtwifi_setup_locked() {
	local dev="$1" main_ifname wait_file result=0
	local mtwifi_target_bridge="" actual attempt port_index bridge_index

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
	if [ -n "$mtwifi_target_bridge" ]; then
		# netifd may acknowledge setup before the kernel exposes the new master.
		for attempt in 0 1 2 3 4 5; do
			[ "$attempt" = 0 ] || sleep 0.1
			actual="$(readlink "/sys/class/net/$main_ifname/master")" || actual=""
			[ "${actual##*/}" != "$mtwifi_target_bridge" ] || break
		done
		if [ "${actual##*/}" = "$mtwifi_target_bridge" ]; then
			/sbin/mtwifi_cfg whnat-bridge "$main_ifname" && return 0
			logger -t netifd-mtwifi "WHNAT refresh failed on $main_ifname ($mtwifi_target_bridge)"
		else
			logger -t netifd-mtwifi "$main_ifname awaiting bridge $mtwifi_target_bridge"
		fi
		# Close the inherited setup lock before sleeping. A stale
		# worker must never claim a recycled interface or radio.
		if [ -n "$owner_slot" ] &&
		   read -r port_index < "/sys/class/net/$main_ifname/ifindex" &&
		   read -r bridge_index < "/sys/class/net/$mtwifi_target_bridge/ifindex"; then
			(
				exec 9>&-
				mtwifi_late_whnat "$main_ifname" "$mtwifi_target_bridge" "$dev" \
					"$owner_slot" "$port_index" "$bridge_index"
			) </dev/null >/dev/null 2>&1 &
		fi
	fi
	return 0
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
