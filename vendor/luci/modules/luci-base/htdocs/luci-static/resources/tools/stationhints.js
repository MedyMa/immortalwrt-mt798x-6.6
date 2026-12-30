'use strict';
'require baseclass';
'require fs';
'require uci';
'require rpc';

const callHints = rpc.declare({
	object: 'luci.unifi',
	method: 'station_hints',
	reject: true,
	expect: { '': {} }
});
const hwaddr = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

// The overview loads leases and stations together. Share only the in-flight
// RPC, so the next poll never reuses a departed station's identity.
let pendingHints;
function readHints() {
	if (!pendingHints)
		pendingHints = L.resolveDefault(callHints(), null).finally(() => { pendingHints = null; });
	return pendingHints;
}

function mloBadge(station = false) {
	return E('span', {
		title: station ? 'MLO STA' : 'MLO AP',
		style: 'display:inline-block;vertical-align:middle;margin-inline-start:5px;padding:1px 6px;' +
			'border-radius:4px;background:#ded1fa;color:#392260;font-size:11px;font-weight:700;line-height:1.35;white-space:nowrap'
	}, 'MLO');
}

function linkOwner(aliases, net, bssid, link) {
	if (!aliases || !bssid)
		return;
	const prefix = [net.getIfname(), bssid.toLowerCase(), ''].join('/');
	const owner = aliases[prefix + link.toLowerCase()];
	return owner && (prefix + owner) in aliases && aliases[prefix + owner] !== owner ? null : owner;
}

function groupId(config) {
	const id = config.mldgroup;
	if (id == null || id === '')
		return [true, 1, '1', 'true', 'yes', 'on'].includes(config.mlo) ? 1 : 0;
	return !Array.isArray(id) && /^\d+$/.test(id) && +id <= 16 ? +id : 0;
}

function activeAP(config) {
	return config.mode === 'ap' && ![true, 1, '1', 'true', 'on', 'yes'].includes(config.disabled);
}

function stationHint(data, net, link) {
	const entry = data?.hints?.[link];
	return entry?.source_mac && entry.ifname === net?.getIfname?.() &&
		entry.ssid === net?.getActiveSSID?.() ? entry : null;
}

return baseclass.extend({
	visible(net) {
		// A withdrawn controller VAP may still have a slot but no live BSS.
		const id = net.sid || net.getName();
		if (!/^be14_ucg_/.test(id) && net.get('be14_ucg_managed') !== '1') return true;
		const bssid = net.getActiveBSSID();
		return !!net.assoclist?.length ||
			(!net.isDisabled() && !!net.getChannel() && !!bssid && bssid !== '00:00:00:00:00:00');
	},

	isMloAP(net, label) {
		const id = net.sid || net.getName();
		const local = uci.get('wireless', id);
		const config = local || net.ubus('net', 'config');
		if (!config || net.getMode() !== 'ap' || net.isDisabled() || !label || label !== config.ssid)
			return false;
		const group = groupId(config);
		if (!group) return false;

		// A single legacy flag, mismatched names or mixed owners are not an MLD.
		// Read-only sessions may only have the live netifd configuration.
		let enabled = !local;
		if (local) {
			const links = uci.sections('wireless', 'wifi-iface').filter(v =>
				activeAP(v) && groupId(v) === group &&
				uci.get('wireless', v.device, 'type') === 'mtwifi' &&
				uci.get('wireless', v.device, 'disabled') !== '1');
			enabled = links.length >= 2 && links.length <= 3 &&
				new Set(links.map(v => v.device)).size === links.length &&
				links.every(v => v.ssid === label && v.be14_ucg_mlo === config.be14_ucg_mlo);
		}
		return enabled;
	},

	ssid(net, label) {
		return this.isMloAP(net, label) ? E('span', {}, [label, mloBadge()]) : label;
	},

	async fetch() {
		const hints = await readHints();
		return hints ? { hints } : this.links(null);
	},

	async leaseNames() {
		const names = new Map();
		for (const row of Object.values(await readHints() || {})) {
			const owner = typeof row?.source_mac === 'string' && row.source_mac.toLowerCase();
			const name = typeof row?.name === 'string' && row.name.trim();
			if (!owner || !hwaddr.test(owner) || !row.ifname || !row.ssid ||
			    !name || /^[?*-]$/.test(name) || name.toLowerCase() === owner ||
			    !Array.isArray(row.ipaddrs))
				continue;

			// Only confirmed addresses of the owner, never a temporary MLO
			// link MAC or an unverified IP hint. Suppress conflicting names.
			for (const ip of row.ipaddrs) {
				if (!ip || name === ip) continue;
				const key = owner.toUpperCase() + '/' + ip;
				names.set(key, names.has(key) && names.get(key) !== name ? null : name);
			}
		}
		return names;
	},

	// A complete UniFi census needs no extra driver query. On a partial
	// census read BML1 once, only for an MLO AP with an unmatched station.
	async supplement(data, networks, lists) {
		if (!data) return;
		const missing = data.hints && networks.some((net, i) => {
			const rows = lists ? lists[i] : net.assoclist;
			if (!rows?.length || net.getMode() !== 'ap' || net.isDisabled()) return false;
			const ap = uci.get('wireless', net.sid || net.getName()) || net.ubus('net', 'config');
			return ap && groupId(ap) && rows.some(sta =>
				!stationHint(data, net, (sta.mac || '').toUpperCase()));
		});
		if (missing) Object.assign(data, await this.links(data.hints));
		// Keep the raw association lists for radio counts and disconnect actions.
		// A secondary link may report only a default RX rate and TX attempts.
		const measured = new Map(), pending = [];
		data.hiddenLinks = new Set();
		networks.forEach((net, i) => {
			const rows = lists ? lists[i] : net.assoclist;
			if (!rows?.length || net.getMode() !== 'ap' || net.isDisabled()) return;
			const ssid = net.getActiveSSID();
			const config = uci.get('wireless', net.sid || net.getName()) || net.ubus('net', 'config');
			const group = config && groupId(config);
			if (!group || !ssid || config.ssid !== ssid) return;
			for (const sta of rows) {
				const mac = (sta.mac || '').toUpperCase();
				const hint = stationHint(data, net, mac);
				const owner = hint ? (hint.mlo === true && hint.source_mac) :
					linkOwner(data.aliases, net, net.getActiveBSSID(), mac);
				if (typeof owner !== 'string' || !hwaddr.test(owner.toLowerCase())) continue;
				const key = JSON.stringify([group, ssid, owner.toLowerCase()]);
				const port = net.getIfname();
				if (sta.signal < 0 && sta.signal > -127 && sta.rx?.packets > 0)
					measured.set(key, port);
				else if ((!sta.signal || sta.signal <= -127) && sta.rx?.packets === 0 &&
				         sta.tx?.rate === 0 && !sta.rx.bytes && !sta.tx.bytes)
					pending.push([key, port, mac]);
			}
		});
		for (const [key, port, mac] of pending)
			if (measured.has(key) && measured.get(key) !== port)
				data.hiddenLinks.add(port + '/' + mac);
	},

	hidden(data, net, mac) {
		return data?.hiddenLinks?.has(net.getIfname() + '/' + mac.toUpperCase());
	},

	async links(hints) {
		const aliases = Object.create(null);
		try {
			const res = await fs.exec('/usr/sbin/mtwifi-links', []);
			if (res.code !== 0) return { hints };
			const rows = JSON.parse(res.stdout);
			if (!Array.isArray(rows) || rows.length > 544) return { hints };
			for (const row of rows) {
				if (!Array.isArray(row) || row.length !== 4) return { hints };
				const [port, ap, link, owner] = row;
				if (!/^ra[ix]?[0-9]{1,2}$/.test(port) ||
				    ![ap, link, owner].every(addr => typeof addr === 'string' && hwaddr.test(addr)))
					return { hints };
				const key = [port, ap, link].join('/');
				aliases[key] = key in aliases && aliases[key] !== owner ? null : owner;
			}
		} catch (_) {
			return { hints };
		}
		return { hints, aliases };
	},

	render(hosts, data, mac, net) {
		const link = (mac || '').toUpperCase();
		const hint = stationHint(data, net, link);
		// BML1 is scoped to the live AP. Auto-assigned BSSIDs can be absent
		// from UCI. Resolve once for both lease lookup and affiliation.
		const owner = !hint && data?.aliases && linkOwner(data.aliases, net, net.getActiveBSSID(), link);
		if (owner === null)
			return { host: E('span', {}, document.createTextNode('?')), badge: '' };

		// Never look up a temporary MLO link MAC in historical leases.
		const addr = hint?.source_mac || (owner && owner.toUpperCase()) || link;
		const mlo = hint?.mlo || addr !== link;
		let name = !mlo && hosts.getHostnameByMACAddr(link);
		if (!name || name === '?' || name.toUpperCase() === link)
			name = hint?.name || (owner && hosts.getHostnameByMACAddr(addr)) || (mlo && addr);

		const ipv4 = hint?.ipaddrs?.[0] || (!(hint && mlo) && hosts.getIPAddrByMACAddr(addr)) || hint?.ip_hint;
		const ipv6 = hint && mlo ? (hint.ip6addrs || []) : [hint?.ip6addrs?.[0] || hosts.getIP6AddrByMACAddr(addr)];
		const ips = [ipv4, ...ipv6].filter(Boolean).join(', ');
		const label = name && ips ? name + ' (' + ips + ')' : name || ips || '?';
		const host = E('span', mlo ? { style: 'overflow-wrap:anywhere;white-space:normal' } : {}, document.createTextNode(label));

		// Only a live, scoped MLD record proves affiliation. The driver's
		// BML1 fallback contains MLO peers only, even when link == owner.
		const verified = hint?.mlo === true && !!hint.ifname && !!hint.ssid &&
			typeof hint.source_mac === 'string' && hwaddr.test(hint.source_mac.toLowerCase());
		const stationMlo = (verified || !!owner) && hwaddr.test(link.toLowerCase()) &&
			net.getMode() === 'ap' && !net.isDisabled();
		// The network column describes the AP even for single-link clients.
		// Never infer a station's MLD identity from its SSID.
		const apMlo = !stationMlo && this.isMloAP(net, net.getActiveSSID() || net.getSSID());
		return { host, badge: (stationMlo || apMlo) ? mloBadge(stationMlo) : '' };
	}
});
