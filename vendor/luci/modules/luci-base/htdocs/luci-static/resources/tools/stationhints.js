'use strict';
'require baseclass';
'require fs';
'require rpc';

const callHints = rpc.declare({
	object: 'luci.unifi',
	method: 'station_hints',
	reject: true,
	expect: { '': {} }
});
const hwaddr = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

function mloBadge() {
	return E('span', {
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

return baseclass.extend({
	ssid(net, label) {
		// Read-only overview users may only have the runtime AP configuration.
		const ssid = net.get('ssid');
		const config = ssid == null ? net.ubus('net', 'config') : null;
		if (net.getMode() !== 'ap' || net.isDisabled() || !label || label !== (ssid ?? config?.ssid))
			return label;

		// An explicit group (including zero) overrides the legacy MLO flag.
		const group = config ? config.mldgroup : net.get('mldgroup');
		const enabled = group == null || group === ''
			? [true, 1, '1', 'true', 'yes', 'on'].includes(config ? config.mlo : net.get('mlo'))
			: !Array.isArray(group) && /^\d+$/.test(group) && +group > 0 && +group <= 16;
		return enabled ? E('span', {}, [label, mloBadge()]) : label;
	},

	async fetch() {
		// The AP census also sees addresses absent from local DHCP on a
		// bridged VLAN. Do not override a partial census with a second one.
		const hints = await L.resolveDefault(callHints(), null);
		if (hints)
			return { hints };

		const aliases = Object.create(null);
		try {
			const res = await fs.exec('/usr/sbin/mtwifi-links', []);
			if (res.code !== 0) return {};
			const rows = JSON.parse(res.stdout);
			if (!Array.isArray(rows) || rows.length > 544) return {};
			for (const row of rows) {
				if (!Array.isArray(row) || row.length !== 4) return {};
				const [port, ap, link, owner] = row;
				if (!/^ra[ix]?[0-9]{1,2}$/.test(port) ||
				    ![ap, link, owner].every(addr => typeof addr === 'string' && hwaddr.test(addr)))
					return {};
				const key = [port, ap, link].join('/');
				aliases[key] = key in aliases && aliases[key] !== owner ? null : owner;
			}
		} catch (_) {
			return {};
		}
		return { aliases };
	},

	render(hosts, data, mac, net) {
		const link = (mac || '').toUpperCase();
		const entry = data?.hints?.[link];
		const hint = entry?.source_mac && entry.ifname === net?.getIfname?.() &&
			entry.ssid === net?.getActiveSSID?.() ? entry : null;
		// BML1 is scoped to the live AP. Auto-assigned BSSIDs can be absent
		// from UCI. Resolve once for both lease lookup and affiliation.
		const owner = data?.aliases && linkOwner(data.aliases, net, net.getActiveBSSID(), link);
		if (owner === null)
			return { host: E('span', {}, document.createTextNode('?')), badge: '' };

		// Never look up a temporary MLO link MAC in historical leases.
		const addr = hint?.source_mac || owner?.toUpperCase() || link;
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
		const showBadge = (verified || !!owner) && hwaddr.test(link.toLowerCase()) &&
			net.getMode() === 'ap' && !net.isDisabled();
		return { host, badge: showBadge ? mloBadge() : '' };
	}
});
