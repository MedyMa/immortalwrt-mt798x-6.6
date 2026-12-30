'use strict';
'require baseclass';
'require dom';
'require network';
'require tools.stationhints as stationHints';
'require uci';
'require fs';
'require rpc';
'require firewall';

return baseclass.extend({
	title: _('Wireless'),

	WPSTranslateTbl: {
		Disabled: _('Disabled'),
		Active: _('Active'),
		'Timed-out': _('Timed-out'),
		Overlap: _('Overlap'),
		Unknown: _('Unknown')
	},

	callSessionAccess: rpc.declare({
		object: 'session',
		method: 'access',
		params: [ 'scope', 'object', 'function' ],
		expect: { 'access': false }
	}),

	wifirate: function(rt) {
		if (!rt || !Number.isFinite(rt.rate) || rt.rate <= 0) {
			const issue = rt?.rate_issue;
			return issue === 'mu_no_ru' ? '— (MU · RU ?)' : issue === 'tb_no_ru' ? '— (TB · RU ?)' : '—';
		}

		var s = (rt.eht === true ? '%s\xa0%s' : '%.1f\xa0%s').format(rt.rate / 1000, _('Mbit/s')),
		    ht = rt.ht, vht = rt.vht,
			mhz = (rt.mhz != null) ? ((rt.mhz_hi && rt.mhz < 256) ? ((rt.mhz_hi << 8) + rt.mhz) : rt.mhz) : null,
			nss = rt.nss,
			mcs = rt.mcs, sgi = rt.short_gi,
			he = rt.he, he_gi = rt.he_gi,
			he_dcm = rt.he_dcm,
			eht = (rt.eht === true),
			eht_gi = rt.eht_gi,
			eht_dcm = rt.eht_dcm;

		if (mhz != null)
			s += ', %d\xa0%s'.format(mhz, _('MHz'));

		if (ht || vht) {
			if (vht && mcs != null) s += ', VHT-MCS\xa0%d'.format(mcs);
			if (vht && nss != null) s += ', VHT-NSS\xa0%d'.format(nss);
			if (ht && mcs != null)  s += ', MCS\xa0%s'.format(mcs);
			if (sgi) s += ', ' + _('Short GI').replace(/ /g, '\xa0');
		}

		if (he) {
			if (mcs != null) s += ', HE-MCS\xa0%d'.format(mcs);
			if (nss != null) s += ', HE-NSS\xa0%d'.format(nss);
			if (he_gi != null) s += ', HE-GI\xa0%d'.format(he_gi);
			if (he_dcm != null) s += ', HE-DCM\xa0%d'.format(he_dcm);
		}

		if (eht) {
			if (mcs != null) s += ', EHT-MCS\xa0%d'.format(mcs);
			if (nss != null) s += ', EHT-NSS\xa0%d'.format(nss);
			if (eht_gi != null) s += ', EHT-GI\xa0%d'.format(eht_gi);
			if (eht_dcm != null) s += ', EHT-DCM\xa0%d'.format(eht_dcm);
		}

		return s;
	},

	handleDelClient: function(wifinet, mac, ev, cmd) {
		var exec = cmd || 'disconnect';

		dom.parent(ev.currentTarget, '.tr').style.opacity = 0.5;
		ev.currentTarget.classList.add('spinning');
		ev.currentTarget.disabled = true;
		ev.currentTarget.blur();

		/* Disconnect client before adding to maclist */
		wifinet.disconnectClient(mac, true, 5, 60000);

		if (exec == 'addlist') {
			wifinet.maclist.push(mac);

			uci.set('wireless', wifinet.sid, 'maclist', wifinet.maclist);

			return uci.save()
				.then(L.bind(L.ui.changes.init, L.ui.changes))
				.then(L.bind(L.ui.changes.displayChanges, L.ui.changes));
		}
	},

	handleGetWPSStatus: function(wifinet) {
		return rpc.declare({
			object: 'hostapd.%s'.format(wifinet),
			method: 'wps_status',
		})()
	},

	handleCallWPS: function(wifinet, ev) {
		ev.currentTarget.classList.add('spinning');
		ev.currentTarget.disabled = true;
		ev.currentTarget.blur();

		return rpc.declare({
			object: 'hostapd.%s'.format(wifinet),
			method: 'wps_start',
		})();
	},

	handleCancelWPS: function(wifinet, ev) {
		ev.currentTarget.classList.add('spinning');
		ev.currentTarget.disabled = true;
		ev.currentTarget.blur();

		return rpc.declare({
			object: 'hostapd.%s'.format(wifinet),
			method: 'wps_cancel',
		})();
	},

	renderbox: function(radio, networks) {
		var chan = null,
		    freq = null,
		    rate = null,
		    badges = [];

		for (var i = 0; i < networks.length; i++) {
			var net = networks[i],
			    is_assoc = (net.getBSSID() != '00:00:00:00:00:00' && net.getChannel() && !net.isDisabled()),
			    quality = net.getSignalPercent();

			var icon;
			if (net.isDisabled())
				icon = L.resource('icons/signal-none.svg');
			else if (quality <= 0)
				icon = L.resource('icons/signal-000-000.svg');
			else if (quality < 25)
				icon = L.resource('icons/signal-000-025.svg');
			else if (quality < 50)
				icon = L.resource('icons/signal-025-050.svg');
			else if (quality < 75)
				icon = L.resource('icons/signal-050-075.svg');
			else
				icon = L.resource('icons/signal-075-100.svg');

			var WPS_button = null;

			if (net.isWPSEnabled) {
				if (net.wps_status == 'Active') {
					WPS_button = E('button', {
						'class' : 'cbi-button cbi-button-remove',
						'click': L.bind(this.handleCancelWPS, this, net.getIfname()),
					}, [ _('Stop WPS') ])
				} else {
					WPS_button = E('button', {
						'class' : 'cbi-button cbi-button-apply',
						'click': L.bind(this.handleCallWPS, this, net.getIfname()),
					}, [ _('Start WPS') ])
				}
			}

			var badge = renderBadge(
				icon,
				'%s: %d dBm / %s: %d%%'.format(_('Signal'), net.getSignal(), _('Quality'), quality),
				_('SSID'), stationHints.ssid(net, net.getActiveSSID() || '?'),
				_('Mode'), net.getActiveMode(),
				_('BSSID'), is_assoc ? (net.getActiveBSSID() || '-') : null,
				_('Encryption'), is_assoc ? net.getActiveEncryption() : null,
				_('Associations'), is_assoc ? (net.assoclist.length || '-') : null,
				null, is_assoc ? null : E('em', net.isDisabled() ? _('Wireless is disabled') : _('Wireless is not associated')),
				_('WPS status'), this.WPSTranslateTbl[net.wps_status],
				'', WPS_button
			);

			badges.push(badge);

			chan = (chan != null) ? chan : net.getChannel();
			freq = (freq != null) ? freq : net.getFrequency();
			rate = (rate != null) ? rate : net.getBitRate();
			if (rate != null && rate >= 500 && rate <= 530) {
				var devName = net.getWifiDeviceName();
				var band = uci.get('wireless', devName, 'band');
				if (band === '6g') {
					var htmode = uci.get('wireless', devName, 'htmode');
					if (htmode === 'EHT320') rate = 8647;
					else if (htmode === 'EHT160') rate = 5765;
					else if (htmode === 'EHT80')  rate = 2882;
					else rate = 8647;
				}
			}
		}

		return E('div', { class: 'ifacebox' }, [
			E('div', { class: 'ifacebox-head center ' + (radio.isUp() ? 'active' : '') },
				E('strong', radio.getName())),
			E('div', { class: 'ifacebox-body left' }, [
				L.itemlist(E('span'), [
					_('Type'), radio.getI18n().replace(/^Generic | Wireless Controller .+$/g, ''),
					_('Channel'), chan ? '%d (%.3f %s)'.format(chan, freq, _('GHz')) : '-',
					_('Bitrate'), rate ? '%d %s'.format(rate, _('Mbit/s')) : '-',
				]),
				E('div', {}, badges)
			])
		]);
	},

	isWPSEnabled: {},

	load: function() {
		return Promise.all([
			network.getWifiDevices(),
			network.getWifiNetworks(),
			network.getHostHints(),
			stationHints.fetch(),
			this.callSessionAccess('access-group', 'luci-mod-status-index-wifi', 'read'),
			this.callSessionAccess('access-group', 'luci-mod-status-index-wifi', 'write'),
			firewall.getZones(),
			L.hasSystemFeature('wifi') ? L.resolveDefault(uci.load('wireless')) : L.resolveDefault(),
		]).then(L.bind(function(data) {
			var tasks = [],
			    radios_networks_hints = data[1],
			    hasWPS = L.hasSystemFeature('hostapd', 'wps');

			for (var i = 0; i < radios_networks_hints.length; i++) {
				tasks.push(L.resolveDefault(radios_networks_hints[i].getAssocList(), []).then(L.bind(function(net, list) {
					net.assoclist = list.sort(function(a, b) { return a.mac > b.mac });
				}, this, radios_networks_hints[i])));

				if (hasWPS && uci.get('wireless', radios_networks_hints[i].sid, 'wps_pushbutton') == '1') {
					radios_networks_hints[i].isWPSEnabled = true;
					tasks.push(L.resolveDefault(this.handleGetWPSStatus(radios_networks_hints[i].getIfname()), null)
						.then(L.bind(function(net, data) {
							net.wps_status = data ? data.pbc_status : _('No Data');
					}, this, radios_networks_hints[i])));
				}
			}

			return Promise.all(tasks).then(async function() {
				if (stationHints.supplement)
					await stationHints.supplement(data[3], radios_networks_hints);
				return data;
			});
		}, this));
	},

	render: function(data) {
		var seen = {},
		    radios = data[0],
		    networks = stationHints.visible ? data[1].filter(net => stationHints.visible(net)) : data[1],
		    hosthints = data[2],
		    stationhints = data[3],
		    hasReadPermission = data[4],
		    hasWritePermission = data[5],
		    zones = data[6];

		var table = E('div', { 'class': 'network-status-table' });

		for (var i = 0; i < radios.sort(function(a, b) { a.getName() > b.getName() }).length; i++)
			table.appendChild(this.renderbox(radios[i],
				networks.filter(function(net) { return net.getWifiDeviceName() == radios[i].getName() })));

		if (!table.lastElementChild)
			return null;

		var assoclist = E('table', { 'class': 'table assoclist', 'id': 'wifi_assoclist_table' }, [
			E('tr', { 'class': 'tr table-titles' }, [
				E('th', { 'class': 'th nowrap' }, _('Network')),
				E('th', { 'class': 'th hide-xs' }, _('MAC address')),
				E('th', { 'class': 'th' }, _('Host')),
				E('th', { 'class': 'th' }, '%s / %s'.format(_('Signal'), _('Noise'))),
				E('th', { 'class': 'th' }, '%s / %s'.format(_('RX Rate'), _('TX Rate')))
			])
		]);

		var rows = [];

		for (var i = 0; i < networks.length; i++) {
			var macfilter = uci.get('wireless', networks[i].sid, 'macfilter'),
			    maclist = {};

			if (macfilter != null && macfilter != 'disable') {
				networks[i].maclist = L.toArray(uci.get('wireless', networks[i].sid, 'maclist'));
				for (var j = 0; j < networks[i].maclist.length; j++) {
					var mac = networks[i].maclist[j].toUpperCase();
					maclist[mac] = true;
				}
			}

			for (var k = 0; k < networks[i].assoclist.length; k++) {
				var bss = networks[i].assoclist[k];
				if (stationHints.hidden && stationHints.hidden(stationhints, networks[i], bss.mac)) continue;
				var hint = stationHints.render(hosthints, stationhints, bss.mac, networks[i]);

				var icon;
				var hasSignal = Number.isFinite(bss.signal) && bss.signal < 0 && bss.signal > -127;
				const q = hasSignal ? Math.max(0, Math.min((bss.signal + 110) / 70 * 100, 100)) : 0;
				if (q == 0)
					icon = L.resource('icons/signal-000-000.svg');
				else if (q < 25)
					icon = L.resource('icons/signal-000-025.svg');
				else if (q < 50)
					icon = L.resource('icons/signal-025-050.svg');
				else if (q < 75)
					icon = L.resource('icons/signal-050-075.svg');
				else
					icon = L.resource('icons/signal-075-100.svg');

				var sig_title, sig_value;

				if (!hasSignal) {
					sig_value = '—';
					sig_title = _('Signal');
				}
				else if (Number.isFinite(bss.noise) && bss.noise >= -128 && bss.noise < bss.signal) {
					sig_value = '%d/%d\xa0%s'.format(bss.signal, bss.noise, _('dBm'));
					sig_title = '%s: %d %s / %s: %d %s / %s %d'.format(
						_('Signal'), bss.signal, _('dBm'),
						_('Noise'), bss.noise, _('dBm'),
						_('SNR'), bss.signal - bss.noise);
				}
				else {
					sig_value = '%d\xa0%s'.format(bss.signal, _('dBm'));
					sig_title = '%s: %d %s'.format(_('Signal'), bss.signal, _('dBm'));
				}

				var row = [
					E('span', {
						'class': 'ifacebadge',
						'title': networks[i].getI18n(),
						'data-ifname': networks[i].getIfname(),
						'data-ssid': networks[i].getActiveSSID()
					}, [
						E('img', { 'src': L.resource('icons/wifi.svg'), 'style': 'width:32px;height:32px' }),
						E('span', {}, [
							' ', networks[i].getShortName(), hint.badge,
							E('small', {}, [ ' (', networks[i].getIfname(), ')' ])
						])
					]),
					bss.mac,
					hint.host,
					E('span', {
						'class': 'ifacebadge',
						'title': sig_title,
						'data-signal': bss.signal,
						'data-noise': bss.noise
					}, [
						E('img', { 'src': icon }),
						E('span', {}, [
							' ', sig_value
						])
					]),
					E('span', {}, [
						E('span', this.wifirate(bss.rx)),
						E('br'),
						E('span', this.wifirate(bss.tx))
					])
				];

				if (bss.vlan) {
					var desc = bss.vlan.getI18n();
					var vlan_network = bss.vlan.getNetwork();
					var vlan_zone;

					if (vlan_network)
						for (let zone of zones)
							if (zone.getNetworks().includes(vlan_network))
								vlan_zone = zone;

					row[0].insertBefore(
						E('div', {
							'class' : 'zonebadge',
							'title' : desc,
							'style' : firewall.getZoneColorStyle(vlan_zone)
						}, [ desc ]), row[0].firstChild);
				}

				if (networks[i].isClientDisconnectSupported() && hasWritePermission) {
					if (assoclist.firstElementChild.childNodes.length < 6)
						assoclist.firstElementChild.appendChild(E('th', { 'class': 'th cbi-section-actions' }));

					if (macfilter != null && macfilter != 'disable' && !maclist[bss.mac]) {
						row.push(new L.ui.ComboButton('button', {
								'addlist': macfilter == 'allow' ?  _('Add to Whitelist') : _('Add to Blacklist'),
								'disconnect': _('Disconnect')
							}, {
								'click': L.bind(this.handleDelClient, this, networks[i], bss.mac),
								'sort': [ 'disconnect', 'addlist' ],
								'classes': {
									'addlist': 'btn cbi-button cbi-button-remove',
									'disconnect': 'btn cbi-button cbi-button-remove'
								}
							}).render()
						)
					}
					else {
						row.push(E('button', {
							'class': 'cbi-button cbi-button-remove',
							'click': L.bind(this.handleDelClient, this, networks[i], bss.mac)
						}, [ _('Disconnect') ]));
					}
				}
				else {
					row.push('-');
				}

				rows.push(row);
			}
		}

		cbi_update_table(assoclist, rows, E('em', _('No information available')));

		return E([
			table,
			hasReadPermission ? E('h3', _('Associated Stations')) : E([]),
			hasReadPermission ? assoclist : E([])
		]);
	}
});
