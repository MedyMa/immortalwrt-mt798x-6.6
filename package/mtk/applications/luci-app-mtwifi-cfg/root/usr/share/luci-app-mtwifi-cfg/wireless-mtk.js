'use strict';
'require view';
'require dom';
'require poll';
'require fs';
'require ui';
'require rpc';
'require uci';
'require form';
'require network';
'require firewall';
'require tools.widgets as widgets';
'require uqr';

var isReadonlyView = !L.hasViewPermission();

// An independently upgraded WEXT package may run with an older luci-base.
// Keep the page usable without guessing an MLD identity from a lease.
var stationHints = {
	ssid: function(net, label) { return label; },
	fetch: function() { return {}; },
	render: function(hosts, data, mac) {
		var name = hosts.getHostnameByMACAddr(mac),
		    ips = [ hosts.getIPAddrByMACAddr(mac), hosts.getIP6AddrByMACAddr(mac) ].filter(Boolean).join(', '),
		    text = name && ips ? name + ' (' + ips + ')' : name || ips || mac || '-';
		return { host: E('span', {}, document.createTextNode(text)), badge: '' };
	}
};

function count_changes(section_id) {
	var changes = ui.changes.changes, n = 0;

	if (!L.isObject(changes))
		return n;

	if (Array.isArray(changes.wireless))
		for (var i = 0; i < changes.wireless.length; i++)
			n += (changes.wireless[i][1] == section_id);

	return n;
}

function mlo_error_text(code) {
	var messages = {
		busy: _('Another MLO operation is in progress'),
		member_count: _('Select two or three access points'),
		invalid_member: _('The selected access point is no longer available'),
		unsupported_member: _('MLO is only available for supported vendor EHT access points'),
		duplicate_radio: _('Select no more than one access point per radio'),
		already_grouped: _('An access point already belongs to another MLO group'),
		password_mismatch: _('Use the same password on all selected radios, apply the security changes, then save the MLO group.'),
		pmf_required: _('Set management frame protection to Required on each MLO link.'),
		invalid_password: _('Enter a valid Wi-Fi password on each selected radio.'),
		transition_security: _('For MLO, use WPA3 Personal (SAE) with required management frame protection on every password-protected link.'),
		security_mismatch: _('Use the same encryption, cipher and management frame protection on every selected radio.'),
		unsupported_security: _('Use WPA3 Personal (SAE) or Enhanced Open (OWE) on all selected radios.'),
		unsaved_security: _('Save and apply the wireless security changes before creating or editing the MLO group.'),
		network_mismatch: _('Use the same network on all selected radios.'),
		invalid_ssid: _('Enter a valid wireless name'),
		no_group_id: _('No MLO group number is available'),
		group_limit: _('No MLO group is available; close an existing group first.'),
		conflict: _('Settings changed outside this page; review them before continuing'),
		state_corrupt: _('MLO recovery data is damaged; do not overwrite it'),
		state_write_failed: _('Could not save MLO recovery data'),
		apply_failed_recovery_required: _('Applying failed. Check the recovery status before retrying'),
		needs_recovery: _('Wireless changes are not confirmed; the recovery record is saved for another attempt.'),
		operation_pending: _('Wireless is still applying or restoring. The recovery record is saved; check again later.'),
		restore_failed: _('Recovery failed; use the recovery action again after checking the settings'),
		reload_failed: _('Wireless reload failed; the saved configuration needs attention'),
		runtime_unverified: _('Wireless settings have not been confirmed; recovery remains available for retry.'),
		external_change_detected: _('Settings changed outside this page; recovery was stopped'),
		invalid_response: _('The MLO service returned invalid data'),
		invalid_request: _('The MLO request is invalid'),
		operation_not_allowed: _('This MLO operation is not allowed'),
		pending_changes: _('Apply or discard other wireless changes before managing MLO.')
	};

	return messages[code] || _('The MLO operation failed');
}

function mlo_invalid_response() {
	throw { code: 'invalid_response' };
}

function mlo_normalize_list(value) {
	if (Array.isArray(value))
		return value;
	if (value && typeof value == 'object' && Object.keys(value).length == 0)
		return [];
	mlo_invalid_response();
}

function mlo_normalize_member(member) {
	if (!member || typeof member != 'object' || Array.isArray(member) ||
		typeof member.section != 'string' || !member.section)
		mlo_invalid_response();
	return member;
}

function mlo_normalize_group(group) {
	if (!group || typeof group != 'object' || Array.isArray(group))
		mlo_invalid_response();
	var members = mlo_normalize_list(group.members);
	if (!members.length)
		mlo_invalid_response();
	members.forEach(mlo_normalize_member);
	group.members = members;
	return group;
}

function mlo_normalize_rpc_response(response, action) {
	if (!response || typeof response != 'object' || Array.isArray(response))
		mlo_invalid_response();
	if (action == 'status' || Object.prototype.hasOwnProperty.call(response, 'groups')) {
		response.groups = mlo_normalize_list(response.groups);
		response.groups.forEach(mlo_normalize_group);
	}
	if (action == 'status' || Object.prototype.hasOwnProperty.call(response, 'inventory')) {
		response.inventory = mlo_normalize_list(response.inventory);
		response.inventory.forEach(function(item) {
			if (!item || typeof item != 'object' || Array.isArray(item) ||
				typeof item.section != 'string' || !item.section ||
				typeof item.device != 'string' || !item.device)
				mlo_invalid_response();
		});
	}
	if (Object.prototype.hasOwnProperty.call(response, 'members')) {
		response.members = mlo_normalize_list(response.members);
		response.members.forEach(mlo_normalize_member);
		if (action == 'preview' && (response.members.length < 2 || response.members.length > 3))
			mlo_invalid_response();
	}
	if (Object.prototype.hasOwnProperty.call(response, 'group') && response.group != null)
		response.group = mlo_normalize_group(response.group);
	return response;
}

function mlo_rpc(executable, action, payload) {
	return fs.exec(executable, [ action, JSON.stringify(payload || {}) ]).then(function(result) {
		var response;
		try { response = JSON.parse(result.stdout || '{}'); }
		catch (e) { throw { code: 'invalid_response' }; }
		if (!response || typeof response != 'object' || Array.isArray(response))
			throw { code: 'invalid_response' };
		if (result.code != 0 || !response.ok)
			throw { code: response.code || 'operation_failed' };
		try { return mlo_normalize_rpc_response(response, action); }
		catch (e) { throw { code: 'invalid_response' }; }
	});
}

function mlo_manager_buttons(buttons) {
	return E('div', { 'class': 'right' }, buttons);
}

function mlo_clear(node) {
	while (node.firstChild)
		node.removeChild(node.firstChild);
}

function mlo_group_for_section(status, section_id) {
	var groups = mlo_normalize_list(status && status.groups);
	return groups.filter(function(group) {
		return mlo_normalize_group(group).members.some(function(member) { return member.section == section_id; });
	})[0] || null;
}

function mlo_request_fingerprint(payload) {
	return JSON.stringify({
		group_id: payload.group_id == null ? null : Number(payload.group_id),
		members: (payload.members || []).slice().sort(),
		ssid: String(payload.ssid || '')
	});
}

// The status helper reads committed UCI. Reopening the modal before
// Apply must show this session's members, not the previous radio names.
function mlo_session_status(state, status) {
	const links = status.inventory.filter(item =>
		uci.get('wireless', item.section, 'mtk_mlo_origin') &&
		uci.get('wireless', item.section, 'mldgroup') === '1');
	const saved = status.groups[0];
	state.pending = false;
	if (!links.length) {
		if (saved && saved.state === 'saved' && saved.members.every(m =>
		    uci.get('wireless', m.section) && !+uci.get('wireless', m.section, 'mldgroup') &&
		    !+uci.get('wireless', m.section, 'mlo'))) {
			state.pending = true;
			status.groups = [];
		}
		return;
	}
	if (saved && saved.members.length === links.length && saved.members.every(m =>
	    links.some(item => item.section === m.section && m.ssid === uci.get('wireless', m.section, 'ssid'))))
		return;
	state.pending = true;
	if (links.length < 2 || links.length > 3) return;
	const members = links.map(item => ({
		section: item.section, device: item.device, band: item.band,
		ssid: uci.get('wireless', item.section, 'ssid')
	}));
	if (members.every(m => m.ssid && m.ssid === members[0].ssid))
		status.groups = [{ id: 1, state: 'saved', runtime: 'unverified', members }];
}

// Run after all ordinary form fields have parsed, before LuCI saves its
// session delta. In particular, the ESSID field must not overwrite one link.
function mlo_bind_save(section, state, section_id) {
	const map = section.map, save = map.save;
	// LuCI hides a dismissed modal without immediately detaching its nodes.
	const open = () => map.root.isConnected && document.body.classList.contains('modal-overlay-active');
	map.save = function(cb, silent) {
		if (state.saving) return Promise.reject(new Error(mlo_error_text('conflict')));
		state.request = null;
		const writes = [], retained = [];
		// These values already belong to this LuCI session. Never include a
		// key in a preview, RPC request, error or persistent restore point.
		const stage = (id, key, value) => {
			if (!uci.get('wireless', id, '.type')) throw new Error(mlo_error_text('conflict'));
			writes.push({ id, key, value });
		};
		// parse() runs fields concurrently. Keep chip-wide changes private
		// to this attempt until the group and every other field validate.
		const policy = state.policy = [];
		const stagePolicy = () => {
			for (const [radio, key, value] of policy) stage(radio, key, value || null);
		};
		const checked = state.checkbox && state.checkbox.checked;
		const cleanup = state.legacy_cleanup_staged;
		const ssid = section.children.find(field => field.option === 'ssid');
		// parse() may write the ordinary password before the asynchronous
		// MLO preview reads cfgvalue. Never mix either operation with a rekey.
		const securityChanged = () => ['_wpa_key', 'encryption'].some(name => {
			const field = section.children.find(f => f.option === name);
			if (!field || !field.isActive(section_id)) return false;
			const now = field.formvalue(section_id), was = field.cfgvalue(section_id);
			return now != null && String(now) !== String(was == null ? field.default || '' : was);
		});
		if ((state.group || checked) && securityChanged()) {
			mlo_show_save_error({ code: 'conflict' });
			return Promise.reject(new Error(mlo_error_text('conflict')));
		}
		// Never let the ordinary ESSID field split an existing group or
		// leave a single changed SSID behind when a preview is rejected.
		if (ssid && (state.group || checked) && ssid.isActive(section_id) &&
		    ssid.formvalue(section_id) !== uci.get('wireless', section_id, 'ssid')) {
			mlo_show_save_error({ code: 'conflict' });
			return Promise.reject(new Error(mlo_error_text('conflict')));
		}
		const group = state.group, editing = state.editing;
		const needsRequest = !cleanup && !state.pending && !state.external && state.checkbox &&
			(checked ? !group || editing : !!group);
		const matches = ({ id, key, value }) => {
			const actual = uci.get('wireless', id, key);
			return !!uci.get('wireless', id, '.type') && (value == null ? actual == null : actual === value);
		};
		const intact = () => writes.every(matches) && retained.every(matches);
		const prepare = async function() {
			if (cb) await cb.apply(this, arguments);
			const request = state.request;
			if (!open() || state.policy !== policy || cleanup !== state.legacy_cleanup_staged ||
			    checked !== (state.checkbox && state.checkbox.checked) ||
			    group !== state.group || editing !== state.editing || (needsRequest && !request))
				throw new Error(mlo_error_text('conflict'));
			if (cleanup) {
				const members = mlo_legacy_removal_members(state);
				for (const item of members) stage(item.section, 'mlo', '0');
			}
			if (!request) {
				stagePolicy();
				return;
			}
			const keys = ['ssid', 'mldgroup', 'mlo'];
			try {
				const result = await mlo_rpc('/usr/sbin/mtwifi-mlo-control', request.action,
					Object.assign({}, request.payload, { stage: true }));
				if (!open() || state.policy !== policy || state.checkbox.checked !== checked ||
				    group !== state.group || editing !== state.editing ||
				    (request.action !== 'close' && request.payload !== state.payload))
					throw { code: 'conflict' };
				const rows = result.writes;
				if (!Array.isArray(rows) || rows.length < 2 || rows.length > 3 ||
				    !rows.some(row => row.section === section_id)) mlo_invalid_response();
				const members = request.action === 'close'
					? state.group.members.map(member => member.section) : request.payload.members;
				if (rows.length !== members.length) mlo_invalid_response();
				const seen = new Set();
				for (const row of rows) {
					const id = row.section;
					if (typeof id !== 'string' || seen.has(id) || !members.includes(id) ||
					    !uci.get('wireless', id, '.type') || !row.before || !row.after) mlo_invalid_response();
					if (request.action === 'close' ? row.origin != null :
					    typeof row.origin !== 'string' || !row.origin) mlo_invalid_response();
					const password = uci.get('wireless', id, 'key');
					const base = uci.state.values.wireless && uci.state.values.wireless[id];
					if (!base || (password ?? null) !== (base.key ?? null))
						throw { code: 'pending_changes' };
					if (request.action !== 'close' && /^sae(?:\+|$)/.test(uci.get('wireless', id, 'encryption')) &&
					    password !== uci.get('wireless', section_id, 'key')) throw { code: 'password_mismatch' };
					retained.push({ id, key: 'key', value: password });
					const saved = uci.get('wireless', id, 'mtk_mlo_origin');
					const origin = row.origin && JSON.parse(row.origin);
					if (saved && request.action !== 'create') {
						const original = JSON.parse(saved);
						if (!original || !original.member || original.member.section !== id ||
						    original.member.device !== uci.get('wireless', id, 'device') ||
						    !original.original || original.count !== rows.length) mlo_invalid_response();
						const target = row.origin ? origin && origin.original : row.after;
						for (const key of keys) {
							const old = original.original[key], next = target && target[key];
							if (!old || !next || old.present !== next.present ||
							    (old.present && old.value !== next.value)) throw { code: 'conflict' };
						}
					}
					if (row.origin) {
						if (!origin || !origin.member || !origin.original || origin.count !== rows.length ||
						    origin.ssid !== request.payload.ssid || origin.member.section !== id ||
						    origin.member.device !== uci.get('wireless', id, 'device')) mlo_invalid_response();
					}
					seen.add(id);
					for (const key of keys) {
						const before = row.before[key], after = row.after[key];
						if (!before || typeof before.present !== 'boolean' ||
						    !after || typeof after.present !== 'boolean' ||
						    (after.present && typeof after.value !== 'string')) mlo_invalid_response();
						if (request.action !== 'close' && (!after.present ||
						    after.value !== (key === 'ssid' ? request.payload.ssid : '1')))
							mlo_invalid_response();
						const value = uci.get('wireless', id, key);
						if (before.present ? value !== before.value : value != null)
							throw { code: 'pending_changes' };
					}
				}
				for (const row of rows) {
					for (const key of keys) {
						const field = row.after[key];
						stage(row.section, key, field.present ? field.value : null);
					}
					stage(row.section, 'mtk_mlo_origin', row.origin || null);
				}
				stagePolicy();
			}
			catch (error) {
				if (open()) mlo_show_save_error(error, request.payload.members);
				throw new Error(mlo_error_text(error.code));
			}
		};

		// A failed rpcd batch may leave just some fields in the session.
		// Discard only our unsent client-side edits, never another form's changes.
		const undo = [];
		state.saving = true;
		return save.call(this, async function() {
			await prepare.apply(this, arguments);
			if (!open()) throw new Error(mlo_error_text('conflict'));
			const base = uci.state.values.wireless;
			for (const write of writes) {
				const { id, key, value } = write;
				if (!base || !base[id]) throw new Error(mlo_error_text('conflict'));
				const prior = uci.get('wireless', id, key);
				if (matches(write)) continue;
				const changed = uci.state.changes.wireless;
				const deleted = uci.state.deletes.wireless;
				const dirty = (changed && changed[id] && changed[id][key] != null) ||
					(deleted && deleted[id] && deleted[id][key]);
				undo.push(() => {
					if (uci.state.values.wireless !== base || !matches(write)) return;
					if (dirty) {
						uci.set('wireless', id, key, prior);
						return;
					}
					const tree = value == null ? uci.state.deletes : uci.state.changes;
					const row = tree.wireless && tree.wireless[id];
					if (!row || row === true) return;
					delete row[key];
					if (!Object.keys(row).length) delete tree.wireless[id];
				});
				if (value == null) uci.unset('wireless', id, key);
				else uci.set('wireless', id, key, value);
			}
			if (!intact()) throw new Error(mlo_error_text('conflict'));
		}, silent).then(async result => {
			if (writes.length) {
				await ui.changes.init();
				if (!intact()) {
					if (open()) mlo_show_save_error({ code: 'pending_changes' });
					throw new Error(mlo_error_text('pending_changes'));
				}
			}
			// A late completion must not close a newly opened editor.
			if (!open()) throw new Error(mlo_error_text('conflict'));
			return result;
		}, async error => {
			if (undo.length) {
				for (const restore of undo.reverse()) restore();
				await ui.changes.init();
			}
			throw error;
		}).finally(() => { state.saving = false; });
	};
}

function mlo_stage_action(state, value) {
	if (state.pending || value == null) return;
	if (String(value) === '0') {
		if (state.group) state.request = { action: 'close', payload: { id: Number(state.group.id) } };
	}
	else if (state.payload && (state.operation === 'create' || state.operation === 'edit')) {
		state.request = { action: state.operation, payload: state.payload };
	}
}

function mlo_install_inline_styles() {
	if (document.getElementById('mlo-inline-styles'))
		return;

	var style = E('style', { 'id': 'mlo-inline-styles' }, `
.mlo-inline-control { display: inline-flex; align-items: center; }
.afc-radio { width: min(100%, 34rem); min-width: 0; line-height: 1.55; overflow-wrap: anywhere; }
.afc-radio-list { display: grid; gap: .45rem; }
.afc-radio-pair { display: flex; justify-content: space-between; flex-wrap: wrap; gap: .2rem 1rem; }
.afc-radio-pair > :first-child { opacity: .8; }
.afc-radio-pair > :last-child { font-variant-numeric: tabular-nums; }
.afc-radio details { border-top: 1px solid var(--border-color, rgba(127,127,127,.35)); padding-top: .35rem; }
.afc-radio summary { cursor: pointer; font-weight: 600; }
.afc-radio-tools { display: flex; flex-wrap: wrap; gap: .6rem; align-items: center; margin-top: .6rem; }
.mlo-inline-row .mlo-member-list { display: flex; width: 100%; flex-direction: column; align-items: flex-start; gap: .35rem; }
.mlo-inline-row .mlo-member-choice { display: flex; align-items: center; justify-content: flex-start; gap: .55rem; width: max-content; max-width: 100%; line-height: 1.5; }
.mlo-inline-row .mlo-member-choice input[type="checkbox"] { flex: 0 0 1rem; width: 1rem !important; min-width: 1rem !important; height: 1rem !important; margin: 0; }
.mlo-inline-row .mlo-inline-ssid { width: 16rem; max-width: 100%; min-width: 0; }
.mlo-inline-row .mlo-inline-note { margin: .25rem 0; line-height: 1.5; }
.mlo-inline-row .mlo-summary-list { display: grid; width: min(100%, 42rem); }
.mlo-inline-row .mlo-summary-item { display: grid; grid-template-columns: 4.5rem minmax(0, 1fr) minmax(0, 1fr); gap: .5rem; padding: .3rem .2rem; border-bottom: 1px solid var(--border-color, rgba(127,127,127,.35)); color: inherit; line-height: 1.5; }
.mlo-inline-row .mlo-summary-item > span { min-width: 0; overflow-wrap: anywhere; }
.mlo-inline-row .mlo-summary-head { font-weight: 600; opacity: .8; }
.mlo-inline-row .mlo-summary-item.mlo-summary-single { grid-template-columns: 4.5rem minmax(0, 1fr); }
.mlo-inline-row .mlo-inline-actions { display: flex; flex-wrap: wrap; align-items: center; gap: .5rem; }
.mlo-inline-row .mlo-inline-message { margin: .25rem 0; line-height: 1.5; }
.mlo-inline-row .mlo-inline-member { display: flex; gap: .6rem; line-height: 1.5; padding: .2rem 0; }
.mlo-inline-row .mlo-inline-member > :first-child { flex: 0 0 4.5rem; }
@media screen and (max-width: 600px) {
	.mlo-inline-row .mlo-inline-ssid { width: 100%; min-width: 0; }
	.mlo-inline-row .mlo-summary-item { grid-template-columns: 3.5rem minmax(0, 1fr) minmax(0, 1fr); gap: .25rem; }
	.mlo-inline-row .mlo-summary-item.mlo-summary-single { grid-template-columns: 3.5rem minmax(0, 1fr); }
}
`);
	document.head.appendChild(style);
}

function mlo_summary_item(cells, single) {
	return E('div', { 'class': 'mlo-summary-item' + (single ? ' mlo-summary-single' : '') },
		cells.map(function(value) { return E('span', {}, value); }));
}

function mlo_security_help(code, members) {
	if (['password_mismatch', 'invalid_password', 'pmf_required', 'transition_security', 'security_mismatch', 'unsupported_security', 'unsaved_security'].indexOf(code) < 0)
		return E('span', {});
	var links = members.map(function(id) {
		var dev = uci.get('wireless', id, 'device');
		var band = uci.get('wireless', dev, 'band') || dev;
		var label = ({ '2g': '2.4 GHz', '5g': '5 GHz', '6g': '6 GHz' })[band] || band;
		return E('a', { href: L.url('admin', 'network', 'wireless') + '?mlo_security=' + encodeURIComponent(id),
			target: '_blank', rel: 'noopener' }, [ label + ' · ' + (uci.get('wireless', id, 'ssid') || id) ]);
	});
	var managed = members.some(function(id) { return uci.get('wireless', id, 'be14_ucg_managed') == '1'; });
	return E('div', {}, [E('span', {}, _('Edit wireless security')), E('div', { 'class': 'mlo-inline-actions' }, links),
		managed ? E('p', {}, _('For a controller-managed Wi-Fi, edit the password and security mode in UniFi Network → Settings → WiFi.')) : null].filter(Boolean));
}

function mlo_render_group_editor(state, section_id, group) {
	var inventory = mlo_normalize_list(state.status && state.status.inventory);
	var editing = !!group;
	var member_ids = editing ? mlo_normalize_group(group).members.map(function(member) { return member.section; }) : [];
	var candidates = inventory.filter(function(item) {
		return item.eligible !== false && !item.disabled && (!item.grouped || (editing && member_ids.indexOf(item.section) >= 0));
	});
	var selected = [];
	if (editing) {
		selected = member_ids.slice();
	}
	else if (state.operation == 'create' && state.payload) {
		selected = state.payload.members.slice();
	}
	else {
		var by_device = {};
		candidates.sort(function(a, b) {
			var order = { '2.4G': 0, '5G': 1, '6G': 2 };
			return (order[a.band] || 0) - (order[b.band] || 0);
		});
		var current = candidates.filter(function(item) { return item.section == section_id; })[0];
		if (current) {
			selected.push(current.section);
			by_device[current.device] = true;
		}
		candidates.forEach(function(item) {
			if (current && item.ssid == current.ssid && selected.length < 3 && !by_device[item.device]) {
				selected.push(item.section);
				by_device[item.device] = true;
			}
		});
	}

	var list = E('div', { 'class': 'mlo-member-list' });
	var inputs = [];
	candidates.forEach(function(item) {
		var is_current = item.section == section_id;
		var checkbox = E('input', { 'type': 'checkbox', 'value': item.section, 'disabled': editing || is_current || null });
		checkbox.checked = selected.indexOf(item.section) >= 0;
		inputs.push(checkbox);
		list.appendChild(E('label', { 'class': 'mlo-member-choice' }, [ checkbox, E('strong', {}, item.band + ' · ' + item.ssid) ]));
	});
	if (!candidates.length || !candidates.some(function(item) { return item.section == section_id; }))
		list.appendChild(E('p', { 'class': 'alert-message warning mlo-inline-note' }, _('This access point is not available for MLO.')));
	var member_help = E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('Choose two or three radios on different bands.'));
	var capacity_help = state.status && state.status.capabilities && state.status.capabilities.max_groups == 1 ?
		E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('This driver supports one MLO group; close it before creating another.')) : null;

	var ssid = E('input', { 'type': 'text', 'class': 'cbi-input-text mlo-inline-ssid', 'maxlength': '32', 'autocomplete': 'off' });
	var preferred = candidates.find(function(item) { return item.section == section_id; });
	ssid.value = editing ? group.members[0].ssid :
		(state.operation == 'create' && state.payload ? state.payload.ssid : (preferred ? preferred.ssid : ''));
	var ssid_help = E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('The selected access points will use this name.'));
	var password = E('span', { 'class': 'mlo-inline-note' }, _('Keep existing password'));
	var summary = E('div', { 'class': 'mlo-summary-list mlo-change-summary' });
	var message = E('div', { 'class': 'mlo-inline-message', 'role': 'status' }, _('Review the changes again after changing the selection or wireless name.'));
	var preview_button = E('button', { type: 'button', 'class': 'cbi-button cbi-button-action' }, _('Review changes'));
	var stage_text = E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('Save this interface, then choose Save & Apply.'));
	var preview_generation = 0, active_preview_key = null;
	var current_request = function() {
		var members = inputs.filter(function(input) { return input.checked; }).map(function(input) { return input.value; });
		var request = { members: members, ssid: ssid.value };
		if (editing) request.group_id = Number(group.id);
		return request;
	};
	var invalidate = function() {
		preview_generation++;
		active_preview_key = null;

		state.operation = null;
		state.payload = null;
		state.preview = null;
		state.editor.previewed = false;
		if (state.refreshValidation)
			state.refreshValidation();
		while (summary.firstChild) summary.removeChild(summary.firstChild);
		message.textContent = _('Review the changes again after changing the selection or wireless name.');
		preview_button.style.display = '';
		preview_button.disabled = false;
		state.refreshRows();
	};
	inputs.forEach(function(input) { input.addEventListener('change', invalidate); });
	ssid.addEventListener('input', invalidate);
	var review = async function() {
		var chosen = inputs.filter(function(input) { return input.checked; }).map(function(input) { return input.value; });
		if (chosen.length < 2 || chosen.length > 3) {
			message.textContent = _('Select two or three access points.');
			return false;
		}
		var devices = {};
		for (var i = 0; i < chosen.length; i++) {
			var item = candidates.filter(function(candidate) { return candidate.section == chosen[i]; })[0];
			if (!item || devices[item.device]) {
				message.textContent = _('Select one access point per radio.');
				return false;
			}
			devices[item.device] = true;
		}
		if (chosen.indexOf(section_id) < 0) {
			message.textContent = _('Include the access point currently being edited.');
			return false;
		}
		var payload = { members: chosen.slice(), ssid: String(ssid.value) };
		if (editing) payload.group_id = Number(group.id);
		var fingerprint = mlo_request_fingerprint(payload);
		var generation = ++preview_generation;
		active_preview_key = fingerprint;
		preview_button.disabled = true;
		state.operation = state.payload = state.preview = null;
		state.editor.previewed = false;

		state.refreshRows();
		try {
			if (state.securityDirty()) throw { code: 'unsaved_security' };
			var result = await mlo_rpc('/usr/sbin/mtwifi-mlo-status', 'preview', payload);
			if (generation != preview_generation || active_preview_key != fingerprint) return false;
			if (mlo_request_fingerprint(current_request()) != fingerprint) { invalidate(); return false; }
			if (!result || typeof result.revision != 'string' || !Array.isArray(result.members)) {
				message.textContent = mlo_error_text('invalid_response');
				preview_button.disabled = false;
				return false;
			}
			while (summary.firstChild) summary.removeChild(summary.firstChild);
			summary.appendChild(mlo_summary_item([ _('Frequency'), _('Current name'), _('New name') ], false));
			summary.lastChild.classList.add('mlo-summary-head');
			result.members.forEach(function(member) {
				summary.appendChild(mlo_summary_item([ member.band, member.ssid, result.ssid ], false));
			});
			message.textContent = _('Security settings match. Password and security settings will remain unchanged.');
			state.operation = editing ? 'edit' : 'create';
			var reviewed_members = payload.members.slice();
			state.payload = editing ? { id: Number(group.id), members: reviewed_members, ssid: payload.ssid, revision: result.revision } :
				{ members: reviewed_members, ssid: payload.ssid, revision: result.revision };
			state.preview = { members: reviewed_members.slice(), ssid: payload.ssid, revision: result.revision };
			state.editor.previewed = true;
			if (state.refreshValidation)
				state.refreshValidation();

			preview_button.style.display = 'none';
			state.refreshRows();
			return true;
		} catch (error) {
			if (generation != preview_generation || active_preview_key != fingerprint) return false;
			if (mlo_request_fingerprint(current_request()) != fingerprint) { invalidate(); return false; }
			message.textContent = mlo_error_text(error.code);
			message.appendChild(mlo_security_help(error.code, chosen));
			preview_button.style.display = '';
			preview_button.disabled = false;
			return false;
		}
	};
	preview_button.addEventListener('click', review);

	return {
		review: review,
		members: E('div', {}, [ list, member_help, capacity_help ].filter(Boolean)),
		ssid: E('div', {}, [ ssid, ssid_help ]),
		password: password,
		summary: summary,
		actions: E('div', {}, [ message, E('div', { 'class': 'mlo-inline-actions' }, [ preview_button, stage_text ]) ])
	};
}

function mlo_render_group_status(state, section_id) {
	var group = state.group;
	var label = group.state == 'saved' ?
		(group.runtime == 'config_applied' ? _('Configuration applied · MLO link unverified') : _('Saved · runtime not verified')) :
		(group.state == 'applying' ? _('Applying') :
		(group.state == 'recovery_pending' ? _('Waiting for wireless confirmation') :
		(group.state == 'restore_failed' ? _('Restore failed') : _('Needs attention'))));
	var member_list = E('div', { 'class': 'mlo-summary-list' });
	group.members.forEach(function(member) {
		member_list.appendChild(mlo_summary_item([ member.band, member.ssid ], true));
	});
	var manage = E('button', { 'class': 'cbi-button cbi-button-action', 'click': function() {
		state.editing = true;
		state.refreshRows();
	} }, _('Manage'));
	var close = E('button', { 'class': 'cbi-button cbi-button-negative', 'click': function() {
		state.checkbox.checked = false;
		state.checkbox.dispatchEvent(new Event('change', { bubbles: true }));
	} }, _('Close and restore'));
	manage.disabled = close.disabled = state.pending;
	var actions = [];
	if (state.can_create)
		actions.push(manage);
	actions.push(close);
	return E('div', {}, [ E('p', { 'class': 'mlo-inline-note' }, label), member_list, E('div', { 'class': 'mlo-inline-actions' }, actions) ]);
}

function mlo_render_restore_summary(state) {
	var members = E('div', { 'class': 'mlo-summary-list' });
	state.group.members.forEach(function(member) {
		members.appendChild(mlo_summary_item([ member.band, member.original_ssid || member.ssid ], true));
	});
	return E('div', {}, [
		E('p', { 'class': 'mlo-inline-note' }, _('The original wireless names will be restored.')),
		members,
		E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('Passwords, security settings and network bindings will not change.')),
		E('p', { 'class': 'cbi-value-description mlo-inline-note' }, _('Your settings will be checked before restoring. If they changed elsewhere, you will be asked what to do.'))
	]);
}

function mlo_add_display_option(section, state, section_id, key, title, render_value) {
	var row = section.taboption('mlo', form.DummyValue, key, title);
	row.retain = true;
	row.cfgvalue = function() { return ''; };
	row.parse = function() { return Promise.resolve(); };
	row.write = function() {};
	row.remove = function() {};
	row.renderWidget = function() { return render_value(); };
	var render = row.render;
	row.render = function(option_index, id, in_table) {
		return render.call(this, option_index, id, in_table).then(function(node) {
			node.classList.add('mlo-inline-row', 'mlo-inline-row-' + key);
			state.rows[key] = node;
			state.refreshRows();
			return node;
		});
	};
	return row;
}

function mlo_legacy_members(status) {
	if (!status) return [];
	return mlo_normalize_list(status && status.inventory).filter(function(item) {
		return item.legacy === true && !item.managed;
	});
}

function mlo_legacy_removal_members(state) {
	var members = mlo_legacy_members(state.status);
	if (!members.length || state.request ||
		mlo_normalize_list(state.status && state.status.groups).length)
		throw new Error('legacy_conflict');
	/* Validate the entire set before staging anything. */
	members.forEach(function(item) {
		var group = uci.get('wireless', item.section, 'mldgroup');
		var flag = uci.get('wireless', item.section, 'mlo');
		if (uci.get('wireless', item.section, 'device') !== item.device ||
			uci.get('wireless', item.section, 'mode') !== 'ap' ||
			uci.get('wireless', item.device, 'type') !== 'mtwifi' ||
			(group != null && group !== '') || ['1', 'true', 'yes'].indexOf(String(flag)) < 0)
			throw new Error('legacy_conflict');
	});
	return members;
}

function mlo_stage_legacy_removal(state) {
	mlo_legacy_removal_members(state);
	/* Keep this in the modal until Save. Normal LuCI Save & Apply handles
	 * commit, reload and rollback; Cancel must leave the UCI cache alone.
	 */
	state.legacy_cleanup_staged = true;
	if (state.checkbox) { state.checkbox.checked = false; state.checkbox.disabled = true; }
	state.operation = state.payload = state.preview = null;
	state.refreshRows();
}

function afc_radio_view(data) {
	if (!data.six_ghz) mlo_invalid_response();
	const body = E('div', { 'class': 'afc-radio-list' });
	const pair = (label, value) => E('div', { 'class': 'afc-radio-pair' }, [
		E('span', {}, label), E('span', {}, document.createTextNode(String(value)))
	]);
	const add = (label, value) => body.appendChild(pair(label, value));
	const states = { not_built: _('Driver support not compiled'), disabled: _('Disabled'),
		idle: _('Idle'), hold: _('On hold'), run: _('Running') };
	const afc = data.afc || {};
	const reply = data.afc_state != 'not_built' && afc.state === 'response_received' &&
		Number.isInteger(afc.remaining) && afc.remaining > 0;
	add(_('Advertised power mode'), data.he_power_mode || '—');
	add(_('AFC driver'), states[data.afc_state] || '—');
	if (data.afc_state != 'not_built') {
		add(_('AFC response'), reply ? _('Valid for %d s at last read').format(afc.remaining) :
			afc.state == 'expired' ? _('Expired') : _('No current response'));
		if (afc.ready === false)
			add(_('Inquiry profile'), _('Missing, invalid or bound to a different AP'));
	}
	if (data.afc_stop == 'pending' || data.afc_stop == 'command_ack')
		add(_('Stop request'), data.afc_stop == 'pending' ? _('Pending') : _('Acknowledged'));
	add(_('Automatic standard power'), data.auto_sp === true ? _('Enabled') :
		data.auto_sp === false ? _('Disabled') : _('Unavailable'));
	const showLimits = (title, limits) => {
		const list = E('details', {}, E('summary', {}, title.format(limits.length)));
		for (const item of limits)
			list.appendChild(pair('%d MHz'.format(item.center_mhz), item.limit_dbm + ' dBm'));
		body.appendChild(list);
	};
	if (reply && Array.isArray(afc.limits_20mhz) && afc.limits_20mhz.length)
		showLimits(_('AFC response at last read, not applied (%d × 20 MHz)'), afc.limits_20mhz);
	const limits = mlo_normalize_list(data.limits_20mhz);
	if (data.table_state == 'observed' && limits.length)
		showLimits(_('20 MHz power limits (%d)'), limits);
	else if (data.table_state == 'invalid')
		add(_('20 MHz power limits'), _('Invalid table'));
	return body;
}

async function add_afc_options(section, radioNet) {
	mlo_install_inline_styles();
	// Older firmware may lack the separate, non-secret inquiry switch.
	const policy = await L.resolveDefault(uci.load('be14_afc').then(() => uci.get('be14_afc', 'main')), null);
	const available = !!policy && policy['.type'] == 'policy';
	if (available) section.map.chain('be14_afc');

	async function snapshot() {
		const ifname = radioNet.getIfname(), bssid = String(radioNet.getActiveBSSID() || '').toLowerCase();
		if (!/^ra[xiyez]?[0-9]+$/.test(ifname) || !bssid || bssid == '00:00:00:00:00:00')
			mlo_invalid_response();
		const result = await mlo_rpc('/usr/sbin/mtwifi-mlo-status', 'radio', { ifname });
		if (!result.radio || !result.radio.six_ghz || result.radio.bssid !== bssid)
			mlo_invalid_response();
		return result.radio;
	}

	const flag = section.taboption('afc', form.Flag, '_afc_query', _('AFC online inquiries'), available ?
		_('Off by default. Queries the provisioned AFC service for this AP. Does not enable standard power.') :
		_('Install firmware with AFC query support to use this setting.'));
	flag.readonly = !available || section.map.readonly;
	flag.rmempty = false;
	flag.retain = true;
	flag.cfgvalue = () => available && uci.get('be14_afc', 'main', 'enabled') == '1' ? '1' : '0';
	flag.load = () => Promise.resolve(flag.cfgvalue());
	flag.write = async function(id, value) {
		if (!available || value === flag.cfgvalue()) return;
		if (value == '1') {
			const radio = await snapshot().catch(() => null);
			if (!radio || radio.afc_state == 'not_built' || !radio.afc || radio.afc.ready !== true)
				throw new Error(_('Check driver support and provision an enabled AFC profile for this AP first.'));
		}
		uci.set('be14_afc', 'main', 'enabled', value == '1' ? '1' : '0');
	};
	flag.remove = id => flag.write(id, '0');

	const row = section.taboption('afc', form.DummyValue, '_afc_radio', _('6 GHz power'));
	row.cfgvalue = () => '';
	row.parse = () => Promise.resolve();
	row.renderWidget = function() {
		const value = E('div', { 'role': 'status' });
		const button = E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-action' }, _('Read status'));
		const stamp = E('span', { 'class': 'cbi-value-description' });
		button.addEventListener('click', async function() {
			if (button.disabled) return;
			button.disabled = true;
			stamp.textContent = '';
			value.textContent = _('Reading radio status…');
			try {
				const radio = await snapshot();
				dom.content(value, afc_radio_view(radio));
				stamp.textContent = radioNet.getIfname() + ' · ' + new Date().toLocaleTimeString();
			}
			catch (e) {
				value.textContent = _('Unable to read 6 GHz status.');
			}
			finally { button.disabled = false; }
		});
		return E('div', { 'class': 'afc-radio' }, [
			value, E('div', { 'class': 'afc-radio-tools' }, [button, stamp])
		]);
	};
}

function add_mlo_policy(section, device, topology, state) {
	// These are chip settings. The interface section only hosts the controls.
	const shared = (key, title, choices, description) => {
		const field = section.taboption('mlo', form.ListValue, key, title, description);
		field.depends('mode', 'ap');
		const check = field.checkDepends;
		field.checkDepends = function(id) {
			return check.call(this, id) && mtkIsEhtMode(mtkRadioHtMode(this.map, device));
		};
		field.value('', _('Use profile setting'));
		choices.forEach(([value, label]) => field.value(value, label));
		field.retain = true;
		field.rmempty = true;
		field.load = () => topology.load(device).then(() => field.cfgvalue());
		field.cfgvalue = () => uci.get('wireless', device, key) || '';
		field.write = function(id, value) {
			const owner = topology.whnatOwners[device];
			if (!owner) throw new Error(_('Failed to load the wireless configuration'));
			for (const radio of Object.keys(topology.whnatOwners)) {
				if (topology.whnatOwners[radio] !== owner || uci.get('wireless', radio, 'type') !== 'mtwifi') continue;
				state.policy.push([radio, key, value]);
			}
		};
		field.remove = id => { if (field.cfgvalue()) field.write(id, ''); };
	};
	const toggles = [['1', _('Enabled')], ['0', _('Disabled')]];
	shared('eht_emlsr', _('EMLSR support'), toggles,
		_('These four settings apply to all radios on this chip. Apply them separately from group changes.'));
	shared('eht_eml_timeout', _('EML transition timeout (code)'), Array.from({ length: 11 }, (_, i) => [String(i), String(i)]));
	shared('eht_eml_omn', _('EML operating mode notification'), toggles);
	shared('eht_t2lm', _('TID-to-link negotiation'),
		[['0', _('Disabled')], ['1', _('Same links for all TIDs')], ['3', _('Per-TID link sets')]]);
}

function add_mlo_interface_option(section, section_id, radioNet, state) {
	var device = radioNet.getWifiDeviceName();
	var htmode = uci.get('wireless', device, 'htmode') || '';
	var groupId = uci.get('wireless', section_id, 'mldgroup');

	mlo_install_inline_styles();
	state.rows = {};
	state.can_create = radioNet.getMode() == 'ap' && uci.get('wireless', section_id, 'wds') != '1' && /^EHT/.test(htmode);
	var option = section.taboption('mlo', form.Flag, '_mlo_enabled', _('Enable MLO'), _('MLO is off by default. Choose radios to create a group; security and passwords are not changed.'));
	option.forcewrite = true;
	option.optional = false;
	option.rmempty = false;
	state.refreshRows = function() {
		var enabled = !!(state.checkbox && state.checkbox.checked);
		var editor_visible = enabled && (!state.group || state.editing);
		var visibility = {
			_mlo_legacy: mlo_legacy_members(state.status).length > 0,
			_mlo_members: editor_visible,
			_mlo_ssid: editor_visible,
			_mlo_password: editor_visible,
			_mlo_summary: editor_visible && !!(state.editor && state.editor.previewed),
			_mlo_actions: editor_visible,
			_mlo_status: enabled && !!state.group && !state.editing,
			_mlo_restore: !enabled && !!state.group
		};
		Object.keys(visibility).forEach(function(key) {
			if (state.rows[key])
				state.rows[key].style.display = visibility[key] ? '' : 'none';
		});
	};
	state.getEditor = function() {
		if (!state.editor)
			state.editor = mlo_render_group_editor(state, section_id, state.group);
		return state.editor;
	};
	state.refreshValidation = function() {
		var widget = option.getUIElement(section_id);
		if (widget)
			widget.triggerValidation();
	};
	option.enabled = '1';
	option.disabled = '0';
	option.default = '0';
	option.retain = true;
	option.depends('mode', 'ap');
	var checkDepends = option.checkDepends;
	option.checkDepends = function(id) {
		return !state.external && checkDepends.call(this, id);
	};
	option.load = function(id) {
		return mlo_rpc('/usr/sbin/mtwifi-mlo-status', 'status', {}).then(function(status) {
			mlo_session_status(state, status);
			state.status = status;
			state.group = mlo_group_for_section(status, id);
			// Explicit groups from other tools also lack a local snapshot.
			// Leave legacy mlo=1 flags under the existing cleanup workflow.
			state.external = !state.group && (+groupId > 0 || status.inventory.some(function(item) {
				return item.section === id && item.device === device && item.grouped && !item.legacy;
			}));
			return state.group ? '1' : '0';
		});
	};
	option.cfgvalue = function(id) {
		return state.group ? '1' : '0';
	};
	state.securityDirty = function() {
		return ['encryption', 'cipher', '_wpa_key', 'ieee80211w'].some(function(name) {
			var field = section.children.find(function(f) { return f.option == name; });
			if (!field || !field.isActive(section_id)) return false;
			var was = field.cfgvalue(section_id), now = field.formvalue(section_id);
			return now != null && String(now) != String(was == null ? field.default || '' : was);
		});
	};
	option.parse = async function(id) {
		if (state.external) return;
		if (this.isActive(id) && this.formvalue(id) == '1' && (!state.group || state.editing)) {
			if (!await state.getEditor().review()) throw new TypeError(_('MLO was not applied'));
		}
		return form.Flag.prototype.parse.call(this, id);
	};
	option.write = function(id, value) {
		mlo_stage_action(state, value);
	};
	option.remove = function() {};
	option.renderWidget = function(id, option_index, cfgvalue) {
		var widget = form.Flag.prototype.renderWidget.call(this, id, option_index, cfgvalue);
		var checkbox = widget.querySelector('input[type="checkbox"]');
		state.checkbox = checkbox;
		var caps = state.status && state.status.capabilities;
		var at_capacity = !state.group && caps && state.status.groups && state.status.groups.length >= caps.max_groups;
		checkbox.disabled = state.pending || (!state.can_create && !state.group) || !!at_capacity ||
			mlo_legacy_members(state.status).length > 0 || state.legacy_cleanup_staged;
		checkbox.addEventListener('change', state.refreshRows);
		var control = E('div', { 'class': 'mlo-inline-control' }, widget);
		setTimeout(state.refreshRows, 0);
		return control;
	};

	mlo_add_display_option(section, state, section_id, '_mlo_legacy', _('Legacy MLO settings'), function() {
		var note = E('p', { 'class': 'cbi-value-description' },
			_('Legacy MLO flags occupy these radios. Turn off the old group before choosing radios.'));
		var button = E('button', { 'type': 'button', 'class': 'cbi-button cbi-button-action',
			'disabled': mlo_normalize_list(state.status && state.status.groups).length > 0 || null },
			_('Stage legacy MLO removal'));
		button.addEventListener('click', function() {
			try {
				mlo_stage_legacy_removal(state);
				button.disabled = true;
				note.textContent = _('Save this interface, then choose Save & Apply. Reopen it to select MLO radios.');
			} catch (error) {
				note.textContent = _('Wireless settings changed. Reload this page before clearing legacy MLO flags.');
			}
		});
		return E('div', {}, [ note, button, E('p', { 'class': 'cbi-value-description' },
			_('Only legacy MLO flags are cleared. Wireless names, passwords and network bindings are preserved.')) ]);
	});
	mlo_add_display_option(section, state, section_id, '_mlo_members', _('Select radios'), function() { return state.getEditor().members; });
	mlo_add_display_option(section, state, section_id, '_mlo_ssid', _('Wireless name'), function() { return state.getEditor().ssid; });
	mlo_add_display_option(section, state, section_id, '_mlo_password', _('Password'), function() { return state.getEditor().password; });
	mlo_add_display_option(section, state, section_id, '_mlo_summary', _('Change summary'), function() { return state.getEditor().summary; });
	mlo_add_display_option(section, state, section_id, '_mlo_actions', _('Actions'), function() { return state.getEditor().actions; });
	mlo_add_display_option(section, state, section_id, '_mlo_status', _('MLO status'), function() {
		return state.group ? mlo_render_group_status(state, section_id) : E('span', {});
	});
	mlo_add_display_option(section, state, section_id, '_mlo_restore', _('Restore'), function() {
		return state.group ? mlo_render_restore_summary(state) : E('span', {});
	});
}

function mlo_show_save_error(error, members) {
	ui.showModal(_('MLO was not applied'), [
		E('p', {}, mlo_error_text(error && error.code)),
		mlo_security_help(error && error.code, members || []),
		E('div', { 'class': 'button-row' }, E('button', { 'class': 'btn cbi-button', 'click': ui.hideModal }, _('Close')))
	]);
}

function render_radio_badge(radioDev) {
	return E('span', { 'class': 'ifacebadge' }, [
		E('img', { 'src': L.resource('icons/wifi%s.svg').format(radioDev.isUp() ? '' : '_disabled') }),
		' ',
		radioDev.getName()
	]);
}

function render_signal_badge(signalPercent, signalValue, noiseValue, wrap, mode) {
	var icon, title, value;

	if (signalPercent < 0)
		icon = L.resource('icons/signal-none.svg');
	else if (signalPercent == 0)
		icon = L.resource('icons/signal-000-000.svg');
	else if (signalPercent < 25)
		icon = L.resource('icons/signal-000-025.svg');
	else if (signalPercent < 50)
		icon = L.resource('icons/signal-025-050.svg');
	else if (signalPercent < 75)
		icon = L.resource('icons/signal-050-075.svg');
	else
		icon = L.resource('icons/signal-075-100.svg');

	if (signalValue != null && signalValue != 0) {
		if (noiseValue != null && noiseValue != 0) {
			value = '%d/%d\xa0%s'.format(signalValue, noiseValue, _('dBm'));
			title = '%s: %d %s / %s: %d %s / %s %d'.format(
				_('Signal'), signalValue, _('dBm'),
				_('Noise'), noiseValue, _('dBm'),
				_('SNR'), signalValue - noiseValue);
		}
		else {
			value = '%d\xa0%s'.format(signalValue, _('dBm'));
			title = '%s: %d %s'.format(_('Signal'), signalValue, _('dBm'));
		}
	}
	else if (signalPercent > -1) {
		switch (mode) {
			case 'ap':
				title = _('No client associated');
				break;

			case 'sta':
			case 'adhoc':
			case 'mesh':
				title = _('Not associated');
				break;

			default:
				title = _('No RX signal');
		}

		if (noiseValue != null && noiseValue != 0) {
			value = '---/%d\x0a%s'.format(noiseValue, _('dBm'));
			title = '%s / %s: %d %s'.format(title, _('Noise'), noiseValue, _('dBm'));
		}
		else {
			value = '---\xa0%s'.format(_('dBm'));
		}
	}
	else {
		value = E('em', {}, E('small', {}, [ _('disabled') ]));
		title = _('Interface is disabled');
	}

	return E('div', {
		'class': wrap ? 'center' : 'ifacebadge',
		'title': title,
		'data-signal': signalValue,
		'data-noise': noiseValue
	}, [
		E('img', { 'src': icon }),
		E('span', {}, [
			wrap ? E('br') : ' ',
			value
		])
	]);
}

function render_network_badge(radioNet) {
	var hwtype = uci.get('wireless', radioNet.getWifiDeviceName(), 'type');

	if (hwtype == 'mtwifi')
		return render_signal_badge(
			radioNet.isUp() ? 100 : -1,
			radioNet.getTXPower(), null, false, radioNet.getMode());
	else
		return render_signal_badge(
			radioNet.isUp() ? radioNet.getSignalPercent() : -1,
			radioNet.getSignal(), radioNet.getNoise(), false, radioNet.getMode());
}
function mtkMldGroup(config) {
	var value = config.mldgroup;

	if (value != null && value !== '') {
		value = String(value);
		if (!/^\d+$/.test(value) || Number(value) > 16)
			return { valid: false };

		return { valid: true, value: Number(value) };
	}

	value = config.mlo;
	if (value == null || value === '')
		return { valid: true, value: 0 };

	if (value === true || value === 1 || value === '1')
		return { valid: true, value: 1 };

	if (value === false || value === 0 || value === '0')
		return { valid: true, value: 0 };

	return { valid: false };
}

function mtkMloSecurity(config) {
	var enc2dat = {
		none: ['OPEN', 'NONE'],
		sae: ['WPA3PSK', 'AES'], 'sae+ccmp': ['WPA3PSK', 'AES'],
		'sae+gcmp': ['WPA3PSK', 'GCMP128'], 'sae+ccmp256': ['WPA3PSK', 'CCMP256'],
		'sae+gcmp256': ['WPA3PSK', 'GCMP256'], 'sae-mixed+ccmp': ['WPA2PSKWPA3PSK', 'AES'],
		'sae-mixed': ['WPA2PSKWPA3PSK', 'AES'],
		'psk2+tkip+ccmp': ['WPA2PSK', 'TKIPAES'], 'psk2+tkip+aes': ['WPA2PSK', 'TKIPAES'],
		'psk2+tkip': ['WPA2PSK', 'TKIP'], 'psk2+ccmp': ['WPA2PSK', 'AES'],
		'psk2+aes': ['WPA2PSK', 'AES'], psk2: ['WPA2PSK', 'AES'],
		'psk+tkip+ccmp': ['WPAPSK', 'AES'], 'psk+tkip+aes': ['WPAPSK', 'AES'],
		'psk+tkip': ['WPAPSK', 'AES'], 'psk+ccmp': ['WPAPSK', 'AES'],
		'psk+aes': ['WPAPSK', 'AES'], psk: ['WPAPSK', 'AES'],
		'psk-mixed+tkip+ccmp': ['WPAPSKWPA2PSK', 'TKIPAES'],
		'psk-mixed+tkip+aes': ['WPAPSKWPA2PSK', 'TKIPAES'],
		'psk-mixed+tkip': ['WPAPSKWPA2PSK', 'TKIP'],
		'psk-mixed+ccmp': ['WPAPSKWPA2PSK', 'AES'],
		'psk-mixed+aes': ['WPAPSKWPA2PSK', 'AES'],
		'psk-mixed': ['WPAPSKWPA2PSK', 'AES'], owe: ['OWE', 'AES'], 'owe+ccmp': ['OWE', 'AES']
	}, enc = enc2dat[String(config.encryption || 'none')],
	    authmode = enc ? enc[0] : String(config.encryption || ''),
	    cipher = enc ? enc[1] : '',
	    pmf = authmode === 'OWE' || authmode === 'WPA3PSK' ? '2' :
		(authmode === 'WPA2PSKWPA3PSK' ? String(config.ieee80211w || '1') :
		(['WPA2PSK', 'WPAPSKWPA2PSK'].includes(authmode) ? String(config.ieee80211w || '0') : '0'));

	return JSON.stringify([
		String(config.ssid == null ? '' : config.ssid), authmode, cipher,
		authmode == 'OPEN' || authmode == 'OWE' ? '' : String(config.key || ''), pmf
	]);
}

function mtwifi_key_valid(encryption, key) {
	if (typeof key != 'string' || /[\x00-\x1f\x7f]/.test(key)) return false;
	var length = new TextEncoder().encode(key).length;
	return (length >= 8 && length <= 63) ||
		(/^psk(?:2|-mixed)?$/.test(encryption) && /^[0-9a-f]{64}$/i.test(key));
}

function mtwifi_scan_encryption(bss, band) {
	var enc = bss.encryption || {};
	var auth = L.toArray(enc.authentication).map(function(value) { return String(value).toLowerCase(); });
	var wpa = L.toArray(enc.wpa).map(Number);
	if (bss.mode == 'Ad-Hoc') return null;
	if (auth.includes('sae')) return 'sae';
	if (auth.includes('owe')) return 'owe';
	if (band == '6g') return null;
	if (auth.includes('psk')) return wpa.includes(2) ? 'psk2' : wpa.includes(1) ? 'psk' : null;
	return enc.enabled || wpa.length || L.toArray(enc.wep).length ? null : 'none';
}

function mtwifi_wifi_qr(encryption, ssid, key, hidden) {
	if (!ssid || new TextEncoder().encode(ssid).length > 32 || /[\x00-\x1f\x7f]/.test(ssid))
		throw new Error(_('Enter a valid network name.'));
	var password = /^(?:psk2?|psk-mixed|sae|sae-mixed)$/.test(encryption);
	if (password && !mtwifi_key_valid(encryption, key))
		throw new Error(_('Enter a valid wireless key.'));
	if (!password && encryption != 'none' && encryption != 'owe')
		throw new Error(_('This encryption cannot be shared by QR code.'));

	var escape = function(value) {
		return new TextEncoder().encode(value).reduce(function(out, byte) {
			return out + (byte >= 0x20 && byte <= 0x7e && byte != 0x3b && byte != 0x25
				? String.fromCharCode(byte) : '%' + byte.toString(16).toUpperCase().padStart(2, '0'));
		}, '');
	};
	return 'WIFI:' + (password ? 'T:WPA;' : '') +
		(encryption == 'sae' ? 'R:0;' : encryption == 'owe' ? 'R:3;' : '') +
		'S:' + escape(ssid) + ';' + (hidden ? 'H:true;' : '') +
		(password ? 'P:' + escape(key) + ';' : '') + ';';
}

function mtkMloDisabled(value) {
	return value === true || value === 1 || value === '1';
}

function mtkRadioHtMode(map, device) {
	var option = map.lookupOption('_freq', device, 'wireless');

	if (option && option[0] && option[0].isActive(device)) {
		var value = option[0].formvalue(device);
		if (Array.isArray(value) && value[0] != null)
			return value[0];
	}

	return mtwifi_configured_width(device);
}

function mtkIsEhtMode(value) {
	return /^EHT(?:20|40|80|80_80|160|240|320(?:-[12])?)$/.test(String(value || ''));
}

function validateMtkMloGroups(records, focusedDevice) {
	var groups = {}, affected = {}, fields = [
		'mode', 'disabled', 'device', 'ssid', 'encryption',
		'cipher', 'key', 'ieee80211w', 'ieee8021x', 'auth_server', 'auth_port',
		'auth_secret', 'acct_server', 'acct_port', 'acct_secret'
	];

	for (var i = 0; i < records.length; i++) {
		var record = records[i];
		if (record.deviceType !== 'mtwifi')
			continue;

		var old = record.original || {}, current = record.current || {},
		    device = record.device || current.device || old.device,
		    oldGroup = mtkMldGroup(old), group = mtkMldGroup(current), changed = false,
		    oldEht = mtkIsEhtMode(record.originalHtMode), eht = mtkIsEhtMode(record.currentHtMode);
		if (!focusedDevice)
			focusedDevice = device;

		if (record.originalRadioDisabled !== record.radioDisabled)
			changed = true;
		if (record.originalHtMode !== record.currentHtMode)
			changed = true;

		for (var j = 0; j < fields.length; j++) {
			if (String(old[fields[j]] == null ? '' : old[fields[j]]) !==
			    String(current[fields[j]] == null ? '' : current[fields[j]])) {
				changed = true;
				break;
			}
		}
		if (!changed && mtkMloSecurity(old) !== mtkMloSecurity(current))
			changed = true;
		var groupChanged = oldGroup.valid && group.valid
			? oldGroup.value !== group.value
			: (String(old.mldgroup == null ? '' : old.mldgroup) !== String(current.mldgroup == null ? '' : current.mldgroup) ||
			   String(old.mlo == null ? '' : old.mlo) !== String(current.mlo == null ? '' : current.mlo));
		if (groupChanged)
			changed = true;

		var candidateActive = device === focusedDevice && !record.radioDisabled &&
			current.mode === 'ap' && !mtkMloDisabled(current.disabled) && eht;

		if (!group.valid) {
			if (groupChanged || (candidateActive &&
			    ((current.mldgroup != null && current.mldgroup !== '') || current.mlo != null)))
				return _('MLO group must be between 0 and 16');
			continue;
		}

		if (changed && device === focusedDevice) {
			if (oldEht && oldGroup.valid && oldGroup.value > 0)
				affected[oldGroup.value] = true;
			if (eht && group.value > 0)
				affected[group.value] = true;
		}

		if (candidateActive && group.value > 0)
			affected[group.value] = true;

		if (record.radioDisabled || current.mode !== 'ap' || mtkMloDisabled(current.disabled) || !eht ||
		    !group.value)
			continue;

		var legacyBoolean = (old.mldgroup == null || old.mldgroup === '') &&
			mtkMloDisabled(old.mlo) && !changed && !groupChanged;
		(groups[group.value] || (groups[group.value] = [])).push({
			security: mtkMloSecurity(current), legacyBoolean: legacyBoolean
		});
	}

	for (var group in affected) {
		var members = groups[group];
		if (members && members.length > 1) {
			var legacyOnly = true;
			for (var k = 1; k < members.length; k++)
				if (members[k].security !== members[0].security) {
					for (var n = 0; n < members.length; n++)
						legacyOnly = legacyOnly && members[n].legacyBoolean;
					if (!legacyOnly)
						return _('MLO group %s requires matching SSID and security settings').format(group);
					break;
				}
		}
	}

	return null;
}

function validateMtkMloForm(map, currentSection, currentGroup) {
	var fields = [
		'mldgroup', 'mlo', 'mode', 'disabled', 'device', 'ssid', 'encryption',
		'cipher', 'key', 'ieee80211w', 'ieee8021x', 'auth_server', 'auth_port',
		'auth_secret', 'acct_server', 'acct_port', 'acct_secret'
	], records = [], sections = uci.sections('wireless', 'wifi-iface') || [],
	    focusedDevice;

	function formValue(option, section, fallback) {
		var formOption = option === 'key' ? '_wpa_key' : option,
		    found = map.lookupOption(formOption, section, 'wireless');
		if (found && found[0] && found[0].isActive(section)) {
			var value = found[0].formvalue(section);
			if (value !== null && value !== undefined)
				return value;
		}
		return fallback;
	}
	focusedDevice = formValue('device', currentSection,
		uci.get('wireless', currentSection, 'device'));

	for (var i = 0; i < sections.length; i++) {
		var section = sections[i], id = section['.name'] || section.name,
		    original = {}, current = {};

		if (!id)
			continue;
		var originalDevice = uci.get('wireless', id, 'device'),
		    device = id === currentSection ? formValue('device', id, originalDevice) : originalDevice;
		if (id === currentSection)
			focusedDevice = device;
		var useFormValues = device === focusedDevice;

		for (var j = 0; j < fields.length; j++) {
			var name = fields[j];
			original[name] = uci.get('wireless', id, name);
			if (id === currentSection && name === 'mldgroup') {
				var oldGroup = mtkMldGroup(original);
				current[name] = oldGroup.valid && Number(currentGroup) === oldGroup.value
					? original[name] : currentGroup;
			}
			else {
				current[name] = useFormValues ? formValue(name, id, original[name]) : original[name];
			}
		}

		records.push({
			sectionId: id,
			device: device,
			original: original,
			current: current,
			deviceType: device ? uci.get('wireless', device, 'type') : null,
			originalHtMode: device ? mtwifi_configured_width(device) : null,
			currentHtMode: device ? (device === focusedDevice ? mtkRadioHtMode(map, device) : mtwifi_configured_width(device)) : null,
			originalRadioDisabled: device ? mtkMloDisabled(uci.get('wireless', device, 'disabled')) : false,
			radioDisabled: device ? mtkMloDisabled(device === focusedDevice ? formValue('disabled', device, uci.get('wireless', device, 'disabled')) : uci.get('wireless', device, 'disabled')) : false
		});
	}

	return validateMtkMloGroups(records, focusedDevice);
}

function render_radio_status(radioDev, wifiNets) {
	var name = radioDev.getI18n().replace(/ Wireless Controller .+$/, ''),
	    node = E('div', [ E('big', {}, E('strong', {}, name)), E('div') ]),
	    channel, frequency, bitrate;

	for (var i = 0; i < wifiNets.length; i++) {
		channel   = channel   || wifiNets[i].getChannel();
		frequency = frequency || wifiNets[i].getFrequency();
		bitrate   = bitrate   || wifiNets[i].getBitRate();
	}

	if (radioDev.isUp())
		L.itemlist(node.lastElementChild, [
			_('Channel'), '%s (%s %s)'.format(channel || '?', frequency || '?', _('GHz')),
			_('Bitrate'), '%s %s'.format(bitrate || '?', _('Mbit/s'))
		], ' | ');
	else
		node.lastElementChild.appendChild(E('em', _('Device is not active')));

	return node;
}

function render_network_status(radioNet) {
	var mode = radioNet.getActiveMode(),
	    bssid = radioNet.getActiveBSSID(),
	    channel = radioNet.getChannel(),
	    disabled = (radioNet.get('disabled') == '1' || uci.get('wireless', radioNet.getWifiDeviceName(), 'disabled') == '1'),
	    is_assoc = (bssid && bssid != '00:00:00:00:00:00' && channel && mode != 'Unknown' && !disabled),
	    is_mesh = (radioNet.getMode() == 'mesh'),
	    changecount = count_changes(radioNet.getName()),
	    status_text = null;

	if (changecount)
		status_text = E('a', {
			href: '#',
			click: L.bind(ui.changes.displayChanges, ui.changes)
		}, _('Interface has %d pending changes').format(changecount));
	else if (!is_assoc)
		status_text = E('em', disabled ? _('Wireless is disabled') : _('Wireless is not associated'));

	return L.itemlist(E('div'), [
		is_mesh ? _('Mesh ID') : _('SSID'), is_mesh ? (radioNet.getMeshID() || '?') : stationHints.ssid(radioNet, radioNet.getSSID() || '?'),
		_('Mode'),       mode,
		_('BSSID'),      (!changecount && is_assoc) ? bssid : null,
		_('Encryption'), (!changecount && is_assoc) ? radioNet.getActiveEncryption() || _('None') : null,
		null,            status_text
	], [ ' | ', E('br') ]);
}

function render_modal_status(node, radioNet) {
	var mode = radioNet.getActiveMode(),
	    noise = radioNet.getNoise(),
	    bssid = radioNet.getActiveBSSID(),
	    channel = radioNet.getChannel(),
	    disabled = (radioNet.get('disabled') == '1'),
	    is_assoc = (bssid && bssid != '00:00:00:00:00:00' && channel && mode != 'Unknown' && !disabled),
	    hwtype = uci.get('wireless', radioNet.getWifiDeviceName(), 'type');

	if (node == null)
		node = E('span', { 'class': 'ifacebadge large', 'data-network': radioNet.getName() }, [ E('small'), E('span') ]);

	if (hwtype == 'mtwifi') {
		noise = null;
		dom.content(node.firstElementChild, render_signal_badge(
			disabled ? -1 : 100,
			radioNet.getTXPower(), noise, true, radioNet.getMode()));
	} else {
		dom.content(node.firstElementChild, render_signal_badge(
			disabled ? -1 : radioNet.getSignalPercent(),
			radioNet.getSignal(), noise, true, radioNet.getMode()));
	}

	L.itemlist(node.lastElementChild, [
		_('Mode'),       mode,
		_('SSID'),       radioNet.getSSID() || '?',
		_('BSSID'),      is_assoc ? bssid : null,
		_('Encryption'), is_assoc ? radioNet.getActiveEncryption() || _('None') : null,
		_('Channel'),    is_assoc ? '%d (%.3f %s)'.format(radioNet.getChannel(), radioNet.getFrequency() || 0, _('GHz')) : null,
		_('Tx-Power'),   is_assoc ? '%d %s'.format(radioNet.getTXPower(), _('dBm')) : null,
		_('Signal'),     (is_assoc && (hwtype != 'mtwifi')) ? '%d %s'.format(radioNet.getSignal(), _('dBm')) : null,
		_('Noise'),      (is_assoc && noise != null) ? '%d %s'.format(noise, _('dBm')) : null,
		_('Bitrate'),    is_assoc ? '%.1f %s'.format(radioNet.getBitRate() || 0, _('Mbit/s')) : null,
		_('Country'),    is_assoc ? radioNet.getCountryCode() : null
	], [ ' | ', E('br'), E('br'), E('br'), E('br'), E('br'), ' | ', E('br'), ' | ' ]);

	if (!is_assoc)
		dom.append(node.lastElementChild, E('em', disabled ? _('Wireless is disabled') : _('Wireless is not associated')));

	return node;
}

function getWifiRateMHz(rate) {
	if (!rate || rate.mhz == null)
		return null;

	if (rate.mhz_hi && rate.mhz < 256)
		return ((rate.mhz_hi << 8) + rate.mhz);

	return rate.mhz;
}
function format_wifirate(rate) {
	if (!rate || rate.rate == null || rate.rate <= 0)
		return '-';

	let s = `${rate.rate / 1000}\xa0${_('Mbit/s')}`;
	const rateMhz = getWifiRateMHz(rate);

	if (rateMhz != null)
		s += `, ${rateMhz}\xa0${_('MHz')}`;

	if (rate?.ht || rate?.vht) s += [
		rate?.vht && rate?.mcs != null && `, VHT-MCS\xa0${rate?.mcs}`,
		rate?.nss != null && `, VHT-NSS\xa0${rate?.nss}`,
		rate?.ht && rate?.mcs != null && `, MCS\xa0${rate?.mcs}`,
		rate?.short_gi && ', ' + _('Short GI').replace(/ /g, '\xa0')
	].filter(Boolean).join('');

	if (rate?.he) s += [
		`, HE-MCS\xa0${rate?.mcs}`,
		rate?.nss    && `, HE-NSS\xa0${rate?.nss}`,
		rate?.he_gi  && `, HE-GI\xa0${rate?.he_gi}`,
		rate?.he_dcm && `, HE-DCM\xa0${rate?.he_dcm}`
	].filter(Boolean).join('');

	if (rate?.eht) s += [
		rate?.mcs != null && `, EHT-MCS\xa0${rate?.mcs}`,
		rate?.nss != null && `, EHT-NSS\xa0${rate?.nss}`,
		rate?.eht_gi != null && `, EHT-GI\xa0${rate?.eht_gi}`,
		rate?.eht_dcm != null && `, EHT-DCM\xa0${rate?.eht_dcm}`
	].filter(Boolean).join('');

	return s;
}

function radio_restart(id, ev) {
	var row = document.querySelector('.cbi-section-table-row[data-sid="%s"]'.format(id)),
	    dsc = row.querySelector('[data-name="_stat"] > div'),
	    btn = row.querySelector('.cbi-section-actions button');

	btn.blur();
	btn.classList.add('spinning');
	btn.disabled = true;

	dsc.setAttribute('restart', '');
	dom.content(dsc, E('em', _('Device is restarting…')));
}

function network_updown(id, map, ev) {
	var radio = uci.get('wireless', id, 'device'),
	    disabled = (uci.get('wireless', id, 'disabled') == '1') ||
	               (uci.get('wireless', radio, 'disabled') == '1');

	if (disabled) {
		uci.unset('wireless', id, 'disabled');
		uci.unset('wireless', radio, 'disabled');
	}
	else {
		uci.set('wireless', id, 'disabled', '1');

		var all_networks_disabled = true,
		    wifi_ifaces = uci.sections('wireless', 'wifi-iface');

		for (var i = 0; i < wifi_ifaces.length; i++) {
			if (wifi_ifaces[i].device == radio && wifi_ifaces[i].disabled != '1') {
				all_networks_disabled = false;
				break;
			}
		}

		if (all_networks_disabled)
			uci.set('wireless', radio, 'disabled', '1');
	}

	return map.save().then(function() {
		ui.changes.apply()
	});
}

function next_free_sid(offset) {
	var sid = 'wifinet' + offset;

	while (uci.get('wireless', sid))
		sid = 'wifinet' + (++offset);

	return sid;
}

function add_dependency_permutations(o, deps) {
	var res = null;

	for (var key in deps) {
		if (!deps.hasOwnProperty(key) || !Array.isArray(deps[key]))
			continue;

		var list = deps[key],
		    tmp = [];

		for (var j = 0; j < list.length; j++) {
			for (var k = 0; k < (res ? res.length : 1); k++) {
				var item = (res ? Object.assign({}, res[k]) : {});
				item[key] = list[j];
				tmp.push(item);
			}
		}

		res = tmp;
	}

	for (var i = 0; i < (res ? res.length : 0); i++)
		o.depends(res[i]);
}

function add_dep_vht_feature(o) {
	o.depends({'_freq': 'VHT20', '!contains': true});
	o.depends({'_freq': 'VHT40', '!contains': true});
	o.depends({'_freq': 'VHT80', '!contains': true});
	o.depends({'_freq': 'VHT160', '!contains': true});
}

function add_dep_he_feature(o) {
	o.depends({'_freq': 'HE20', '!contains': true});
	o.depends({'_freq': 'HE40', '!contains': true});
	o.depends({'_freq': 'HE80', '!contains': true});
	o.depends({'_freq': 'HE80_80', '!contains': true});
	o.depends({'_freq': 'HE160', '!contains': true});
}

function getMtkFallbackWifiHwModes(band) {
	var modes = {};

	switch (band) {
	case '2g':
		modes.b = true;
		modes.g = true;
		modes.n = true;
		modes.ax = true;
		modes.be = true;
		break;

	case '5g':
		modes.a = true;
		modes.n = true;
		modes.ac = true;
		modes.ax = true;
		modes.be = true;
		break;

	case '6g':
		modes.ax = true;
		modes.be = true;
		break;
	}

	return modes;
}

function getMtkFallbackWifiHtModes(band) {
	var modes = {};
	var add = function() {
		for (var i = 0; i < arguments.length; i++)
			modes[arguments[i]] = true;
	};

	switch (band) {
	case '2g':
		add('HT20', 'HT40', 'HE20', 'HE40', 'EHT20', 'EHT40');
		break;

	case '5g':
		add(
			'HT20', 'HT40',
			'VHT20', 'VHT40', 'VHT80', 'VHT80_80', 'VHT160',
			'HE20', 'HE40', 'HE80', 'HE80_80', 'HE160',
			'EHT20', 'EHT40', 'EHT80', 'EHT160'
		);
		break;

	case '6g':
		add(
			'HE20', 'HE40', 'HE80', 'HE80_80', 'HE160',
			'EHT20', 'EHT40', 'EHT80', 'EHT160', 'EHT320'
		);
		break;
	}

	return modes;
}

function add_dep_be_feature(o) {
	o.depends({'_freq': 'EHT20', '!contains': true});
	o.depends({'_freq': 'EHT40', '!contains': true});
	o.depends({'_freq': 'EHT80', '!contains': true});
	o.depends({'_freq': 'EHT160', '!contains': true});
	o.depends({'_freq': 'EHT240', '!contains': true});
	o.depends({'_freq': 'EHT320', '!contains': true});
	o.depends({'_freq': 'EHT320-1', '!contains': true});
	o.depends({'_freq': 'EHT320-2', '!contains': true});
}

function add_dep_eht_ap_feature(o) {
	o.depends('mode', 'ap');
	var checkDepends = o.checkDepends;
	o.checkDepends = function(section_id) {
		if (!checkDepends.call(this, section_id))
			return false;

		var device = uci.get('wireless', section_id, 'device'),
			freq = device && this.map.lookupOption('_freq', device, 'wireless'),
			value = freq && freq[0].formvalue(freq[1]);

		return Array.isArray(value) && /^EHT/.test(String(value[0] || ''));
	};
}

function add_dep_eht_radio_feature(o) {
	[ 'EHT20', 'EHT40', 'EHT80', 'EHT160', 'EHT240', 'EHT320', 'EHT320-1', 'EHT320-2' ].forEach(function(mode) {
		o.depends({ '_freq': mode, '!contains': true });
	});
}

function mtwifi_center80(band, channel) {
	if (!/^[1-9][0-9]*$/.test(String(channel || ''))) return null;
	channel = +channel;
	if (band == '6g' && channel <= 221 && channel % 4 == 1)
		return 7 + 16 * Math.floor((channel - 1) / 16);
	if (band == '5g') {
		var centers = [42, 58, 106, 122, 138, 155, 171];
		for (var i = 0; i < centers.length; i++)
			if (channel >= centers[i] - 6 && channel <= centers[i] + 6 && (channel - centers[i] + 6) % 4 == 0)
				return centers[i];
	}
	return null;
}

function mtwifi_segment_available(channels, band, channel) {
	var center = mtwifi_center80(band, channel);
	return center != null && mtwifi_channel_block(channels && channels[band], center - 6, 4);
}

function mtwifi_channel_block(values, first, count) {
	if (!values) return true;
	for (var part = first; part < first + count * 4; part += 4) {
		var available = false;
		for (var i = 0; i < values.length; i += 3)
			if (+values[i] == part && (values[i+2] === true || values[i+2]?.available === true))
				available = true;
		if (!available) return false;
	}
	return true;
}

function validate_mtwifi_frequency(section_id, value, channels) {
	if (uci.get('wireless', section_id, 'type') != 'mtwifi')
		return true;
	if (!Array.isArray(value) || !value[0] || ['2g', '5g', '6g'].indexOf(value[1]) < 0 ||
	    !(value[2] == 'auto' || /^[1-9][0-9]*$/.test(String(value[2] || ''))))
		return _('Wireless band or channel information is unavailable. Refresh before saving.');
	if (value[0] == 'EHT240')
		return value[1] == '6g' && mtwifi_320_layout(value[2], channels?.['6g'])
			? true : _('Select a fixed 6 GHz primary channel within a permitted 320 MHz block.');
	var band = value[1], mode = String(value[0]).match(/^(HT|VHT|HE|EHT)(20|40|80_80|80|160|320)([+-]|-[12])?$/);
	var split = mode && mode[2] == '80_80';
	var valid = value[0] == 'NOHT' ? band != '6g' : mode &&
		!(split && (['VHT', 'HE'].indexOf(mode[1]) < 0 || band == '2g' || mode[3])) &&
		!(mode[1] == 'VHT' && band != '5g') && !(mode[1] == 'HT' && +mode[2] > 40) &&
		!(band == '2g' && +mode[2] > 40) && !(band != '6g' && +mode[2] > 160) &&
		!(band == '6g' && ['HE', 'EHT'].indexOf(mode[1]) < 0) &&
		!(+mode[2] == 320 && mode[1] != 'EHT') &&
		(!mode[3] || (+mode[2] == 40 && ['+', '-'].indexOf(mode[3]) >= 0) ||
		 (mode[1] == 'EHT' && +mode[2] == 320 && /^-[12]$/.test(mode[3])));
	if (!valid || (value[2] != 'auto' && +value[2] > (band == '2g' ? 14 : band == '5g' ? 196 : 233)))
		return _('Invalid wireless band, mode or bandwidth.');
	if (split) {
		var first = mtwifi_center80(band, value[2]), second = mtwifi_center80(band, value[3]);
		if (first == null || second == null || Math.abs(first - second) <= 16 ||
		    !mtwifi_segment_available(channels, band, value[2]) || !mtwifi_segment_available(channels, band, value[3]))
			return _('Select two permitted, non-adjacent 80 MHz channel segments.');
	}
	return true;
}

function mtwifi_radio_info(section_id) {
	return fs.exec('/sbin/l1util', [ 'radio', section_id ]).then(function(result) {
		return result.code == 0 ? JSON.parse(result.stdout) : {};
	}).catch(function() { return {}; });
}

function mtwifi_320_primary(channel, layout, channels) {
	for (var i = 0; i < 6; i++) {
		var first = 1 + i * 32;
		if ((!layout || layout == i % 2 + 1) && channel >= first &&
		    channel <= first + 60 && (channel - first) % 4 == 0 &&
		    mtwifi_channel_block(channels, first, 16))
			return true;
	}
	return false;
}

// The over-the-air channel stays EHT320. Resolve the overlapping layouts
// deterministically and require every subchannel, including the punctured edge.
function mtwifi_320_layout(channel, channels) {
	if (!channels || !+channel) return 0;
	return mtwifi_320_primary(+channel, 1, channels) ? 1 :
		mtwifi_320_primary(+channel, 2, channels) ? 2 : 0;
}

function mtwifi_configured_width(section_id) {
	var width = uci.get('wireless', section_id, 'htmode');
	if (uci.get('wireless', section_id, 'type') == 'mtwifi' && /^EHT320-[12]$/.test(width))
		return uci.get('wireless', section_id, 'eht240') == '1' ? 'EHT240' : 'EHT320';
	return width;
}

// Present a single width, but keep the stored layout on overlapping blocks.
// ACS can select either layout unless the existing ACS configuration pins one.
function mtwifi_320_mode(section_id, channel, channels, punctured) {
	var mode = uci.get('wireless', section_id, 'htmode');
	var previous = uci.get('wireless', section_id, 'channel');
	if (/^EHT320-[12]$/.test(mode) && (channel == 'auto'
	    ? previous == 'auto' || previous == '0'
	    : mtwifi_320_primary(+channel, +mode.slice(7), channels)))
		return mode;
	if (channel == 'auto' || (!punctured && mode == 'EHT320' && channel == previous))
		return 'EHT320';
	return 'EHT320-' + mtwifi_320_layout(channel, channels);
}

var CBIWifiFrequencyValue = form.Value.extend({
	callFrequencyList: rpc.declare({
		object: 'iwinfo',
		method: 'freqlist',
		params: [ 'device' ],
		expect: { results: [] }
	}),

	load: function(section_id) {
		this.mtwifi = uci.get('wireless', section_id, 'type') == 'mtwifi';
		return Promise.all([
			network.getWifiDevice(section_id),
			this.callFrequencyList(section_id).catch(function() { return []; }),
			this.radio || (this.mtwifi ? mtwifi_radio_info(section_id) : null)
		]).then(L.bind(function(data) {
			this.radio = data[2];
			this.sectionId = section_id;
			this.country = uci.get('wireless', section_id, 'country') || '';
			this.channels = {
				'2g': [ 'auto', 'auto', true ],
				'5g': [ 'auto', 'auto', true ],
				'6g': [ 'auto', 'auto', true ],
				'60g': []
			};

			for (var i = 0; i < data[1].length; i++) {
				var band;

				if (data[1][i].mhz >= 2412 && data[1][i].mhz <= 2484)
					band = '2g';
				else if (data[1][i].mhz >= 5160 && data[1][i].mhz <= 5885)
					band = '5g';
				else if (data[1][i].mhz >= 5925 && data[1][i].mhz <= 7125)
					band = '6g';
				else if (data[1][i].mhz >= 58320 && data[1][i].mhz <= 69120)
					band = '60g';
				else
					continue;

				this.channels[band].push(
					data[1][i].channel,
					'%d (%d Mhz)'.format(data[1][i].channel, data[1][i].mhz),
					!data[1][i].restricted
				);
			}

			var boundBand = this.radio && this.radio.band;
			if (boundBand) {
				this.liveChannels = this.channels[boundBand];
				this.updateMtkChannels();
			}
			var hasBand = {};
			Object.keys(this.channels).forEach(function(band) {
				hasBand[band] = boundBand ? band == boundBand : this.mtwifi ? this.channels[band].some(function(value, index) {
					return index % 3 == 0 && value != 'auto';
				}) : this.channels[band].length > (band == '60g' ? 0 : 3);
			}, this);

			var hwmodelist = L.toArray(data[0] ? data[0].getHWModes() : null)
				.reduce(function(o, v) { o[v] = true; return o }, {});

			var htmodelist = L.toArray(data[0] ? data[0].getHTModes() : null)
				.reduce(function(o, v) { o[v] = true; return o }, {});

			var deviceBand = boundBand || uci.get('wireless', section_id, 'band') ||
				(hasBand['6g'] ? '6g' :
					hasBand['5g'] ? '5g' :
					hasBand['2g'] ? '2g' :
					this.channels['60g'].length > 0 ? '60g' : null) ||
				/* EHT320 is exclusive to 6 GHz; derive band from htmode when
				 * UCI band option is absent and the channel list is empty
				 * (radio disabled / iwinfo not probed yet). */
				(/^EHT320(?:-[12])?$/.test(uci.get('wireless', section_id, 'htmode')) ? '6g' : null);

			if (uci.get('wireless', section_id, 'type') == 'mtwifi' && deviceBand) {
				Object.assign(hwmodelist, getMtkFallbackWifiHwModes(deviceBand));
				Object.assign(htmodelist, getMtkFallbackWifiHtModes(deviceBand));
			}

			this.modes = [
				'', 'Legacy', (hwmodelist.a || hwmodelist.b || hwmodelist.g) && (!this.mtwifi || hasBand['2g'] || hasBand['5g']),
				'n', 'N', hwmodelist.n && (!this.mtwifi || hasBand['2g'] || hasBand['5g']),
				'ac', 'AC', hwmodelist.ac && (!this.mtwifi || hasBand['5g']),
				'ax', 'AX', hwmodelist.ax,
				'be', 'BE', hwmodelist.be
			];

			this.htmodes = {
				'': [ '', '-', true ],
				'n': [
					'HT40', '40 MHz', htmodelist.HT40,
					'HT20', '20 MHz', htmodelist.HT20
				],
				'ac': [
					'VHT160', '160 MHz', htmodelist.VHT160,
					'VHT80', '80 MHz', htmodelist.VHT80,
					'VHT80_80', '80+80 MHz', htmodelist.VHT80_80,
					'VHT40', '40 MHz', htmodelist.VHT40,
					'VHT20', '20 MHz', htmodelist.VHT20
				],
				'ax': [
					'HE160', '160 MHz', htmodelist.HE160,
					'HE80', '80 MHz', htmodelist.HE80,
					'HE80_80', '80+80 MHz', htmodelist.HE80_80,
					'HE40', '40 MHz', htmodelist.HE40,
					'HE20', '20 MHz', htmodelist.HE20
				],
				'be': [
					'EHT320', '320 MHz', htmodelist.EHT320,
					'EHT240', '240 MHz', this.mtwifi && this.radio?.pp240 && htmodelist.EHT320,
					'EHT160', '160 MHz', htmodelist.EHT160,
					'EHT80', '80 MHz',  htmodelist.EHT80,
					'EHT40', '40 MHz',  htmodelist.EHT40,
					'EHT20', '20 MHz',  htmodelist.EHT20
				]
			};

			var configured = String(uci.get('wireless', section_id, 'htmode') || '').match(/^(HT|VHT|HE|EHT)40[+-]$/);
			if (this.mtwifi && configured && htmodelist[configured[1] + '40']) {
				var key = { HT: 'n', VHT: 'ac', HE: 'ax', EHT: 'be' }[configured[1]];
				this.htmodes[key].push(configured[0], '40 MHz (' + configured[0].slice(-1) + ')', true);
			}

			this.bands = {
				'': [
					'2g', '2.4 GHz', hasBand['2g'],
					'5g', '5 GHz', hasBand['5g'],
					'60g', '60 GHz', this.channels['60g'].length > 0
				],
				'n': [
					'2g', '2.4 GHz', hasBand['2g'],
					'5g', '5 GHz', hasBand['5g']
				],
				'ac': [
					'5g', '5 GHz', hasBand['5g']
				],
				'ax': [
					'2g', '2.4 GHz', hasBand['2g'],
					'5g', '5 GHz', hasBand['5g'],
					'6g', '6 GHz', hasBand['6g']
				],
				'be': [
					'2g', '2.4 GHz', hasBand['2g'],
					'5g', '5 GHz', hasBand['5g'],
					'6g', '6 GHz', hasBand['6g']
				]
			};
		}, this));
	},

	setValues: function(sel, vals) {
		if (sel.vals)
			sel.vals.selected = sel.selectedIndex;

		while (sel.options[0])
			sel.remove(0);

		for (var i = 0; vals && i < vals.length; i += 3)
			if (vals[i+2])
				sel.add(E('option', { value: vals[i+0] }, [ vals[i+1] ]));

		if (vals && !isNaN(vals.selected))
			sel.selectedIndex = vals.selected;

		sel.parentNode.style.display = (sel.options.length <= 1) ? 'none' : '';
		sel.vals = vals;
	},

	updateMtkChannels: function() {
		var radio = this.radio, band = radio && radio.band;
		if (!band) return;

		var region = this.country ? radio.countries?.[this.country] : radio.region;
		var list = radio.channels?.[region] || [];
		if (this.liveChannels && this.liveChannels.length > 3 &&
		    (!this.country || this.country == radio.country)) {
			this.channels[band] = this.liveChannels.filter(function(_, i, values) {
				var ch = values[i - i % 3];
				return ch == 'auto' || !list.length || list.indexOf(+ch) >= 0;
			});
			return;
		}
		var channels = [ 'auto', 'auto', true ];
		list.forEach(function(ch) {
			var mhz = band == '2g' ? (ch == 14 ? 2484 : 2407 + ch * 5) :
				(band == '5g' ? 5000 : 5950) + ch * 5;
			channels.push(ch, '%d (%d MHz)'.format(ch, mhz), true);
		});
		/* Retain a configured value if the profile lacks an offline table. */
		if (!list.length) {
			var channel = uci.get('wireless', this.sectionId, 'channel');
			if (/^[1-9][0-9]*$/.test(String(channel || '')))
				channels.push(+channel, channel, true);
		}
		this.channels[band] = channels;
	},

	changeMtkCountry: function(country) {
		this.country = country;
		this.updateMtkChannels();
		var node = this.map.findElement('data-field', this.cbid(this.sectionId));
		if (node && this.radio?.pp240) {
			var width = node.querySelector('.htmode');
			var was240 = width.value == 'EHT240';
			this.toggleWifiHTMode(node);
			if (was240 && width.value != 'EHT240') width.value = '';
		}
		if (node) this.toggleWifiChannel(node);
	},

	canPuncture: function() {
		if (this.radio?.band != '6g' || this.radio.pp240 !== true) return false;
		var country = this.country || this.radio.country || '';
		var vifs = uci.sections('wireless', 'wifi-iface').filter(function(vif) {
			return vif.device == this.sectionId && !mtkMloDisabled(vif.disabled);
		}, this);
		return vifs.some(function(vif) { return vif.mode == 'ap'; }) &&
			!vifs.some(function(vif) { return vif.mode == 'sta'; }) &&
			!String(this.radio.pp_blacklist || '').toUpperCase().split(';').includes(country.toUpperCase()) &&
			this.channels['6g']?.some(function(ch, i, channels) {
				return i % 3 == 0 && mtwifi_320_layout(ch, channels);
			});
	},

	toggleWifiMode: function(elem) {
		if (this.mtwifi) return this.toggleWifiBand(elem);
		this.toggleWifiHTMode(elem);
		this.toggleWifiBand(elem);
	},

	toggleWifiHTMode: function(elem) {
		var mode = elem.querySelector('.mode');
		var bwdt = elem.querySelector('.htmode');

		var values = this.htmodes[mode.value], previous = bwdt.value;
		if (this.mtwifi) {
			var band = elem.querySelector('.band').value, filtered = [];
			var maximum = band == '2g' ? 40 : band == '5g' ? 160 : band == '6g' ? 320 : 0;
			for (var i = 0; values && i < values.length; i += 3) {
				var width = +(String(values[i]).match(/[0-9]+/) || [20])[0];
				if (width == 240 && !this.canPuncture()) continue;
				if (width <= maximum && (width != 320 || (band == '6g' && mode.value == 'be')))
					filtered.push(values[i], values[i+1], values[i+2]);
			}
			values = filtered;
		}
		this.setValues(bwdt, values);
		if (this.mtwifi && bwdt.options && Array.prototype.some.call(bwdt.options, function(option) { return option.value == previous; }))
			bwdt.value = previous;
	},

	toggleWifiBand: function(elem) {
		var mode = elem.querySelector('.mode');
		var band = elem.querySelector('.band');

		this.setValues(band, this.bands[mode.value]);
		if (this.radio?.band) band.parentNode.style.display = '';
		if (this.mtwifi) this.toggleWifiHTMode(elem);
		this.toggleWifiChannel(elem);

		this.map.checkDepends();
	},
	onWifiChannelChange: function(elem) {
		this.toggleWifiSecondary(elem);
		if (this.checkWifiChannelRestriction) this.checkWifiChannelRestriction(elem);
		this.map.checkDepends();
	},

	toggleWifiSecondary: function(elem) {
		var secondary = elem.querySelector('.channel2');
		var split = this.mtwifi && /^(VHT|HE)80_80$/.test(elem.querySelector('.htmode').value);
		var previous = secondary.value, band = elem.querySelector('.band').value;
		var first = mtwifi_center80(band, elem.querySelector('.channel').value);
		var values = ['', _('Select secondary channel'), true];
		var channels = this.channels[band] || [];
		if (split && first != null) {
			for (var i = 0; i < channels.length; i += 3) {
				var center = mtwifi_center80(band, channels[i]);
				if (center != null && Math.abs(first - center) > 16 && mtwifi_segment_available(this.channels, band, channels[i]))
					values.push(channels[i], channels[i+1], channels[i+2]);
			}
		}
		this.setValues(secondary, values);
		secondary.value = previous;
		secondary.parentNode.style.display = split ? '' : 'none';
	},

	toggleWifiChannel: function(elem) {
		var band = elem.querySelector('.band');
		var chan = elem.querySelector('.channel');

		var values = this.channels[band.value], previous = chan.value;
		var width = elem.querySelector('.htmode').value;
		var split = this.mtwifi && /^(VHT|HE)80_80$/.test(width);
		var eht320 = this.mtwifi && /^EHT320(?:-[12])?$/.test(width);
		var eht240 = this.mtwifi && width == 'EHT240';
		if (split || eht320 || eht240) {
			var filtered = [];
			for (var i = 0; values && i < values.length; i += 3)
				if (split ? mtwifi_segment_available(this.channels, band.value, values[i]) :
				    eht240 ? mtwifi_320_layout(values[i], values) :
				    values[i] == 'auto' || mtwifi_320_primary(+values[i], +width.slice(7), values))
					filtered.push(values[i], values[i+1], values[i+2]);
			values = filtered;
		}
		this.setValues(chan, values);
		if (this.mtwifi && previous) chan.value = previous;
		this.toggleWifiSecondary(elem);
		this.map.checkDepends();
	},

	setInitialValues: function(section_id, elem) {
		var mode = elem.querySelector('.mode'),
		    band = elem.querySelector('.band'),
		    chan = elem.querySelector('.channel'),
		    bwdt = elem.querySelector('.htmode'),
		    htval = mtwifi_configured_width(section_id),
		    hwval = uci.get('wireless', section_id, 'hwmode'),
		    chval = uci.get('wireless', section_id, 'channel'),
		    bandval = (this.radio && this.radio.band) || uci.get('wireless', section_id, 'band');

		if (this.radio?.band && (!htval || (bandval == '6g' && htval == 'NOHT')))
			htval = { '2g': 'EHT40', '5g': 'EHT160', '6g': 'EHT160' }[bandval];

		this.setValues(mode, this.modes);

		if (/EHT20|EHT40|EHT80|EHT80_80|EHT160|EHT240|EHT320/.test(htval))
			mode.value = 'be';
		else if (/HE20|HE40|HE80|HE80_80|HE160/.test(htval))
			mode.value = 'ax';
		else if (/VHT20|VHT40|VHT80|VHT80_80|VHT160/.test(htval))
			mode.value = 'ac';
		else if (/HT20|HT40/.test(htval))
			mode.value = 'n';
		else
			mode.value = '';

		this.toggleWifiMode(elem);

		if (hwval != null && !(this.mtwifi && bandval)) {
			this.useBandOption = false;

			band.value = /a/.test(hwval) ? '5g': '2g';
		}
		else {
			this.useBandOption = true;

			band.value = bandval;
		}

		this.toggleWifiBand(elem);

		bwdt.value = htval;
		this.toggleWifiChannel(elem);
		chan.value = chval == '0' ? 'auto' : (chval || (chan.options[0] ? chan.options[0].value : 'auto'));

		this.toggleWifiSecondary(elem);
		elem.querySelector('.channel2').value = uci.get('wireless', section_id, 'channel2') || '';
		return elem;
	},

	renderWidget: function(section_id, option_index, cfgvalue) {
		var elem = E('div');

		dom.content(elem, [
			E('label', { 'style': 'float:left; margin-right:3px' }, [
				_('Mode'), E('br'),
				E('select', {
					'class': 'mode',
					'style': 'width:auto',
					'change': L.bind(this.toggleWifiMode, this, elem),
					'disabled': (this.disabled != null) ? this.disabled : this.map.readonly
				})
			]),
			E('label', { 'style': 'float:left; margin-right:3px' }, [
				_('Band'), E('br'),
				E('select', {
					'class': 'band',
					'style': 'width:auto',
					'change': L.bind(this.toggleWifiBand, this, elem),
					'disabled': (this.disabled != null) ? this.disabled : this.map.readonly
				})
			]),
			E('label', { 'style': 'float:left; margin-right:3px' }, [
				_('Channel'), E('br'),
				E('select', {
					'class': 'channel',
					'style': 'width:auto',
					'change': L.bind(this.onWifiChannelChange, this, elem),
					'disabled': (this.disabled != null) ? this.disabled : this.map.readonly
				})
			]),
			E('label', { 'style': 'float:left; margin-right:3px' }, [
				_('Secondary 80 MHz channel'), E('br'),
				E('select', {
					'class': 'channel2',
					'style': 'width:auto',
					'change': L.bind(this.map.checkDepends, this.map),
					'disabled': (this.disabled != null) ? this.disabled : this.map.readonly
				})
			]),
			E('label', { 'style': 'float:left; margin-right:3px' }, [
				_('Width'), E('br'),
				E('select', {
					'class': 'htmode',
					'style': 'width:auto',
					'change': L.bind(this.toggleWifiChannel, this, elem),
					'disabled': (this.disabled != null) ? this.disabled : this.map.readonly
				})
			]),
			E('br', { 'style': 'clear:left' })
		]);

		return this.setInitialValues(section_id, elem);
	},

	cfgvalue: function(section_id) {
		var values = [
		    mtwifi_configured_width(section_id),
		    uci.get('wireless', section_id, 'hwmode') || uci.get('wireless', section_id, 'band'),
		    uci.get('wireless', section_id, 'channel')
		];
		if (this.mtwifi) values.push(uci.get('wireless', section_id, 'channel2') || '');
		return values;
	},

	formvalue: function(section_id) {
		var node = this.map.findElement('data-field', this.cbid(section_id));

		var mode = node.querySelector('.mode'), width = node.querySelector('.htmode').value;
		if (this.mtwifi && mode.selectedIndex >= 0 && mode.value == '') width = 'NOHT';
		var values = [width, node.querySelector('.band').value, node.querySelector('.channel').value];
		if (this.mtwifi) values.push(node.querySelector('.channel2').value);
		return values;
	},

	validate: function(section_id, value) {
		var valid = validate_mtwifi_frequency(section_id, value, this.channels);
		if (valid !== true || !this.mtwifi) return valid;
		if (value[0] == 'EHT240' && !this.canPuncture())
			return _('Static puncturing is unavailable on this radio or in this region.');
		if (this.radio?.band && value[1] != this.radio.band)
			return _('The selected band does not match this radio.');
		if (/^EHT320(?:-[12])?$/.test(value[0]) && value[2] != 'auto' &&
		    !mtwifi_320_primary(+value[2], +String(value[0]).slice(7), this.channels['6g']))
			return _('Invalid primary channel for the selected bandwidth.');
		if (this.radio?.band && value[2] != 'auto' &&
		    !this.channels[value[1]].some(function(channel, i, values) {
			    return i % 3 == 0 && channel == value[2] && values[i + 2];
		    }))
			return _('The selected channel is unavailable for this country or region.');
		return true;
	},

	write: function(section_id, value) {
		if (uci.get('wireless', section_id, 'type') == 'mtwifi') {
			var valid = this.validate(section_id, value);
			if (valid !== true) throw new Error(valid);
			var width = value[0];
			if (width == 'EHT320' || width == 'EHT240')
				width = mtwifi_320_mode(section_id, value[2], this.channels['6g'], width == 'EHT240');
			if (value[0] == 'EHT240')
				uci.set('wireless', section_id, 'eht240', '1');
			else
				uci.unset('wireless', section_id, 'eht240');
			uci.set('wireless', section_id, 'htmode', width);
			uci.set('wireless', section_id, 'band', value[1]);
			uci.set('wireless', section_id, 'channel', value[2]);
			if (/^(VHT|HE)80_80$/.test(value[0]))
				uci.set('wireless', section_id, 'channel2', value[3]);
			else
				uci.unset('wireless', section_id, 'channel2');
			uci.unset('wireless', section_id, 'hwmode');
			return;
		}
		if (value[0] && value[1] && value[2])
		{
			uci.set('wireless', section_id, 'htmode', value[0]);
			uci.set('wireless', section_id, 'channel', value[2]);
		}
	}
});

var CBIWifiTxPowerValue = form.ListValue.extend({
	callTxPowerList: rpc.declare({
		object: 'iwinfo',
		method: 'txpowerlist',
		params: [ 'device' ],
		expect: { results: [] }
	}),

	load: function(section_id) {
		return this.callTxPowerList(section_id).then(L.bind(function(pwrlist) {
			this.powerval = this.wifiNetwork ? this.wifiNetwork.getTXPower() : null;
			this.poweroff = this.wifiNetwork ? this.wifiNetwork.getTXPowerOffset() : null;

			this.value('', _('driver default'));

			for (var i = 0; i < pwrlist.length; i++)
				this.value(pwrlist[i].dbm, '%d dBm (%d mW)'.format(pwrlist[i].dbm, pwrlist[i].mw));

			return form.ListValue.prototype.load.apply(this, [section_id]);
		}, this));
	},

	renderWidget: function(section_id, option_index, cfgvalue) {
		var widget = form.ListValue.prototype.renderWidget.apply(this, [section_id, option_index, cfgvalue]);
		    widget.firstElementChild.style.width = 'auto';

		dom.append(widget, E('span', [
			' - ', _('Current power'), ': ',
			E('span', [ this.powerval != null ? '%d dBm'.format(this.powerval) : E('em', _('unknown')) ]),
			this.poweroff ? ' + %d dB offset = %s dBm'.format(this.poweroff, this.powerval != null ? this.powerval + this.poweroff : '?') : ''
		]));

		return widget;
	}
});

var CBIWifiCountryValue = form.Value.extend({
	callCountryList: rpc.declare({
		object: 'iwinfo',
		method: 'countrylist',
		params: [ 'device' ],
		expect: { results: [] }
	}),

	load: function(section_id) {
		return this.callCountryList(section_id).catch(function() { return []; }).then(L.bind(function(countrylist) {
			var supported = this.radio?.countries;
			if (supported) {
				this.value('', _('driver default'));
				Object.keys(supported).sort().forEach(function(code) {
					var info = countrylist.find(function(country) { return country.iso3166 == code; });
					this.value(code, info ? '%s - %s'.format(code, info.country) : code);
				}, this);
			} else if (Array.isArray(countrylist) && countrylist.length > 0) {
				this.value('', _('driver default'));

				for (var i = 0; i < countrylist.length; i++)
					this.value(countrylist[i].iso3166, '%s - %s'.format(countrylist[i].iso3166, countrylist[i].country));
			}

			return form.Value.prototype.load.apply(this, [section_id]);
		}, this));
	},

	validate: function(section_id, formvalue) {
		if (formvalue && this.radio?.countries && !Object.hasOwn(this.radio.countries, formvalue))
			return _('This country code is unavailable in the driver.');
		if (formvalue != null && formvalue != '' && !/^[A-Z0-9][A-Z0-9]$/.test(formvalue))
			return _('Use ISO/IEC 3166 alpha2 country codes.');

		return true;
	},

	renderWidget: function(section_id, option_index, cfgvalue) {
		var typeClass = (this.keylist && this.keylist.length) ? form.ListValue : form.Value;
		return typeClass.prototype.renderWidget.apply(this, [section_id, option_index, cfgvalue]);
	}
});

return view.extend({
	poll_status: function(map, data) {
		var rows = map.querySelectorAll('.cbi-section-table-row[data-sid]');

		for (var i = 0; i < rows.length; i++) {
			var section_id = rows[i].getAttribute('data-sid'),
			    radioDev = data[2].filter(function(d) { return d.getName() == section_id })[0],
			    radioNet = data[3].filter(function(n) { return n.getName() == section_id })[0],
			    badge = rows[i].querySelector('[data-name="_badge"] > div'),
			    stat = rows[i].querySelector('[data-name="_stat"]'),
			    btns = rows[i].querySelectorAll('.cbi-section-actions button'),
			    busy = btns[0].classList.contains('spinning') || btns[1].classList.contains('spinning') || btns[2].classList.contains('spinning');

			if (radioDev) {
				dom.content(badge, render_radio_badge(radioDev));
				dom.content(stat, render_radio_status(radioDev, data[3].filter(function(n) { return n.getWifiDeviceName() == radioDev.getName() })));
			}
			else {
				dom.content(badge, render_network_badge(radioNet));
				dom.content(stat, render_network_status(radioNet));
			}

			if (stat.hasAttribute('restart'))
				dom.content(stat, E('em', _('Device is restarting…')));

			btns[0].disabled = isReadonlyView || busy;
			btns[1].disabled = (isReadonlyView && radioDev) || busy;
			btns[2].disabled = isReadonlyView || busy;
		}

		var table = document.querySelector('#wifi_assoclist_table'),
		    hosts = data[0],
		    stationhints = data[1],
		    trows = [];

		for (var i = 0; i < data[4].length; i++) {
			var bss = data[4][i];
			if (stationHints.hidden && stationHints.hidden(stationhints, bss.network, bss.mac)) continue;
			var hint = bss.network.getMode() == 'ap'
				? stationHints.render(hosts, stationhints, bss.mac, bss.network)
				: { host: '-', badge: '' };

			var timestr = '-';
			if (bss.connected_time > 0)
				timestr = '%t'.format(bss.connected_time)

			var row = [
				E('span', {
					'class': 'ifacebadge',
					'data-ifname': bss.network.getIfname(),
					'data-ssid': bss.network.getSSID()
				}, [
					E('img', {
						'src': L.resource('icons/wifi%s.svg').format(bss.network.isUp() ? '' : '_disabled'),
						'title': bss.radio.getI18n()
					}),
					E('span', [
						' %s '.format(bss.network.getShortName()), hint.badge,
						E('small', '(%s)'.format(bss.network.getIfname()))
					])
				]),
				bss.mac,
				hint.host,
				render_signal_badge(Math.min((bss.signal + 110) / 70 * 100, 100), bss.signal, bss.noise),
				E('span', {}, [
					E('span', format_wifirate(bss.rx)),
					E('br'),
					E('span', format_wifirate(bss.tx))
				]),
				timestr
			];

			if (bss.network.isClientDisconnectSupported()) {
				if (table.firstElementChild.childNodes.length < 6)
					table.firstElementChild.appendChild(E('th', { 'class': 'th cbi-section-actions'}));

				row.push(E('button', {
					'class': 'cbi-button cbi-button-remove',
					'click': L.bind(function(net, mac, ev) {
						dom.parent(ev.currentTarget, '.tr').style.opacity = 0.5;
						ev.currentTarget.classList.add('spinning');
						ev.currentTarget.disabled = true;
						ev.currentTarget.blur();

						net.disconnectClient(mac, true, 5, 60000);
					}, this, bss.network, bss.mac),
					'disabled': isReadonlyView || null
				}, [ _('Disconnect') ]));
			}
			else {
				row.push('-');
			}

			trows.push(row);
		}

		cbi_update_table(table, trows, E('em', _('No information available')));

		var stat = document.querySelector('.cbi-modal [data-name="_wifistat_modal"] .ifacebadge.large');

		if (stat)
			render_modal_status(stat, data[2].filter(function(n) { return n.getName() == stat.getAttribute('data-network') })[0]);

		return network.flushCache();
	},

	load: function() {
		return Promise.all([
			uci.changes(),
			uci.load('wireless'),
			L.resolveDefault(L.require('tools.stationhints'), null).then(function(helper) {
				if (helper && helper.ssid && helper.fetch && helper.render)
					stationHints = helper;
			})
		]);
	},

	checkAnonymousSections: function() {
		var wifiIfaces = uci.sections('wireless', 'wifi-iface');

		for (var i = 0; i < wifiIfaces.length; i++)
			if (wifiIfaces[i]['.anonymous'])
				return true;

		return false;
	},

	callUciRename: rpc.declare({
		object: 'uci',
		method: 'rename',
		params: [ 'config', 'section', 'name' ]
	}),

	render: function() {
		if (this.checkAnonymousSections())
			return this.renderMigration();
		else
			return this.renderOverview();
	},

	handleMigration: function(ev) {
		var wifiIfaces = uci.sections('wireless', 'wifi-iface'),
		    id_offset = 0,
		    tasks = [];

		for (var i = 0; i < wifiIfaces.length; i++) {
			if (!wifiIfaces[i]['.anonymous'])
				continue;

			var new_name = next_free_sid(id_offset);

			tasks.push(this.callUciRename('wireless', wifiIfaces[i]['.name'], new_name));
			id_offset = +new_name.substring(7) + 1;
		}

		return Promise.all(tasks)
			.then(L.bind(ui.changes.init, ui.changes))
			.then(L.bind(ui.changes.apply, ui.changes));
	},

	renderMigration: function() {
		ui.showModal(_('Wireless configuration migration'), [
			E('p', _('The existing wireless configuration needs to be changed for LuCI to function properly.')),
			E('p', _('Upon pressing "Continue", anonymous "wifi-iface" sections will be assigned with a name in the form <em>wifinet#</em> and the network will be restarted to apply the updated configuration.')),
			E('div', { 'class': 'right' },
				E('button', {
					'class': 'btn cbi-button-action important',
					'click': ui.createHandlerFn(this, 'handleMigration')
				}, _('Continue')))
		]);
	},

	renderOverview: function() {
		var m, s, o;

		m = new form.Map('wireless');
		m.chain('network');
		m.chain('firewall');

		s = m.section(form.GridSection, 'wifi-device', _('Wireless Overview'));
		s.anonymous = true;
		s.addremove = false;

		s.load = function() {
			return network.getWifiDevices().then(L.bind(function(radios) {
				this.radios = radios.sort(function(a, b) {
					return a.getName() > b.getName();
				});

				var tasks = [];

				for (var i = 0; i < radios.length; i++)
					tasks.push(radios[i].getWifiNetworks());

				return Promise.all(tasks);
			}, this)).then(L.bind(function(data) {
				this.wifis = [];

				for (var i = 0; i < data.length; i++)
					this.wifis.push.apply(this.wifis, data[i]);
			}, this));
		};

		s.cfgsections = function() {
			var rv = [];

			for (var i = 0; i < this.radios.length; i++) {
				rv.push(this.radios[i].getName());

				for (var j = 0; j < this.wifis.length; j++)
					if (this.wifis[j].getWifiDeviceName() == this.radios[i].getName())
						rv.push(this.wifis[j].getName());
			}

			return rv;
		};

		s.modaltitle = function(section_id) {
			var radioNet = this.wifis.filter(function(w) { return w.getName() == section_id})[0];
			return radioNet ? radioNet.getI18n() : _('Edit wireless network');
		};

		s.lookupRadioOrNetwork = function(section_id) {
			var radioDev = this.radios.filter(function(r) { return r.getName() == section_id })[0];
			if (radioDev)
				return radioDev;

			var radioNet = this.wifis.filter(function(w) { return w.getName() == section_id })[0];
			if (radioNet)
				return radioNet;

			return null;
		};

		s.renderRowActions = function(section_id) {
			var inst = this.lookupRadioOrNetwork(section_id), btns;

			if (inst.getWifiNetworks) {
				btns = [
					E('button', {
						'class': 'cbi-button cbi-button-neutral',
						'title': _('Restart radio interface'),
						'click': ui.createHandlerFn(this, radio_restart, section_id)
					}, _('Restart')),
					E('button', {
						'class': 'cbi-button cbi-button-action important',
						'title': _('Find and join network'),
						'click': ui.createHandlerFn(this, 'handleScan', inst)
					}, _('Scan')),
					E('button', {
						'class': 'cbi-button cbi-button-add',
						'title': _('Provide new network'),
						'click': ui.createHandlerFn(this, 'handleAdd', inst)
					}, _('Add'))
				];
			}
			else {
				var isDisabled = (inst.get('disabled') == '1' ||
					uci.get('wireless', inst.getWifiDeviceName(), 'disabled') == '1');

				btns = [
					E('button', {
						'class': 'cbi-button cbi-button-neutral enable-disable',
						'title': isDisabled ? _('Enable this network') : _('Disable this network'),
						'click': ui.createHandlerFn(this, network_updown, section_id, this.map)
					}, isDisabled ? _('Enable') : _('Disable')),
					E('button', {
						'class': 'cbi-button cbi-button-action important',
						'title': _('Edit this network'),
						'click': ui.createHandlerFn(this, 'renderMoreOptionsModal', section_id)
					}, _('Edit')),
					E('button', {
						'class': 'cbi-button cbi-button-negative remove',
						'title': _('Delete this network'),
						'click': ui.createHandlerFn(this, 'handleRemove', section_id, inst)
					}, _('Remove'))
				];
			}

			return E('td', { 'class': 'td middle cbi-section-actions' }, E('div', btns));
		};

		s.addModalOptions = function(s) {
			return network.getWifiNetwork(s.section).then(function(radioNet) {
				var id = radioNet.getWifiDeviceName();
				return Promise.all([radioNet, uci.get('wireless', id, 'type') == 'mtwifi' ? mtwifi_radio_info(id) : {}]);
			}).then(async function(data) {
				var radioNet = data[0], radioInfo = data[1];
				var hwtype = uci.get('wireless', radioNet.getWifiDeviceName(), 'type');
				var band = radioInfo.band || uci.get('wireless', radioNet.getWifiDeviceName(), 'band');
				var ifmode = radioNet.getMode();
				const vendorAP = hwtype == 'mtwifi' && ifmode == 'ap';
				let mloTopology;
				var o, ss;

				o = s.option(form.SectionValue, '_device', form.NamedSection, radioNet.getWifiDeviceName(), 'wifi-device', _('Device Configuration'));
				o.modalonly = true;

				ss = o.subsection;
				ss.tab('general', _('General Setup'));
				if (vendorAP && band == '6g') ss.tab('afc', '6 GHz / AFC');
				ss.tab('advanced', _('Advanced Settings'));

				var isDisabled = (radioNet.get('disabled') == '1' ||
					uci.get('wireless', radioNet.getWifiDeviceName(), 'disabled') == 1);

				o = ss.taboption('general', form.DummyValue, '_wifistat_modal', _('Status'));
				o.cfgvalue = L.bind(function(radioNet) {
					return render_modal_status(null, radioNet);
				}, this, radioNet);
				o.write = function() {};

				o = ss.taboption('general', form.Button, '_toggle', isDisabled ? _('Wireless network is disabled') : _('Wireless network is enabled'));
				o.inputstyle = isDisabled ? 'apply' : 'reset';
				o.inputtitle = isDisabled ? _('Enable') : _('Disable');
				o.onclick = ui.createHandlerFn(s, network_updown, s.section, s.map);

				if (hwtype == 'mtwifi' || !isDisabled) {
					o = ss.taboption('general', CBIWifiFrequencyValue, '_freq', '<br />' + _('Operating frequency'));
					o.ucisection = s.section;
					if (hwtype == 'mtwifi') o.radio = radioInfo;
				}

				if (hwtype == 'mac80211') {
					o = ss.taboption('general', form.Flag, 'legacy_rates', _('Allow legacy 802.11b rates'), _('Legacy or badly behaving devices may require legacy 802.11b rates to interoperate. Airtime efficiency may be significantly reduced where these are used. It is recommended to not allow 802.11b rates where possible.'));
					o.depends({'_freq': '2g', '!contains': true});

					o = ss.taboption('general', CBIWifiTxPowerValue, 'txpower', _('Maximum transmit power'), _('Specifies the maximum transmit power the wireless radio may use. Depending on regulatory requirements and wireless usage, the actual transmit power may be reduced by the driver.'));
					o.wifiNetwork = radioNet;

					o = ss.taboption('advanced', CBIWifiCountryValue, 'country', _('Country Code'));
					o.wifiNetwork = radioNet;

					o = ss.taboption('advanced', form.ListValue, 'cell_density', _('Coverage cell density'), _('Configures data rates based on the coverage cell density. Normal configures basic rates to 6, 12, 24 Mbps if legacy 802.11b rates are not used else to 5.5, 11 Mbps. High configures basic rates to 12, 24 Mbps if legacy 802.11b rates are not used else to the 11 Mbps rate. Very High configures 24 Mbps as the basic rate. Supported rates lower than the minimum basic rate are not offered.'));
					o.value('0', _('Disabled'));
					o.value('1', _('Normal'));
					o.value('2', _('High'));
					o.value('3', _('Very High'));

					o = ss.taboption('advanced', form.Flag, 'mu_beamformer', _('MU-MIMO'));
					o.default = o.disabled;

					o = ss.taboption('advanced', form.Value, 'distance', _('Distance Optimization'), _('Distance to farthest network member in meters.'));
					o.datatype = 'or(range(0,114750),"auto")';
					o.placeholder = 'auto';

					o = ss.taboption('advanced', form.Value, 'frag', _('Fragmentation Threshold'));
					o.datatype = 'min(256)';
					o.placeholder = _('off');

					o = ss.taboption('advanced', form.Value, 'rts', _('RTS/CTS Threshold'));
					o.datatype = 'uinteger';
					o.placeholder = _('off');

					o = ss.taboption('advanced', form.Flag, 'noscan', _('Force 40MHz mode'), _('Always use 40MHz channels even if the secondary channel overlaps. Using this option does not comply with IEEE 802.11n-2009!'));
					o.rmempty = true;

					o = ss.taboption('advanced', form.Flag, 'vendor_vht', _('Enable 256-QAM'), _('802.11n 2.4Ghz Only'));
					o.default = o.disabled;

					o = ss.taboption('advanced', form.Value, 'beacon_int', _('Beacon Interval'));
					o.datatype = 'range(15,65535)';
					o.placeholder = 100;
					o.rmempty = true;
				}
				else if (hwtype == 'mtwifi') {
					var frequency = ss.children.find(function(option) { return option.option == '_freq'; });
					o = ss.taboption('general', CBIWifiCountryValue, 'country', _('Country Code'));
					o.wifiNetwork = radioNet;
					o.radio = radioInfo;
					o.onchange = function(ev, section_id, value) { frequency.changeMtkCountry(value); };

					o = ss.taboption('advanced', form.DynamicList, 'chanlist', _('Allowed primary channels'),
						_('Automatic selection uses these channels or ranges such as 36-48. Leave empty to use the radio channel list.'));
					o.datatype = 'or(range(1,233),match("^[0-9]+-[0-9]+$"))';
					o.depends({ '_freq': 'auto', '!contains': true });
					o.retain = true;

					o = ss.taboption('advanced', form.DynamicList, 'acs_skiplist', _('Excluded channels'));
					o.datatype = 'range(1,233)';
					o.depends({ '_freq': 'auto', '!contains': true });
					o.retain = true;

					if (band == '5g') {
						o = ss.taboption('advanced', form.Flag, 'acs_exclude_dfs', _('Exclude DFS channels from automatic selection'));
						o.depends({ '_freq': 'auto', '!contains': true });
						o.retain = true;
					}

					if (!isDisabled) {
						if (band == '5g') {
							o = ss.taboption('advanced', form.ListValue, 'vht_1024', _('VHT 1024-QAM (5 GHz)'), _('Vendor VHT extension; this is not HE or EHT 1024-QAM. Leave unset to preserve the profile setting.'));
							o.value('', _('Use profile setting'));
							o.value('1', _('Enabled'));
							o.value('0', _('Disabled'));
							o.optional = true;
							o.rmempty = true;
						}

						o = ss.taboption('advanced', form.ListValue, 'he_ldpc', _('HE LDPC (all AP BSSIDs)'), _('Applies one HeLdpc value to the radio’s AP BSSIDs. Leave unset to preserve the profile tokens.'));
						add_dep_he_feature(o);
						add_dep_be_feature(o);
						o.value('1', _('Enabled'));
						o.value('0', _('Disabled'));
						o.optional = true;
						o.rmempty = true;

						o = ss.taboption('advanced', form.Value, 'bss_color', _('BSS color'),
							_('Set a BSS color from 1 to 63, or enter 255 to let the driver pick a color. Leave empty to use the profile setting.'));
						add_dep_he_feature(o);
						add_dep_be_feature(o);
						o.datatype = 'or(and(uinteger,range(1,63)),"255")';
						o.placeholder = _('Use profile setting');
						o.optional = true;
						o.rmempty = true;
						o.retain = true;

						o = ss.taboption('advanced', form.ListValue, 'sre_enable', _('Spatial reuse'));
						add_dep_he_feature(o);
						add_dep_be_feature(o);
						o.value('', _('Use profile setting'));
						o.value('1', _('Enabled'));
						o.value('0', _('Disabled'));
						o.optional = true;
						o.rmempty = true;
						o.retain = true;

						o = ss.taboption('advanced', form.ListValue, 'tx_burst', _('Transmit Burst'));
						o.value('', _('Use profile setting'));
						o.value('1', _('Enabled'));
						o.value('0', _('Disabled'));
						o.optional = true;
						o.rmempty = true;

						o = ss.taboption('advanced', form.ListValue, 'tx_preamble', _('Transmit Preamble'));
						o.value('', _('Use profile setting'));
						o.value('0', _('Long'));
						o.value('1', _('Short'));
						o.value('2', _('Auto'));
						o.optional = true;
						o.rmempty = true;

						if (band == '5g') {
							o = ss.taboption('advanced', form.ListValue, 'doth', _('IEEE 802.11h (DFS)'));
							o.value('', _('Use profile setting'));
							o.value('1', _('Enabled'));
							o.value('0', _('Disabled'));
							o.optional = true;
							o.rmempty = true;

							o = ss.taboption('advanced', form.ListValue, 'dfs', _('DFS'), _('Control the vendor DfsEnable profile field separately from IEEE 802.11h. Leave unset to preserve the profile setting.'));
							o.depends({ '_freq': '5g', '!contains': true, 'doth': '1' });
							o.value('', _('Use profile setting'));
							o.value('1', _('Enabled'));
							o.value('0', _('Disabled'));
							o.optional = true;
							o.rmempty = true;
							o.retain = true;

							o = ss.taboption('advanced', form.ListValue, 'zw_dfs', _('Zero-Wait DFS'), _('Set the vendor zero-wait fields. MAC Repeater disables the active DfsZeroWait flag. Leave unset to preserve all profile values.'));
							o.depends({ '_freq': '5g', '!contains': true, 'doth': '1' });
							o.value('', _('Use profile setting'));
							o.value('1', _('Enabled'));
							o.value('0', _('Disabled'));
							o.optional = true;
							o.rmempty = true;
							o.retain = true;
						}

						o = ss.taboption('advanced', form.Flag, 'noscan', _('Force 40MHz mode'), _('Always use 40MHz channels even if the secondary channel overlaps. Using this option does not comply with IEEE 802.11n-2009!'));
						o.depends({'_freq': '2g', '!contains': true});
						o.default = o.disabled;
						o.rmempty = false;

						o = ss.taboption('advanced', form.Flag, 'mu_beamformer', _('MU-MIMO'));
						add_dep_he_feature(o);
						add_dep_vht_feature(o);
						add_dep_be_feature(o);
						o.default = o.disabled;
						o.rmempty = false;

						o = ss.taboption('advanced', form.ListValue, 'twt', _('Target Wake Time'),
							_('Applies to all SSIDs on this radio. Restricted TWT also enables broadcast TWT support.'));
						add_dep_he_feature(o);
						add_dep_be_feature(o);
						o.value('0', _('Disabled'));
						o.value('1', _('Individual TWT'));
						o.value('2', _('Broadcast TWT'));
						o.value('3', _('Individual and broadcast TWT'));
						o.retain = true;
						o.cfgvalue = function(id) {
							return uci.get('wireless', id, 'twt') || '0';
						};

						if (ifmode == 'ap') {
							o = ss.taboption('advanced', form.ListValue, 'eht_restricted_twt', _('EHT Restricted TWT'), _('Controls the vendor EHT Restricted TWT capability. This is separate from HE Target Wake Time; leave unset to preserve the profile value.'));
							add_dep_eht_radio_feature(o);
							o.value('', _('Use profile setting'));
							o.value('1', _('Enabled'));
							o.value('0', _('Disabled'));
							o.optional = true;
							o.rmempty = true;
							o.retain = true;
						}
					}

					var is_dbdc_main = uci.get('wireless', radioNet.getWifiDeviceName(), 'dbdc_main') == '1';

					o = ss.taboption('advanced', form.Flag, 'whnat', _('Wireless HWNAT'));
					o.default = o.enabled;
					o.rmempty = false;
					o.retain = true;
					o.whnatOwners = {};
					o.load = function(section_id) {
						return fs.exec('/sbin/l1util', [ 'whnat' ]).then(L.bind(function(result) {
							if (result.code != 0)
								throw new Error(_('Failed to load the wireless configuration'));
							this.whnatOwners = JSON.parse(result.stdout);
							var owner = this.whnatOwners[section_id];
							if (!owner || uci.get('wireless', owner, 'type') != 'mtwifi')
								throw new Error(_('Failed to load the wireless configuration'));
							return this.cfgvalue(section_id);
						}, this));
					};
					o.cfgvalue = function(section_id) {
						return uci.get('wireless', this.whnatOwners[section_id] || section_id, 'whnat') || this.enabled;
					};
					o.write = function(section_id, value) {
						var owner = this.whnatOwners[section_id];
						if (!owner || uci.get('wireless', owner, 'type') != 'mtwifi')
							throw new Error(_('Failed to load the wireless configuration'));
						uci.set('wireless', owner, 'whnat', value);
					};
					o.remove = function(section_id) {
						this.write(section_id, this.enabled);
					};

					if (ifmode == 'ap') {
						// Reuse the chip topology lookup. No extra process per control.
						const topology = o;
						const loadTopology = topology.load;
						let pendingTopology;
						topology.load = function(id) {
							return pendingTopology || (pendingTopology = loadTopology.call(this, id));
						};
						mloTopology = topology;
						if (band == '6g') await add_afc_options(ss, radioNet);
					}

					if (is_dbdc_main)
					{
						o = ss.taboption('advanced', form.Value, 'beacon_int', _('Beacon Interval'));
						o.optional = true;
						o.datatype = 'range(20,999)';
						o.placeholder = 100;
					}

					o = ss.taboption('advanced', form.Value, 'txpower', _('Maximum transmit power'));
					o.datatype = 'range(1,100)';
					o.placeholder = 100;
				}

				o = s.option(form.SectionValue, '_device', form.NamedSection, radioNet.getName(), 'wifi-iface', _('Interface Configuration'));
				o.modalonly = true;

				ss = o.subsection;
				ss.tab('general', _('General Setup'));
				ss.tab('encryption', _('Wireless Security'));
				ss.tab('macfilter', _('MAC-Filter'));
				if (vendorAP) ss.tab('mlo', 'MLO');
				ss.tab('advanced', _('Advanced Settings'));

				o = ss.taboption('general', form.ListValue, 'mode', _('Mode'));
				if (hwtype == 'mtwifi') {
					if (ifmode == 'ap')
						o.value('ap', _('Access Point'));
					else if (ifmode == 'sta')
						o.value('sta', _('Client'));
				} else {
					o.value('ap', _('Access Point'));
					o.value('sta', _('Client'));
					o.value('adhoc', _('Ad-Hoc'));
				}

				o = ss.taboption('general', form.Value, 'mesh_id', _('Mesh Id'));
				o.depends('mode', 'mesh');

				o = ss.taboption('advanced', form.Flag, 'mesh_fwding', _('Forward mesh peer traffic'));
				o.rmempty = false;
				o.default = '1';
				o.depends('mode', 'mesh');

				o = ss.taboption('advanced', form.Value, 'mesh_rssi_threshold', _('RSSI threshold for joining'), _('0 = not using RSSI threshold, 1 = do not change driver default'));
				o.rmempty = false;
				o.default = '0';
				o.datatype = 'range(-255,1)';
				o.depends('mode', 'mesh');

				o = ss.taboption('general', form.Value, 'ssid', _('<abbr title="Extended Service Set Identifier">ESSID</abbr>'));
				o.datatype = 'maxlength(32)';
				o.depends('mode', 'ap');
				o.depends('mode', 'sta');
				o.depends('mode', 'adhoc');
				o.depends('mode', 'ahdemo');
				o.depends('mode', 'monitor');
				o.depends('mode', 'ap-wds');
				o.depends('mode', 'sta-wds');
				o.depends('mode', 'wds');

				o = ss.taboption('general', form.Value, 'bssid', _('<abbr title="Basic Service Set Identifier">BSSID</abbr>'));
				o.datatype = 'macaddr';

				o = ss.taboption('general', widgets.NetworkSelect, 'network', _('Network'), _('Choose the network(s) you want to attach to this wireless interface or fill out the <em>custom</em> field to define a new network.'));
				o.rmempty = true;
				o.multiple = true;
				o.novirtual = true;
				o.write = function(section_id, value) {
					return network.getDevice(section_id).then(L.bind(function(dev) {
						var old_networks = dev.getNetworks().reduce(function(o, v) { o[v.getName()] = v; return o }, {}),
						    new_networks = {},
						    values = L.toArray(value),
						    tasks = [];

						for (var i = 0; i < values.length; i++) {
							new_networks[values[i]] = true;

							if (old_networks[values[i]])
								continue;

							tasks.push(network.getNetwork(values[i]).then(L.bind(function(name, net) {
								return net || network.addNetwork(name, { proto: 'none' });
							}, this, values[i])).then(L.bind(function(dev, net) {
								if (net) {
									if (!net.isEmpty()) {
										var target_dev = net.getDevice();

										/* Resolve parent interface of vlan */
										while (target_dev && target_dev.getType() == 'vlan')
											target_dev = target_dev.getParent();

										if (!target_dev || target_dev.getType() != 'bridge')
											net.set('type', 'bridge');
									}

									net.addDevice(dev);
								}
							}, this, dev)));
						}

						for (var name in old_networks)
							if (!new_networks[name])
								tasks.push(network.getNetwork(name).then(L.bind(function(dev, net) {
									if (net)
										net.deleteDevice(dev);
								}, this, dev)));

						return Promise.all(tasks);
					}, this));
				};

				if (hwtype == 'mac80211') {
					var mode = ss.children[0],
					    bssid = ss.children[5],
					    encr;

					mode.value('mesh', '802.11s');
					mode.value('ahdemo', _('Pseudo Ad-Hoc (ahdemo)'));
					mode.value('monitor', _('Monitor'));

					bssid.depends('mode', 'adhoc');
					bssid.depends('mode', 'sta');
					bssid.depends('mode', 'sta-wds');

					o = ss.taboption('macfilter', form.ListValue, 'macfilter', _('MAC Address Filter'));
					o.depends('mode', 'ap');
					o.depends('mode', 'ap-wds');
					o.value('', _('disable'));
					o.value('allow', _('Allow listed only'));
					o.value('deny', _('Allow all except listed'));

					o = ss.taboption('macfilter', form.DynamicList, 'maclist', _('MAC-List'));
					o.datatype = 'macaddr';
					o.retain = true;
					o.depends('macfilter', 'allow');
					o.depends('macfilter', 'deny');
					o.load = function(section_id) {
						return network.getHostHints().then(L.bind(function(hints) {
							hints.getMACHints().map(L.bind(function(hint) {
								this.value(hint[0], hint[1] ? '%s (%s)'.format(hint[0], hint[1]) : hint[0]);
							}, this));

							return form.DynamicList.prototype.load.apply(this, [section_id]);
						}, this));
					};

					mode.value('ap-wds', '%s (%s)'.format(_('Access Point'), _('WDS')));
					mode.value('sta-wds', '%s (%s)'.format(_('Client'), _('WDS')));

					mode.write = function(section_id, value) {
						switch (value) {
						case 'ap-wds':
							uci.set('wireless', section_id, 'mode', 'ap');
							uci.set('wireless', section_id, 'wds', '1');
							break;

						case 'sta-wds':
							uci.set('wireless', section_id, 'mode', 'sta');
							uci.set('wireless', section_id, 'wds', '1');
							break;

						default:
							uci.set('wireless', section_id, 'mode', value);
							uci.unset('wireless', section_id, 'wds');
							break;
						}
					};

					mode.cfgvalue = function(section_id) {
						var mode = uci.get('wireless', section_id, 'mode'),
						    wds = uci.get('wireless', section_id, 'wds');

						if (mode == 'ap' && wds)
							return 'ap-wds';
						else if (mode == 'sta' && wds)
							return 'sta-wds';

						return mode;
					};

					o = ss.taboption('general', form.Flag, 'hidden', _('Hide <abbr title="Extended Service Set Identifier">ESSID</abbr>'), _('Where the ESSID is hidden, clients may fail to roam and airtime efficiency may be significantly reduced.'));
					o.depends('mode', 'ap');
					o.depends('mode', 'ap-wds');

					o = ss.taboption('general', form.Flag, 'wmm', _('WMM Mode'), _('Where Wi-Fi Multimedia (WMM) Mode QoS is disabled, clients may be limited to 802.11a/802.11g rates.'));
					o.depends('mode', 'ap');
					o.depends('mode', 'ap-wds');
					o.default = o.enabled;

					/* https://w1.fi/cgit/hostap/commit/?id=34f7c699a6bcb5c45f82ceb6743354ad79296078  */
					/* multicast_to_unicast https://github.com/openwrt/openwrt/commit/7babb978ad9d7fc29acb1ff86afb1eb343af303a */
					o = ss.taboption('advanced', form.Flag, 'multicast_to_unicast', _('Multi To Unicast'), _('ARP, IPv4 and IPv6 (even 802.1Q) with multicast destination MACs are unicast to the STA MAC address. Note: This is not Directed Multicast Service (DMS) in 802.11v. Note: might break receiver STA multicast expectations.'));
					o.rmempty = true;

					o = ss.taboption('advanced', form.Flag, 'isolate', _('Isolate Clients'), _('Prevents client-to-client communication'));
					o.depends('mode', 'ap');
					o.depends('mode', 'ap-wds');

					o = ss.taboption('advanced', form.Value, 'ifname', _('Interface name'), _('Override default interface name'));
					o.optional = true;
					o.placeholder = radioNet.getIfname();
					if (/^radio\d+\.network/.test(o.placeholder))
						o.placeholder = '';

					o = ss.taboption('advanced', form.Flag, 'short_preamble', _('Short Preamble'));
					o.default = o.enabled;

					o = ss.taboption('advanced', form.Value, 'dtim_period', _('DTIM Interval'), _('Delivery Traffic Indication Message Interval'));
					o.optional = true;
					o.placeholder = 2;
					o.datatype = 'range(1,255)';

					o = ss.taboption('advanced', form.Value, 'wpa_group_rekey', _('Time interval for rekeying GTK'), _('sec'));
					o.optional    = true;
					o.placeholder = 600;
					o.datatype    = 'uinteger';

					o = ss.taboption('advanced', form.Flag , 'skip_inactivity_poll', _('Disable Inactivity Polling'));
					o.optional    = true;
					o.datatype    = 'uinteger';

					o = ss.taboption('advanced', form.Value, 'max_inactivity', _('Station inactivity limit'), _('sec'));
					o.optional    = true;
					o.placeholder = 300;
					o.datatype    = 'uinteger';

					o = ss.taboption('advanced', form.Value, 'max_listen_interval', _('Maximum allowed Listen Interval'));
					o.optional    = true;
					o.placeholder = 65535;
					o.datatype    = 'uinteger';

					o = ss.taboption('advanced', form.Flag, 'disassoc_low_ack', _('Disassociate On Low Acknowledgement'), _('Allow AP mode to disconnect STAs based on low ACK condition'));
					o.default = o.enabled;
				}
				else if (hwtype == 'mtwifi') {
					var bssid = ss.children[5];
					bssid.depends('mode', 'sta');

					o = ss.taboption('advanced', form.Flag, 'mac_repeater', _('MAC repeater'));
					o.depends('mode', 'sta');
					o.default = o.disabled;

					o = ss.taboption('macfilter', form.ListValue, 'macfilter', _('MAC Address Filter'));
					o.depends('mode', 'ap');
					o.value('', _('disable'));
					o.value('allow', _('Allow listed only'));
					o.value('deny', _('Allow all except listed'));

					o = ss.taboption('macfilter', form.DynamicList, 'maclist', _('MAC-List'));
					o.datatype = 'macaddr';
					o.retain = true;
					o.depends('macfilter', 'allow');
					o.depends('macfilter', 'deny');
					o.load = function(section_id) {
						return network.getHostHints().then(L.bind(function(hints) {
							hints.getMACHints().map(L.bind(function(hint) {
								this.value(hint[0], hint[1] ? '%s (%s)'.format(hint[0], hint[1]) : hint[0]);
							}, this));

							return form.DynamicList.prototype.load.apply(this, [section_id]);
						}, this));
					};

					o = ss.taboption('macfilter', form.Value, 'macfile', _('Additional MAC address list file'),
						_('Path on the router. Use one MAC address per line.'));
					o.depends('macfilter', 'allow');
					o.depends('macfilter', 'deny');
					o.validate = function(section_id, value) {
						return !value || value.charAt(0) == '/' || _('Enter an absolute file path.');
					};
					o.retain = true;

					o = ss.taboption('general', form.Flag, 'hidden', _('Hide <abbr title="Extended Service Set Identifier">ESSID</abbr>'), _('Where the ESSID is hidden, clients may fail to roam and airtime efficiency may be significantly reduced.'));
					o.depends('mode', 'ap');

					o = ss.taboption('general', form.Flag, 'wmm', _('WMM Mode'));
					o.depends('mode', 'ap');
					o.default = o.enabled;

					if (vendorAP) {
						// Controller-created MLDs have no LuCI group to close or restore.
						const id = radioNet.getName();
						const managed = uci.get('wireless', id, 'be14_ucg_managed') == '1' &&
							!!uci.get('wireless', id, 'be14_ucg_mlo') && +uci.get('wireless', id, 'mldgroup') > 0;
						const mlo = {};
						mlo_bind_save(ss, mlo, id);
						if (!managed) add_mlo_interface_option(ss, id, radioNet, mlo);
						add_mlo_policy(ss, radioNet.getWifiDeviceName(), mloTopology, mlo);
					}

					o = ss.taboption('advanced', form.Flag, 'isolate', _('Isolate Clients'), _('Prevents client-to-client communication'));
					o.depends('mode', 'ap');

					var macaddr = uci.get('wireless', radioNet.getName(), 'macaddr');
					o = ss.taboption('advanced', form.Value, 'macaddr', _('MAC address'), _('Override default MAC address - the range of usable addresses might be limited by the driver'));
					o.value('', _('driver default (%s)').format(!macaddr ? radioNet.getActiveBSSID() : _('no override')));
					o.datatype = "or(macaddr)";
					o.depends('mode', 'ap');
					o.depends('mode', 'sta');

					o = ss.taboption('advanced', form.Flag, 'ieee80211k', _('802.11k'), _('Enables The 802.11k standard provides information to discover the best available access point'));
					o.default = o.enabled;
					o.depends('mode', 'ap');

					o = ss.taboption('advanced', form.Flag, 'bss_transition', _('BSS Transition'), _('802.11v: Basic Service Set (BSS) transition management.'));
					o.depends('mode', 'ap');
					o.rmempty = true;

					o = ss.taboption('advanced', form.Value, 'wpa_group_rekey', _('Time interval for rekeying GTK'), _('sec'));
					o.optional    = true;
					o.placeholder = 3600;
					o.datatype    = 'uinteger';
					o.depends('mode', 'ap');

					o = ss.taboption('advanced', form.Value, 'kicklow', _('Kick low RSSI station threshold'), _('dBm'));
					o.optional    = true;
					o.placeholder = 0;
					o.datatype = 'range(-100,0)';
					o.depends('mode', 'ap');

					o = ss.taboption('advanced', form.Value, 'assocthres', _('Station associate threshold'), _('dBm'));
					o.optional    = true;
					o.placeholder = 0;
					o.datatype    = 'range(-100,0)';
					o.depends('mode', 'ap');

					o = ss.taboption('advanced', form.Value, 'frag', _('Fragmentation Threshold'));
					o.datatype = 'min(256)';
					o.depends('mode', 'ap');
					o.placeholder = 2346;

					o = ss.taboption('advanced', form.Value, 'rts', _('RTS/CTS Threshold'));
					o.datatype = 'uinteger';
					o.depends('mode', 'ap');
					o.placeholder = 2347;

					o = ss.taboption('advanced', form.Value, 'dtim_period', _('DTIM Interval'), _('Delivery Traffic Indication Message Interval'));
					o.optional = true;
					o.placeholder = 1;
					o.datatype = 'range(1,255)';
					o.depends('mode', 'ap');

					o = ss.taboption('advanced', form.Flag, 'mumimo_dl', _('MU-MIMO DL'));
					o.depends('mode', 'ap');
					o.default = o.disabled;

					o = ss.taboption('advanced', form.Flag, 'mumimo_ul', _('MU-MIMO UL'));
					o.depends('mode', 'ap');
					o.default = o.disabled;

					o = ss.taboption('advanced', form.Flag, 'ofdma_dl', _('OFDMA DL'));
					o.depends('mode', 'ap');
					o.default = o.enabled;

					o = ss.taboption('advanced', form.Flag, 'ofdma_ul', _('OFDMA UL'));
					o.depends('mode', 'ap');
					o.default = o.enabled;

					o = ss.taboption('advanced', form.Flag, 'amsdu', _('A-MSDU'));
					o.depends('mode', 'ap');
					o.default = o.enabled;

					o = ss.taboption('advanced', form.Flag, 'autoba', _('Auto Block ACK'));
					o.depends('mode', 'ap');
					o.default = o.enabled;

					o = ss.taboption('advanced', form.Value, 'bawinsize', _('Block ACK Window Size'),
						_('Maximum Block ACK window size (1-1024, capped by the radio mode). Leave empty to use the mode default.'));
					o.depends('mode', 'ap');
					o.datatype = 'and(uinteger,range(1,1024))';
					o.placeholder = _('Auto');
					o.optional = true;
					o.rmempty = true;
					o.retain = true;

					o = ss.taboption('advanced', form.Flag, 'uapsd', _('U-APSD'));
					o.depends('mode', 'ap');
					o.default = o.enabled;
				}

				encr = o = ss.taboption('encryption', form.ListValue, 'encryption', _('Encryption'));
				o.depends('mode', 'ap');
				o.depends('mode', 'sta');
				o.depends('mode', 'adhoc');
				o.depends('mode', 'ahdemo');
				o.depends('mode', 'ap-wds');
				o.depends('mode', 'sta-wds');
				o.depends('mode', 'mesh');

				o.cfgvalue = function(section_id) {
					var v = String(uci.get('wireless', section_id, 'encryption'));
					if (hwtype == 'mtwifi' && (v == 'undefined' || v == 'null')) return 'none';
					if (v == 'wep')
						return 'wep-open';
					else if (v.match(/\+/))
						return v.replace(/\+.+$/, '');
					return v;
				};

				o.write = function(section_id, value) {
					var e = this.section.children.filter(function(o) { return o.option == 'encryption' })[0].formvalue(section_id),
					    co = this.section.children.filter(function(o) { return o.option == 'cipher' })[0], c = co.formvalue(section_id);

					if (value == 'wpa' || value == 'wpa2' || value == 'wpa3' || value == 'wpa3-mixed')
						uci.unset('wireless', section_id, 'key');

					if (hwtype == 'mtwifi') {
						if (e == 'none' || e == 'owe') uci.unset('wireless', section_id, 'key');
						if (co.isActive(section_id) && c && c != 'auto') {
							var valid = co.validate(section_id, c);
							if (valid !== true) throw new Error(valid);
							e += '+' + c;
						}
					} else if (co.isActive(section_id) && e && (c == 'tkip' || c == 'ccmp' || c == 'tkip+ccmp'))
						e += '+' + c;

					uci.set('wireless', section_id, 'encryption', e);
				};

				o = ss.taboption('encryption', form.ListValue, 'cipher', _('Cipher'));
				o.depends('encryption', 'wpa');
				o.depends('encryption', 'wpa2');
				o.depends('encryption', 'wpa3');
				o.depends('encryption', 'wpa3-mixed');
				o.depends('encryption', 'sae');
				o.depends('encryption', 'psk2');
				o.depends('encryption', 'wpa-mixed');
				o.depends('encryption', 'psk-mixed');
				if (hwtype != 'mtwifi') {
					o.depends('encryption', 'psk');
				}
				o.value('auto', _('auto'));
				o.value('ccmp', _('Force CCMP (AES)'));
				o.value('gcmp256', _('Force GCMP-256 (AES)'));
				if (hwtype == 'mtwifi') {
					o.value('gcmp', _('Force GCMP-128 (AES)'));
					o.value('ccmp256', _('Force CCMP-256 (AES)'));
					o.validate = function(section_id, cipher) {
						var enc = encr.formvalue(section_id);
						var allowed = enc == 'sae' ? ['auto', 'ccmp', 'ccmp256', 'gcmp', 'gcmp256'] :
							['auto', 'ccmp', 'tkip', 'tkip+ccmp'];
						return allowed.includes(cipher) || _('The selected cipher is unavailable for this encryption.');
					};
				}
				o.value('tkip', _('Force TKIP'));
				o.value('tkip+ccmp', _('Force TKIP and CCMP (AES)'));
				o.write = ss.children.filter(function(o) { return o.option == 'encryption' })[0].write;

				o.cfgvalue = function(section_id) {
					var v = String(uci.get('wireless', section_id, 'encryption'));
					if (hwtype == 'mtwifi' && !v.includes('+')) return 'auto';
					if (v.match(/\+/)) {
						v = v.replace(/^[^+]+\+/, '');
						if (v == 'aes')
							v = 'ccmp';
						else if (v == 'tkip+aes' || v == 'aes+tkip' || v == 'ccmp+tkip')
							v = 'tkip+ccmp';
					}
					return v;
				};


				var crypto_modes = [];

				if (hwtype == 'mac80211') {
					var has_supplicant = L.hasSystemFeature('wpasupplicant'),
					    has_hostapd = L.hasSystemFeature('hostapd');

					// Probe EAP support
					var has_ap_eap = L.hasSystemFeature('hostapd', 'eap'),
					    has_sta_eap = L.hasSystemFeature('wpasupplicant', 'eap');

					// Probe SAE support
					var has_ap_sae = L.hasSystemFeature('hostapd', 'sae'),
					    has_sta_sae = L.hasSystemFeature('wpasupplicant', 'sae');

					// Probe OWE support
					var has_ap_owe = L.hasSystemFeature('hostapd', 'owe'),
					    has_sta_owe = L.hasSystemFeature('wpasupplicant', 'owe');

					// Probe Suite-B support
					var has_ap_eap192 = L.hasSystemFeature('hostapd', 'suiteb192'),
					    has_sta_eap192 = L.hasSystemFeature('wpasupplicant', 'suiteb192');

					// Probe WEP support
					var has_ap_wep = L.hasSystemFeature('hostapd', 'wep'),
					    has_sta_wep = L.hasSystemFeature('wpasupplicant', 'wep');

					if (has_hostapd || has_supplicant) {
						crypto_modes.push(['psk2',      'WPA2-PSK',                    35]);
						crypto_modes.push(['psk-mixed', 'WPA-PSK/WPA2-PSK Mixed Mode', 22]);
						crypto_modes.push(['psk',       'WPA-PSK',                     12]);
					}
					else {
						encr.description = _('WPA-Encryption requires wpa_supplicant (for client mode) or hostapd (for AP and ad-hoc mode) to be installed.');
					}

					if (has_ap_sae || has_sta_sae) {
						crypto_modes.push(['sae',       'WPA3-SAE',                     31]);
						crypto_modes.push(['sae-mixed', 'WPA2-PSK/WPA3-SAE Mixed Mode', 30]);
					}

					if (has_ap_wep || has_sta_wep) {
						crypto_modes.push(['wep-open',   _('WEP Open System'), 11]);
						crypto_modes.push(['wep-shared', _('WEP Shared Key'),  10]);
					}

					if (has_ap_eap || has_sta_eap) {
						if (has_ap_eap192 || has_sta_eap192) {
							crypto_modes.push(['wpa3', 'WPA3-EAP', 33]);
							crypto_modes.push(['wpa3-mixed', 'WPA2-EAP/WPA3-EAP Mixed Mode', 32]);
						}

						crypto_modes.push(['wpa2', 'WPA2-EAP', 34]);
						crypto_modes.push(['wpa',  'WPA-EAP',  20]);
					}

					if (has_ap_owe || has_sta_owe) {
						crypto_modes.push(['owe', 'OWE', 1]);
					}

					encr.crypto_support = {
						'ap': {
							'wep-open': has_ap_wep || _('Requires hostapd with WEP support'),
							'wep-shared': has_ap_wep || _('Requires hostapd with WEP support'),
							'psk': has_hostapd || _('Requires hostapd'),
							'psk2': has_hostapd || _('Requires hostapd'),
							'psk-mixed': has_hostapd || _('Requires hostapd'),
							'sae': has_ap_sae || _('Requires hostapd with SAE support'),
							'sae-mixed': has_ap_sae || _('Requires hostapd with SAE support'),
							'wpa': has_ap_eap || _('Requires hostapd with EAP support'),
							'wpa2': has_ap_eap || _('Requires hostapd with EAP support'),
							'wpa3': has_ap_eap192 || _('Requires hostapd with EAP Suite-B support'),
							'wpa3-mixed': has_ap_eap192 || _('Requires hostapd with EAP Suite-B support'),
							'owe': has_ap_owe || _('Requires hostapd with OWE support')
						},
						'sta': {
							'wep-open': has_sta_wep || _('Requires wpa-supplicant with WEP support'),
							'wep-shared': has_sta_wep || _('Requires wpa-supplicant with WEP support'),
							'psk': has_supplicant || _('Requires wpa-supplicant'),
							'psk2': has_supplicant || _('Requires wpa-supplicant'),
							'psk-mixed': has_supplicant || _('Requires wpa-supplicant'),
							'sae': has_sta_sae || _('Requires wpa-supplicant with SAE support'),
							'sae-mixed': has_sta_sae || _('Requires wpa-supplicant with SAE support'),
							'wpa': has_sta_eap || _('Requires wpa-supplicant with EAP support'),
							'wpa2': has_sta_eap || _('Requires wpa-supplicant with EAP support'),
							'wpa3': has_sta_eap192 || _('Requires wpa-supplicant with EAP Suite-B support'),
							'wpa3-mixed': has_sta_eap192 || _('Requires wpa-supplicant with EAP Suite-B support'),
							'owe': has_sta_owe || _('Requires wpa-supplicant with OWE support')
						},
						'adhoc': {
							'wep-open': true,
							'wep-shared': true,
							'psk': has_supplicant || _('Requires wpa-supplicant'),
							'psk2': has_supplicant || _('Requires wpa-supplicant'),
							'psk-mixed': has_supplicant || _('Requires wpa-supplicant'),
						},
						'mesh': {
							'sae': has_sta_sae || _('Requires wpa-supplicant with SAE support')
						},
						'ahdemo': {
							'wep-open': true,
							'wep-shared': true
						},
						'wds': {
							'wep-open': true,
							'wep-shared': true
						}
					};

					encr.crypto_support['ap-wds'] = encr.crypto_support['ap'];
					encr.crypto_support['sta-wds'] = encr.crypto_support['sta'];

					encr.validate = function(section_id, value) {
						var modeopt = this.section.children.filter(function(o) { return o.option == 'mode' })[0],
						    modeval = modeopt.formvalue(section_id),
						    modetitle = modeopt.vallist[modeopt.keylist.indexOf(modeval)],
						    enctitle = this.vallist[this.keylist.indexOf(value)];

						if (value == 'none')
							return true;

						if (!L.isObject(this.crypto_support[modeval]) || !this.crypto_support[modeval].hasOwnProperty(value))
							return _('The selected %s mode is incompatible with %s encryption').format(modetitle, enctitle);

						return this.crypto_support[modeval][value];
					};
				}
				else if (hwtype == 'broadcom') {
					crypto_modes.push(['psk2',     'WPA2-PSK',                    33]);
					crypto_modes.push(['psk+psk2', 'WPA-PSK/WPA2-PSK Mixed Mode', 22]);
					crypto_modes.push(['psk',      'WPA-PSK',                     12]);
					crypto_modes.push(['wep-open',   _('WEP Open System'),        11]);
					crypto_modes.push(['wep-shared', _('WEP Shared Key'),         10]);
				}
				else if (hwtype == 'mtwifi') {
					crypto_modes.push(['sae', 'WPA3-SAE', 31]);
					crypto_modes.push(['owe', 'OWE', 30]);
					if (band != '6g') {
						crypto_modes.push(['psk2', 'WPA2-PSK', 35]);
						crypto_modes.push(['sae-mixed', 'WPA2-PSK/WPA3-SAE Mixed Mode', 30]);
						crypto_modes.push(['psk', 'WPA-PSK', 12]);
						if (ifmode == 'ap') {
							crypto_modes.push(['psk-mixed', 'WPA-PSK/WPA2-PSK Mixed Mode', 22]);
							crypto_modes.push(['wpa2', 'WPA2-Enterprise', 35]);
						}
					}
				}

				if (hwtype != 'mtwifi' || band != '6g')
					crypto_modes.push(['none', _('No Encryption'), 0]);

				crypto_modes.sort(function(a, b) { return b[2] - a[2] });

				for (var i = 0; i < crypto_modes.length; i++) {
					var security_level = (crypto_modes[i][2] >= 30) ? _('strong security')
						: (crypto_modes[i][2] >= 20) ? _('medium security')
							: (crypto_modes[i][2] >= 10) ? _('weak security') : _('open network');

					encr.value(crypto_modes[i][0], '%s (%s)'.format(crypto_modes[i][1], security_level));
				}


				o = ss.taboption('encryption', form.Value, 'auth_server', _('Radius-Authentication-Server'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = hwtype == 'mtwifi' ? 'ip4addr("nomask")' : 'host(0)';
				if (hwtype == 'mtwifi') o.rmempty = false;

				o = ss.taboption('encryption', form.Value, 'auth_port', _('Radius-Authentication-Port'), _('Default %d').format(1812));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = 'port';

				o = ss.taboption('encryption', form.Value, 'auth_secret', _('Radius-Authentication-Secret'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.password = true;
				if (hwtype == 'mtwifi') o.rmempty = false;

				o = ss.taboption('encryption', form.Value, 'acct_server', _('Radius-Accounting-Server'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = 'host(0)';

				o = ss.taboption('encryption', form.Value, 'acct_port', _('Radius-Accounting-Port'), _('Default %d').format(1813));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = 'port';

				o = ss.taboption('encryption', form.Value, 'acct_secret', _('Radius-Accounting-Secret'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.password = true;

				o = ss.taboption('encryption', form.Value, 'dae_client', _('DAE-Client'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = 'host(0)';

				o = ss.taboption('encryption', form.Value, 'dae_port', _('DAE-Port'), _('Default %d').format(3799));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.datatype = 'port';

				o = ss.taboption('encryption', form.Value, 'dae_secret', _('DAE-Secret'));
				add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
				o.rmempty = true;
				o.password = true;


				o = ss.taboption('encryption', form.Value, '_wpa_key', _('Key'));
				o.depends('encryption', 'psk');
				o.depends('encryption', 'psk2');
				o.depends('encryption', 'psk+psk2');
				o.depends('encryption', 'psk-mixed');
				o.depends('encryption', 'sae');
				o.depends('encryption', 'sae-mixed');
				o.datatype = 'wpakey';
				o.rmempty = true;
				o.password = true;
				if (hwtype == 'mtwifi') {
					o.rmempty = false;
					o.validate = function(section_id, value) {
						return mtwifi_key_valid(encr.formvalue(section_id), value) ||
							_('Use a passphrase of 8–63 bytes. WPA-PSK also accepts a 64-digit hexadecimal key.');
					};
				}

				o.cfgvalue = function(section_id) {
					var key = uci.get('wireless', section_id, 'key');
					return /^[1234]$/.test(key) ? null : key;
				};

				o.write = function(section_id, value) {
					uci.set('wireless', section_id, 'key', value);
					uci.unset('wireless', section_id, 'key1');
					uci.unset('wireless', section_id, 'key2');
					uci.unset('wireless', section_id, 'key3');
					uci.unset('wireless', section_id, 'key4');
				};

				if (hwtype == 'mtwifi') {
					o = ss.taboption('encryption', form.Button, '_generate_key', _('Wireless key'));
					o.inputtitle = _('Generate random key');
					['psk', 'psk2', 'psk-mixed', 'sae', 'sae-mixed'].forEach(function(enc) { o.depends('encryption', enc); });
					o.onclick = function(ev, section_id) {
						var random = crypto.getRandomValues(new Uint8Array(24));
						var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
						var key = Array.from(random, function(n) { return alphabet[n & 63]; }).join('');
						this.section.getUIElement(section_id, '_wpa_key').setValue(key);
					};

					o = ss.taboption('encryption', form.DummyValue, '_wifi_qr', _('QR Code'));
					o.depends('mode', 'ap');
					o.renderWidget = function(section_id) {
						var section = this.section;
						var preview = E('div', { 'style': 'max-width:16rem' });
						return E('div', [
							E('button', {
								'type': 'button',
								'class': 'cbi-button cbi-button-button',
								'click': ui.createHandlerFn(this, function() {
									var code = mtwifi_wifi_qr(section.formvalue(section_id, 'encryption'),
										section.formvalue(section_id, 'ssid'), section.formvalue(section_id, '_wpa_key'),
										section.formvalue(section_id, 'hidden') == '1');
									var svg = E(uqr.renderSVG(code, { pixelSize: 4, ecc: 'M' }));
									svg.setAttribute('style', 'max-width:100%;height:auto');
									dom.content(preview, svg);
								})
							}, _('Show Wi-Fi QR code')),
							preview
						]);
					};

					o = ss.taboption('encryption', form.ListValue, 'ieee80211w', _('802.11w Management Frame Protection'));
					o.value('', _('Automatic'));
					o.value('0', _('Disabled'));
					o.value('1', _('Optional'));
					o.value('2', _('Required'));
					['wpa2', 'psk2', 'psk-mixed', 'sae-mixed', 'sae', 'owe'].forEach(function(enc) { o.depends('encryption', enc); });
					o.validate = function(section_id, value) {
						var enc = encr.formvalue(section_id);
						if (!value) return true;
						if (enc == 'sae' || enc == 'owe')
							return value == '2' || _('WPA3 and OWE require management frame protection.');
						if (enc == 'sae-mixed' && value == '0')
							return _('WPA3 transition mode requires at least optional management frame protection.');
						var cipher = this.section.formvalue(section_id, 'cipher');
						return value == '0' || !/^tkip/.test(cipher) ||
							_('Management frame protection requires an AES cipher.');
					};
				}


				o = ss.taboption('encryption', form.ListValue, '_wep_key', _('Used Key Slot'));
				o.depends('encryption', 'wep-open');
				o.depends('encryption', 'wep-shared');
				o.value('1', _('Key #%d').format(1));
				o.value('2', _('Key #%d').format(2));
				o.value('3', _('Key #%d').format(3));
				o.value('4', _('Key #%d').format(4));

				o.cfgvalue = function(section_id) {
					var slot = +uci.get('wireless', section_id, 'key');
					return (slot >= 1 && slot <= 4) ? String(slot) : '';
				};

				o.write = function(section_id, value) {
					uci.set('wireless', section_id, 'key', value);
				};

				for (var slot = 1; slot <= 4; slot++) {
					o = ss.taboption('encryption', form.Value, 'key%d'.format(slot), _('Key #%d').format(slot));
					o.depends('encryption', 'wep-open');
					o.depends('encryption', 'wep-shared');
					o.datatype = 'wepkey';
					o.rmempty = true;
					o.password = true;

					o.write = function(section_id, value) {
						if (value != null && (value.length == 5 || value.length == 13))
							value = 's:%s'.format(value);
						uci.set('wireless', section_id, this.option, value);
					};
				}


				if (hwtype == 'mac80211') {

					// Probe 802.11k support
					o = ss.taboption('encryption', form.Flag, 'ieee80211k', _('802.11k'), _('Enables The 802.11k standard provides information to discover the best available access point'));
					o.depends({ mode: 'ap', encryption: 'wpa' });
					o.depends({ mode: 'ap', encryption: 'wpa2' });
					o.depends({ mode: 'ap-wds', encryption: 'wpa' });
					o.depends({ mode: 'ap-wds', encryption: 'wpa2' });
					o.depends({ mode: 'ap', encryption: 'psk' });
					o.depends({ mode: 'ap', encryption: 'psk2' });
					o.depends({ mode: 'ap', encryption: 'psk-mixed' });
					o.depends({ mode: 'ap-wds', encryption: 'psk' });
					o.depends({ mode: 'ap-wds', encryption: 'psk2' });
					o.depends({ mode: 'ap-wds', encryption: 'psk-mixed' });
					o.depends({ mode: 'ap', encryption: 'sae' });
					o.depends({ mode: 'ap', encryption: 'sae-mixed' });
					o.depends({ mode: 'ap-wds', encryption: 'sae' });
					o.depends({ mode: 'ap-wds', encryption: 'sae-mixed' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'rrm_neighbor_report', _('Enable neighbor report via radio measurements'));
					o.default = o.enabled;
					o.depends({ ieee80211k: '1' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'rrm_beacon_report', _('Enable beacon report via radio measurements'));
					o.default = o.enabled;
					o.depends({ ieee80211k: '1' });
					o.rmempty = true;
					// End of 802.11k options

					// Probe 802.11v support
					o = ss.taboption('encryption', form.Flag, 'ieee80211v', _('802.11v'), _('Enables 802.11v allows client devices to exchange information about the network topology,tating overall improvement of the wireless network.'));
					o.depends({ mode: 'ap', encryption: 'wpa' });
					o.depends({ mode: 'ap', encryption: 'wpa2' });
					o.depends({ mode: 'ap-wds', encryption: 'wpa' });
					o.depends({ mode: 'ap-wds', encryption: 'wpa2' });
					o.depends({ mode: 'ap', encryption: 'psk' });
					o.depends({ mode: 'ap', encryption: 'psk2' });
					o.depends({ mode: 'ap', encryption: 'psk-mixed' });
					o.depends({ mode: 'ap-wds', encryption: 'psk' });
					o.depends({ mode: 'ap-wds', encryption: 'psk2' });
					o.depends({ mode: 'ap-wds', encryption: 'psk-mixed' });
					o.depends({ mode: 'ap', encryption: 'sae' });
					o.depends({ mode: 'ap', encryption: 'sae-mixed' });
					o.depends({ mode: 'ap-wds', encryption: 'sae' });
					o.depends({ mode: 'ap-wds', encryption: 'sae-mixed' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'wnm_sleep_mode', _('extended sleep mode for stations'));
					o.default = o.enabled;
					o.depends({ ieee80211v: '1' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'bss_transition', _('BSS Transition Management'));
					o.default = o.enabled;
					o.depends({ ieee80211v: '1' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.ListValue, 'time_advertisement', _('Time advertisement"'));
					o.depends({ ieee80211v: '1' });
					o.value('0', _('disabled'));
					o.value('2', _('UTC time at which the TSF timer is 0'));
					o.rmempty = true;

					o = ss.taboption('encryption', form.Value, 'time_zone', _('Local time zone as specified in 8.3 of IEEE Std 1003.1-2004'));
					o.depends({ time_advertisement: '2' });
					o.placeholder = 'UTC8';
					o.rmempty = true;
					// End of 802.11v options

					// Probe 802.11r support (and EAP support as a proxy for Openwrt)
					var has_80211r = L.hasSystemFeature('hostapd', '11r') || L.hasSystemFeature('hostapd', 'eap');

					o = ss.taboption('encryption', form.Flag, 'ieee80211r', _('802.11r Fast Transition'), _('Enables fast roaming among access points that belong to the same Mobility Domain'));
					add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
					if (has_80211r)
						add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['psk', 'psk2', 'psk-mixed', 'sae', 'sae-mixed'] });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Value, 'nasid', _('NAS ID'), _('Used for two different purposes: RADIUS NAS ID and 802.11r R0KH-ID. Not needed with normal WPA(2)-PSK.'));
					add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
					o.depends({ ieee80211r: '1' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.Value, 'mobility_domain', _('Mobility Domain'), _('4-character hexadecimal ID'));
					o.depends({ ieee80211r: '1' });
					o.placeholder = '4f57';
					o.datatype = 'and(hexstring,length(4))';
					o.rmempty = true;

					o = ss.taboption('encryption', form.Value, 'reassociation_deadline', _('Reassociation Deadline'), _('time units (TUs / 1.024 ms) [1000-65535]'));
					o.depends({ ieee80211r: '1' });
					o.placeholder = '1000';
					o.datatype = 'range(1000,65535)';
					o.rmempty = true;

					o = ss.taboption('encryption', form.ListValue, 'ft_over_ds', _('FT protocol'));
					o.depends({ ieee80211r: '1' });
					o.value('0', _('FT over the Air'));
					o.value('1', _('FT over DS'));
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'ft_psk_generate_local', _('Generate PMK locally'), _('When using a PSK, the PMK can be automatically generated. When enabled, the R0/R1 key options below are not applied. Disable this to use the R0 and R1 key options.'));
					o.depends({ ieee80211r: '1' });
					o.default = o.enabled;
					o.rmempty = false;

					o = ss.taboption('encryption', form.Value, 'r0_key_lifetime', _('R0 Key Lifetime'), _('minutes'));
					o.depends({ ieee80211r: '1' });
					o.placeholder = '10000';
					o.datatype = 'uinteger';
					o.rmempty = true;

					o = ss.taboption('encryption', form.Value, 'r1_key_holder', _('R1 Key Holder'), _('6-octet identifier as a hex string - no colons'));
					o.depends({ ieee80211r: '1' });
					o.placeholder = '00004f577274';
					o.datatype = 'and(hexstring,length(12))';
					o.rmempty = true;

					o = ss.taboption('encryption', form.Flag, 'pmk_r1_push', _('PMK R1 Push'));
					o.depends({ ieee80211r: '1' });
					o.placeholder = '0';
					o.rmempty = true;

					o = ss.taboption('encryption', form.DynamicList, 'r0kh', _('External R0 Key Holder List'), _('List of R0KHs in the same Mobility Domain. <br />Format: MAC-address,NAS-Identifier,128-bit key as hex string. <br />This list is used to map R0KH-ID (NAS Identifier) to a destination MAC address when requesting PMK-R1 key from the R0KH that the STA used during the Initial Mobility Domain Association.'));
					o.depends({ ieee80211r: '1' });
					o.rmempty = true;

					o = ss.taboption('encryption', form.DynamicList, 'r1kh', _('External R1 Key Holder List'), _ ('List of R1KHs in the same Mobility Domain. <br />Format: MAC-address,R1KH-ID as 6 octets with colons,128-bit key as hex string. <br />This list is used to map R1KH-ID to a destination MAC address when sending PMK-R1 key from the R0KH. This is also the list of authorized R1KHs in the MD that can request PMK-R1 keys.'));
					o.depends({ ieee80211r: '1' });
					o.rmempty = true;
					// End of 802.11r options

					o = ss.taboption('encryption', form.ListValue, 'eap_type', _('EAP-Method'));
					o.value('tls',  'TLS');
					o.value('ttls', 'TTLS');
					o.value('peap', 'PEAP');
					o.value('fast', 'FAST');
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });

					o = ss.taboption('encryption', form.Flag, 'ca_cert_usesystem', _('Use system certificates'), _("Validate server certificate using built-in system CA bundle,<br />requires the \"ca-bundle\" package"));
					o.enabled = '1';
					o.disabled = '0';
					o.default = o.disabled;
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });
					o.validate = function(section_id, value) {
						if (value == '1' && !L.hasSystemFeature('cabundle')) {
							return _("This option cannot be used because the ca-bundle package is not installed.");
						}
						return true;
					};

					o = ss.taboption('encryption', form.FileUpload, 'ca_cert', _('Path to CA-Certificate'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], ca_cert_usesystem: ['0'] });

					o = ss.taboption('encryption', form.Value, 'subject_match', _('Certificate constraint (Subject)'), _("Certificate constraint substring - e.g. /CN=wifi.mycompany.com<br />See `logread -f` during handshake for actual values"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });

					o = ss.taboption('encryption', form.DynamicList, 'altsubject_match', _('Certificate constraint (SAN)'), _("Certificate constraint(s) via Subject Alternate Name values<br />(supported attributes: EMAIL, DNS, URI) - e.g. DNS:wifi.mycompany.com"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });

					o = ss.taboption('encryption', form.DynamicList, 'domain_match', _('Certificate constraint (Domain)'), _("Certificate constraint(s) against DNS SAN values (if available)<br />or Subject CN (exact match)"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });

					o = ss.taboption('encryption', form.DynamicList, 'domain_suffix_match', _('Certificate constraint (Wildcard)'), _("Certificate constraint(s) against DNS SAN values (if available)<br />or Subject CN (suffix match)"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'] });

					o = ss.taboption('encryption', form.FileUpload, 'client_cert', _('Path to Client-Certificate'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['tls'] });

					o = ss.taboption('encryption', form.FileUpload, 'priv_key', _('Path to Private Key'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['tls'] });

					o = ss.taboption('encryption', form.Value, 'priv_key_pwd', _('Password of Private Key'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['tls'] });
					o.password = true;

					o = ss.taboption('encryption', form.ListValue, 'auth', _('Authentication'));
					o.value('PAP', 'PAP');
					o.value('CHAP', 'CHAP');
					o.value('MSCHAP', 'MSCHAP');
					o.value('MSCHAPV2', 'MSCHAPv2');
					o.value('EAP-GTC', 'EAP-GTC');
					o.value('EAP-MD5', 'EAP-MD5');
					o.value('EAP-MSCHAPV2', 'EAP-MSCHAPv2');
					o.value('EAP-TLS', 'EAP-TLS');
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['fast', 'peap', 'ttls'] });

					o.validate = function(section_id, value) {
						var eo = this.section.children.filter(function(o) { return o.option == 'eap_type' })[0],
						    ev = eo.formvalue(section_id);

						if (ev != 'ttls' && (value == 'PAP' || value == 'CHAP' || value == 'MSCHAP' || value == 'MSCHAPV2'))
							return _('This authentication type is not applicable to the selected EAP method.');

						return true;
					};

					o = ss.taboption('encryption', form.Flag, 'ca_cert2_usesystem', _('Use system certificates for inner-tunnel'), _("Validate server certificate using built-in system CA bundle,<br />requires the \"ca-bundle\" package"));
					o.enabled = '1';
					o.disabled = '0';
					o.default = o.disabled;
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });
					o.validate = function(section_id, value) {
						if (value == '1' && !L.hasSystemFeature('cabundle')) {
							return _("This option cannot be used because the ca-bundle package is not installed.");
						}
						return true;
					};

					o = ss.taboption('encryption', form.FileUpload, 'ca_cert2', _('Path to inner CA-Certificate'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'], ca_cert2_usesystem: ['0'] });

					o = ss.taboption('encryption', form.Value, 'subject_match2', _('Inner certificate constraint (Subject)'), _("Certificate constraint substring - e.g. /CN=wifi.mycompany.com<br />See `logread -f` during handshake for actual values"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.DynamicList, 'altsubject_match2', _('Inner certificate constraint (SAN)'), _("Certificate constraint(s) via Subject Alternate Name values<br />(supported attributes: EMAIL, DNS, URI) - e.g. DNS:wifi.mycompany.com"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.DynamicList, 'domain_match2', _('Inner certificate constraint (Domain)'), _("Certificate constraint(s) against DNS SAN values (if available)<br />or Subject CN (exact match)"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.DynamicList, 'domain_suffix_match2', _('Inner certificate constraint (Wildcard)'), _("Certificate constraint(s) against DNS SAN values (if available)<br />or Subject CN (suffix match)"));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.FileUpload, 'client_cert2', _('Path to inner Client-Certificate'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.FileUpload, 'priv_key2', _('Path to inner Private Key'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });

					o = ss.taboption('encryption', form.Value, 'priv_key2_pwd', _('Password of inner Private Key'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], auth: ['EAP-TLS'] });
					o.password = true;

					o = ss.taboption('encryption', form.Value, 'identity', _('Identity'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['fast', 'peap', 'tls', 'ttls'] });

					o = ss.taboption('encryption', form.Value, 'anonymous_identity', _('Anonymous Identity'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['fast', 'peap', 'tls', 'ttls'] });

					o = ss.taboption('encryption', form.Value, 'password', _('Password'));
					add_dependency_permutations(o, { mode: ['sta', 'sta-wds'], encryption: ['wpa', 'wpa2', 'wpa3', 'wpa3-mixed'], eap_type: ['fast', 'peap', 'ttls'] });
					o.password = true;


					if (hwtype == 'mac80211') {
						// ieee802.11w options
						o = ss.taboption('encryption', form.ListValue, 'ieee80211w', _('802.11w Management Frame Protection'), _("Note: Some wireless drivers do not fully support 802.11w. E.g. mwlwifi may have problems"));
						o.value('0', _('Disabled'));
						o.value('1', _('Optional'));
						o.value('2', _('Required'));
						add_dependency_permutations(o, { mode: ['ap', 'ap-wds', 'sta', 'sta-wds'], encryption: ['owe', 'psk2', 'psk-mixed', 'sae', 'sae-mixed', 'wpa2', 'wpa3', 'wpa3-mixed'] });

						o.defaults = {
							'2': [{ encryption: 'sae' }, { encryption: 'owe' }, { encryption: 'wpa3' }, { encryption: 'wpa3-mixed' }],
							'1': [{ encryption: 'sae-mixed'}],
							'0': []
						};

						o.write = function(section_id, value) {
							if (value != this.default)
								return form.ListValue.prototype.write.call(this, section_id, value);
							else
								return form.ListValue.prototype.remove.call(this, section_id);
						};

						o = ss.taboption('encryption', form.Value, 'ieee80211w_max_timeout', _('802.11w maximum timeout'), _('802.11w Association SA Query maximum timeout'));
						o.depends('ieee80211w', '1');
						o.depends('ieee80211w', '2');
						o.datatype = 'uinteger';
						o.placeholder = '1000';
						o.rmempty = true;

						o = ss.taboption('encryption', form.Value, 'ieee80211w_retry_timeout', _('802.11w retry timeout'), _('802.11w Association SA Query retry timeout'));
						o.depends('ieee80211w', '1');
						o.depends('ieee80211w', '2');
						o.datatype = 'uinteger';
						o.placeholder = '201';
						o.rmempty = true;

						o = ss.taboption('encryption', form.Flag, 'wpa_disable_eapol_key_retries', _('Enable key reinstallation (KRACK) countermeasures'), _('Complicates key reinstallation attacks on the client side by disabling retransmission of EAPOL-Key frames that are used to install keys. This workaround might cause interoperability issues and reduced robustness of key negotiation especially in environments with heavy traffic load.'));
						add_dependency_permutations(o, { mode: ['ap', 'ap-wds'], encryption: ['psk2', 'psk-mixed', 'sae', 'sae-mixed', 'wpa2', 'wpa3', 'wpa3-mixed'] });

						if (L.hasSystemFeature('hostapd', 'wps') && L.hasSystemFeature('wpasupplicant')) {
							o = ss.taboption('encryption', form.Flag, 'wps_pushbutton', _('Enable WPS pushbutton, requires WPA(2)-PSK/WPA3-SAE'))
							o.enabled = '1';
							o.disabled = '0';
							o.default = o.disabled;
							o.depends('encryption', 'psk');
							o.depends('encryption', 'psk2');
							o.depends('encryption', 'psk-mixed');
							o.depends('encryption', 'sae');
							o.depends('encryption', 'sae-mixed');
						}
					}
				}
			});
		};

		s.handleRemove = function(section_id, radioNet, ev) {
			var radioName = radioNet.getWifiDeviceName();
			var ifmode = radioNet.getMode();
			var hwtype = uci.get('wireless', radioName, 'type');

			if (hwtype == 'mtwifi' && ifmode == 'ap')
			{
				var wifi_sections = uci.sections('wireless', 'wifi-iface');
				var mbssid_num = 0;

				for (var i = 0; i < wifi_sections.length; i++) {
					if (wifi_sections[i].device == radioName && wifi_sections[i].mode == "ap")
						mbssid_num++;
				}

				if (mbssid_num <= 1)
					return ui.showModal(_('Wireless configuration error'), [
						E('p', _('At least one MBSSID needs to be reserved')),
						E('div', { 'class': 'right' },
						E('button', {
							'class': 'btn',
							'click': ui.hideModal
						}, _('Close')))
					]);
			}

			document.querySelector('.cbi-section-table-row[data-sid="%s"]'.format(section_id)).style.opacity = 0.5;
			return form.TypedSection.prototype.handleRemove.apply(this, [section_id, ev]);
		};

		s.handleScan = function(radioDev, ev) {
			var table = E('table', { 'class': 'table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th col-2 middle center' }, _('Signal')),
					E('th', { 'class': 'th col-4 middle left' }, _('SSID')),
					E('th', { 'class': 'th col-2 middle center hide-xs' }, _('Channel')),
					E('th', { 'class': 'th col-2 middle left hide-xs' }, _('Mode')),
					E('th', { 'class': 'th col-3 middle left hide-xs' }, _('BSSID')),
					E('th', { 'class': 'th col-3 middle left' }, _('Encryption')),
					E('th', { 'class': 'th cbi-section-actions right' }, ' '),
				])
			]);

			var stop = E('button', {
				'class': 'btn',
				'click': L.bind(this.handleScanStartStop, this),
				'style': 'display:none',
				'data-state': 'stop'
			}, _('Stop refresh'));

			cbi_update_table(table, [], E('em', { class: 'spinning' }, _('Starting wireless scan...')));

			var md = ui.showModal(_('Join Network: Wireless Scan'), [
				table,
				E('div', { 'class': 'right' }, [
					stop,
					' ',
					E('button', {
						'class': 'btn',
						'click': L.bind(this.handleScanAbort, this)
					}, _('Dismiss'))
				])
			]);

			md.style.maxWidth = '90%';
			md.style.maxHeight = 'none';

			this.pollFn = L.bind(this.handleScanRefresh, this, radioDev, {}, table, stop);

			poll.add(this.pollFn, 15);
			poll.start();
		};

		s.handleScanRefresh = function(radioDev, scanCache, table, stop) {
			return radioDev.getScanList().then(L.bind(function(results) {
				var rows = [];

				for (var i = 0; i < results.length; i++)
					scanCache[results[i].bssid] = results[i];

				for (var k in scanCache)
					if (scanCache[k].stale)
						results.push(scanCache[k]);

				results.sort(function(a, b) {
					var diff = (b.quality - a.quality) || (a.channel - b.channel);

					if (diff)
						return diff;

					if (a.ssid < b.ssid)
						return -1;
					else if (a.ssid > b.ssid)
						return 1;

					if (a.bssid < b.bssid)
						return -1;
					else if (a.bssid > b.bssid)
						return 1;
				});

				for (var i = 0; i < results.length; i++) {
					var res = results[i],
					    qv = res.quality || 0,
					    qm = res.quality_max || 0,
					    q = (qv > 0 && qm > 0) ? Math.floor((100 / qm) * qv) : 0,
					    s = res.stale ? 'opacity:0.5' : '';

					rows.push([
						E('span', { 'style': s }, render_signal_badge(q, res.signal, res.noise)),
						E('span', { 'style': s }, (res.ssid != null) ? '%h'.format(res.ssid) : E('em', _('hidden'))),
						E('span', { 'style': s }, '%d'.format(res.channel)),
						E('span', { 'style': s }, '%h'.format(res.mode)),
						E('span', { 'style': s }, '%h'.format(res.bssid)),
						E('span', { 'style': s }, '%h'.format(network.formatWifiEncryption(res.encryption))),
						E('div', { 'class': 'right' }, E('button', {
							'class': 'cbi-button cbi-button-action important',
							'click': ui.createHandlerFn(this, 'handleJoin', radioDev, res)
						}, _('Join Network')))
					]);

					res.stale = true;
				}

				cbi_update_table(table, rows);

				stop.disabled = false;
				stop.style.display = '';
				stop.classList.remove('spinning');
			}, this));
		};

		s.handleScanStartStop = function(ev) {
			var btn = ev.currentTarget;

			if (btn.getAttribute('data-state') == 'stop') {
				poll.remove(this.pollFn);
				btn.firstChild.data = _('Start refresh');
				btn.setAttribute('data-state', 'start');
			}
			else {
				poll.add(this.pollFn);
				btn.firstChild.data = _('Stop refresh');
				btn.setAttribute('data-state', 'stop');
				btn.classList.add('spinning');
				btn.disabled = true;
			}
		};

		s.handleScanAbort = function(ev) {
			var md = dom.parent(ev.target, 'div[aria-modal="true"]');
			if (md) {
				md.style.maxWidth = '';
				md.style.maxHeight = '';
			}

			ui.hideModal();
			poll.remove(this.pollFn);

			this.pollFn = null;
		};

		s.handleJoinConfirm = function(radioDev, bss, form, ev) {
			var nameopt = L.toArray(form.lookupOption('name', '_new_'))[0],
			    passopt = L.toArray(form.lookupOption('password', '_new_'))[0],
			    ssidopt = L.toArray(form.lookupOption('ssid', '_new_'))[0],
			    bssidopt = L.toArray(form.lookupOption('bssid', '_new_'))[0],
			    zoneopt = L.toArray(form.lookupOption('zone', '_new_'))[0],
			    replopt = L.toArray(form.lookupOption('replace', '_new_'))[0],
			    nameval = (nameopt && nameopt.isValid('_new_')) ? nameopt.formvalue('_new_') : null,
			    passval = (passopt && passopt.isValid('_new_')) ? passopt.formvalue('_new_') : null,
			    ssidval = (ssidopt && ssidopt.isValid('_new_')) ? ssidopt.formvalue('_new_') : null,
			    bssidval = (bssidopt && bssidopt.isValid('_new_')) ? bssidopt.formvalue('_new_') : null,
			    zoneval = zoneopt ? zoneopt.formvalue('_new_') : null,
			    enc = L.isObject(bss.encryption) ? bss.encryption : null,
			    is_wep = (enc && Array.isArray(enc.wep)),
			    is_psk = (enc && Array.isArray(enc.wpa) && L.toArray(enc.authentication).filter(function(a) { return a == 'psk' }).length > 0),
			    is_sae = (enc && Array.isArray(enc.wpa) && L.toArray(enc.authentication).filter(function(a) { return a == 'sae' }).length > 0);

			var hwtype = radioDev.get('type');
			var mtkSecurity = hwtype == 'mtwifi' &&
				mtwifi_scan_encryption(bss, uci.get('wireless', radioDev.getName(), 'band'));
			if (hwtype == 'mtwifi' && !mtkSecurity)
				throw new Error(_('This network uses an encryption or mode the MTK driver cannot join.'));
			if (nameval == null || (passopt && passval == null))
				return;

			var section_id = null;

			return this.map.save(function() {
				var wifi_sections = uci.sections('wireless', 'wifi-iface');

				if (replopt.formvalue('_new_') == '1') {
					for (var i = 0; i < wifi_sections.length; i++)
						if (wifi_sections[i].device == radioDev.getName())
							uci.remove('wireless', wifi_sections[i]['.name']);
				}

				if (uci.get('wireless', radioDev.getName(), 'disabled') == '1') {
					for (var i = 0; i < wifi_sections.length; i++)
						if (wifi_sections[i].device == radioDev.getName())
							uci.set('wireless', wifi_sections[i]['.name'], 'disabled', '1');

					uci.unset('wireless', radioDev.getName(), 'disabled');
				}

				if (hwtype == 'mtwifi')
				{
					for (var i = 0; i < wifi_sections.length; i++) {
						if (wifi_sections[i].device == radioDev.getName() && wifi_sections[i].mode == "sta") {
							section_id = wifi_sections[i][".name"];
							uci.unset('wireless', section_id, 'disabled');
						}
					}
				}

				if (!section_id) {
					section_id = next_free_sid(wifi_sections.length);
					uci.add('wireless', 'wifi-iface', section_id);
					uci.set('wireless', section_id, 'device', radioDev.getName());
					uci.set('wireless', section_id, 'mode', (bss.mode == 'Ad-Hoc') ? 'adhoc' : 'sta');
				}
				uci.set('wireless', section_id, 'network', nameval);

				if (hwtype == 'mtwifi') {
					uci.unset('wireless', section_id, 'bssid');
					uci.unset('wireless', section_id, 'ieee80211w');
				}
				if (bss.ssid != null) {
					uci.set('wireless', section_id, 'ssid', bss.ssid);

					if (bssidval == '1')
						uci.set('wireless', section_id, 'bssid', bss.bssid);
				}
				else if (bss.bssid != null) {
					uci.set('wireless', section_id, 'bssid', bss.bssid);
				}

				if (ssidval != null)
					uci.set('wireless', section_id, 'ssid', ssidval);

				if (hwtype == 'mtwifi') {
					uci.set('wireless', section_id, 'encryption', mtkSecurity);
					if (passval) uci.set('wireless', section_id, 'key', passval);
					else uci.unset('wireless', section_id, 'key');
				}
				else if (is_sae) {
					uci.set('wireless', section_id, 'encryption', 'sae');
					uci.set('wireless', section_id, 'key', passval);
				}
				else if (is_psk) {
					for (var i = enc.wpa.length - 1; i >= 0; i--) {
						if (enc.wpa[i] == 2) {
							uci.set('wireless', section_id, 'encryption', 'psk2');
							break;
						}
						else if (enc.wpa[i] == 1) {
							uci.set('wireless', section_id, 'encryption', 'psk');
							break;
						}
					}

					uci.set('wireless', section_id, 'key', passval);
				}
				else if (is_wep) {
					uci.set('wireless', section_id, 'encryption', 'wep-open');
					uci.set('wireless', section_id, 'key', '1');
					uci.set('wireless', section_id, 'key1', passval);
				}
				else {
					uci.set('wireless', section_id, 'encryption', 'none');
				}

				return network.addNetwork(nameval, { proto: 'dhcp' }).then(function(net) {
					firewall.deleteNetwork(net.getName());

					var zonePromise = zoneval
						? firewall.getZone(zoneval).then(function(zone) { return zone || firewall.addZone(zoneval) })
						: Promise.resolve();

					return zonePromise.then(function(zone) {
						if (zone)
							zone.addNetwork(net.getName());
					});
				});
			}).then(L.bind(function() {
				ui.showModal(null, E('p', { 'class': 'spinning' }, [ _('Loading data…') ]));

				return this.renderMoreOptionsModal(section_id);
			}, this));
		};

		s.handleJoin = function(radioDev, bss, ev) {
			var hwtype = radioDev.get('type');
			var mtkSecurity = hwtype == 'mtwifi' &&
				mtwifi_scan_encryption(bss, uci.get('wireless', radioDev.getName(), 'band'));
			if (hwtype == 'mtwifi' && !mtkSecurity)
				throw new Error(_('This network uses an encryption or mode the MTK driver cannot join.'));
			poll.remove(this.pollFn);

			var m2 = new form.Map('wireless'),
			    s2 = m2.section(form.NamedSection, '_new_'),
			    enc = L.isObject(bss.encryption) ? bss.encryption : null,
			    is_wep = (enc && Array.isArray(enc.wep)),
			    is_psk = (enc && Array.isArray(enc.wpa) && L.toArray(enc.authentication).some(function(a) { return a == 'psk' || a == 'sae' })),
			    replace, passphrase, name, bssid, zone;
			if (mtkSecurity) {
				is_wep = false;
				is_psk = /^(psk2?|sae)$/.test(mtkSecurity);
			}

			var nameUsed = function(name) {
				var s = uci.get('network', name);
				if (s != null && s['.type'] != 'interface')
					return true;

				var net = (s != null) ? network.instantiateNetwork(name) : null;
				return (net != null && !net.isEmpty());
			};

			s2.render = function() {
				return Promise.all([
					{},
					this.renderUCISection('_new_')
				]).then(this.renderContents.bind(this));
			};

			if (bss.ssid == null) {
				name = s2.option(form.Value, 'ssid', _('Network SSID'), _('The correct SSID must be manually specified when joining a hidden wireless network'));
				name.rmempty = false;
			};

			replace = s2.option(form.Flag, 'replace', _('Replace wireless configuration'), _('Check this option to delete the existing networks from this radio.'));

			name = s2.option(form.Value, 'name', _('Name of the new network'), _('The allowed characters are: <code>A-Z</code>, <code>a-z</code>, <code>0-9</code> and <code>_</code>'));
			name.datatype = 'uciname';
			name.default = 'wwan';
			name.rmempty = false;
			name.validate = function(section_id, value) {
				if (nameUsed(value))
					return _('The network name is already used');

				return true;
			};

			for (var i = 2; nameUsed(name.default); i++)
				name.default = 'wwan%d'.format(i);

			if (is_wep || is_psk) {
				passphrase = s2.option(form.Value, 'password', is_wep ? _('WEP passphrase') : _('WPA passphrase'), _('Specify the secret encryption key here.'));
				passphrase.datatype = is_wep ? 'wepkey' : 'wpakey';
				passphrase.password = true;
				passphrase.rmempty = false;
				if (mtkSecurity) passphrase.validate = function(section_id, key) {
					return mtwifi_key_valid(mtkSecurity, key) || _('Enter a valid wireless key.');
				};
			}

			if (bss.ssid != null) {
				bssid = s2.option(form.Flag, 'bssid', _('Lock to BSSID'), _('Instead of joining any network with a matching SSID, only connect to the BSSID <code>%h</code>.').format(bss.bssid));
				bssid.default = '0';
			}

			zone = s2.option(widgets.ZoneSelect, 'zone', _('Create / Assign firewall-zone'), _('Choose the firewall zone you want to assign to this interface. Select <em>unspecified</em> to remove the interface from the associated zone or fill out the <em>custom</em> field to define a new zone and attach the interface to it.'));
			zone.default = 'wan';

			return m2.render().then(L.bind(function(nodes) {
				ui.showModal(_('Joining Network: %q').replace(/%q/, '"%h"'.format(bss.ssid)), [
					nodes,
					E('div', { 'class': 'right' }, [
						E('button', {
							'class': 'btn',
							'click': ui.hideModal
						}, _('Cancel')), ' ',
						E('button', {
							'class': 'cbi-button cbi-button-positive important',
							'click': ui.createHandlerFn(this, 'handleJoinConfirm', radioDev, bss, m2)
						}, _('Submit'))
					])
				], 'cbi-modal').querySelector('[id="%s"] input[class][type]'.format((passphrase || name).cbid('_new_'))).focus();
			}, this));
		};

		s.handleAdd = function(radioDev, ev) {
			var hwtype = radioDev.get('type');

			if (hwtype == 'mtwifi')
			{
				var wifi_sections = uci.sections('wireless', 'wifi-iface');
				var mbssid_num = 0;
				var max_mbssid_num = 16;

				for (var i = 0; i < wifi_sections.length; i++) {
					if (wifi_sections[i].device == radioDev.getName() && wifi_sections[i].mode == "ap")
						mbssid_num++;
				}

				if (mbssid_num >= max_mbssid_num)
					return ui.showModal(_('Wireless configuration error'), [
						E('p', _('The number of MBSSID has reached the maximum')),
						E('p', _('Please delete the existing MBSSID and try again.')),
						E('div', { 'class': 'right' },
						E('button', {
							'class': 'btn',
							'click': ui.hideModal
						}, _('Close')))
					]);
			}

			var section_id = next_free_sid(uci.sections('wireless', 'wifi-iface').length);

			uci.unset('wireless', radioDev.getName(), 'disabled');

			uci.add('wireless', 'wifi-iface', section_id);
			uci.set('wireless', section_id, 'device', radioDev.getName());
			uci.set('wireless', section_id, 'mode', 'ap');
			uci.set('wireless', section_id, 'ssid', 'ImmortalWrt');
			uci.set('wireless', section_id, 'encryption',
				hwtype == 'mtwifi' && uci.get('wireless', radioDev.getName(), 'band') == '6g' ? 'owe' : 'none');

			this.addedSection = section_id;
			return this.renderMoreOptionsModal(section_id);
		};

		o = s.option(form.DummyValue, '_badge');
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var inst = this.section.lookupRadioOrNetwork(section_id),
			    node = E('div', { 'class': 'center' });

			if (inst.getWifiNetworks)
				node.appendChild(render_radio_badge(inst));
			else
				node.appendChild(render_network_badge(inst));

			return node;
		};

		o = s.option(form.DummyValue, '_stat');
		o.modalonly = false;
		o.textvalue = function(section_id) {
			var inst = this.section.lookupRadioOrNetwork(section_id);

			if (inst.getWifiNetworks)
				return render_radio_status(inst, this.section.wifis.filter(function(e) {
					return (e.getWifiDeviceName() == inst.getName());
				}));
			else
				return render_network_status(inst);
		};

		return m.render().then(L.bind(function(m, nodes) {
			var target = new URLSearchParams(location.search).get('mlo_security');
			if (target && /^[\w]+$/.test(target) && uci.get('wireless', target, '.type') == 'wifi-iface') {
				requestAnimationFrame(function() {
					m.children[0].renderMoreOptionsModal(target).then(function() {
						var tab = document.querySelector('#modal_overlay li[data-tab="encryption"] a');
						if (tab) tab.click();
						var field = document.getElementById('widget.cbid.wireless.' + target + '._wpa_key');
						if (field) field.focus();
					}).catch(function(e) { ui.addNotification(null, E('p', {}, e.message)); });
				});
			}
			poll.add(L.bind(function() {
				var section_ids = m.children[0].cfgsections(),
				    tasks = [
					network.getHostHints(),
					stationHints.fetch(),
					network.getWifiDevices()
				    ];

				for (var i = 0; i < section_ids.length; i++) {
					var row = nodes.querySelector('.cbi-section-table-row[data-sid="%s"]'.format(section_ids[i])),
					    dsc = row.querySelector('[data-name="_stat"] > div'),
					    btns = row.querySelectorAll('.cbi-section-actions button');

					if (dsc.getAttribute('restart') == '') {
						dsc.setAttribute('restart', '1');
						tasks.push(fs.exec('/sbin/wifi', ['up', section_ids[i]]).catch(function(e) {
							ui.addNotification(null, E('p', e.message));
						}));
					}
					else if (dsc.getAttribute('restart') == '1') {
						dsc.removeAttribute('restart');
						btns[0].classList.remove('spinning');
						btns[0].disabled = false;
					}
				}

				return Promise.all(tasks)
					.then(L.bind(function(hosts_stationhints_radios) {
						var tasks = [];

						for (var i = 0; i < hosts_stationhints_radios[2].length; i++)
							tasks.push(hosts_stationhints_radios[2][i].getWifiNetworks());

						return Promise.all(tasks).then(function(data) {
							hosts_stationhints_radios[3] = [];

							for (var i = 0; i < data.length; i++)
								hosts_stationhints_radios[3].push.apply(hosts_stationhints_radios[3], data[i]);

							return hosts_stationhints_radios;
						});
					}, network))
					.then(L.bind(function(hosts_stationhints_radios_wifis) {
						var tasks = [];

						for (var i = 0; i < hosts_stationhints_radios_wifis[3].length; i++)
							tasks.push(hosts_stationhints_radios_wifis[3][i].getAssocList());

						return Promise.all(tasks).then(async function(data) {
							if (stationHints.supplement)
								await stationHints.supplement(hosts_stationhints_radios_wifis[1], hosts_stationhints_radios_wifis[3], data);
							hosts_stationhints_radios_wifis[4] = [];

							for (var i = 0; i < data.length; i++) {
								var wifiNetwork = hosts_stationhints_radios_wifis[3][i],
								    radioDev = hosts_stationhints_radios_wifis[2].filter(function(d) { return d.getName() == wifiNetwork.getWifiDeviceName() })[0];

								for (var j = 0; j < data[i].length; j++)
									hosts_stationhints_radios_wifis[4].push(Object.assign({ radio: radioDev, network: wifiNetwork }, data[i][j]));
							}

							return hosts_stationhints_radios_wifis;
						});
					}, network))
					.then(L.bind(this.poll_status, this, nodes));
			}, this), 5);

			var table = E('table', { 'class': 'table assoclist', 'id': 'wifi_assoclist_table' }, [
				E('tr', { 'class': 'tr table-titles' }, [
					E('th', { 'class': 'th nowrap' }, _('Network')),
					E('th', { 'class': 'th hide-xs' }, _('MAC address')),
					E('th', { 'class': 'th' }, _('Host')),
					E('th', { 'class': 'th' }, _('Signal / Noise')),
					E('th', { 'class': 'th' }, _('RX Rate / TX Rate')),
					E('th', { 'class': 'th' }, _('Uptime'))
				])
			]);

			cbi_update_table(table, [], E('em', { 'class': 'spinning' }, _('Collecting data...')))

						return E([ nodes, E('h3', _('Associated Stations')), table ]);
		}, this, m));
	},

});
