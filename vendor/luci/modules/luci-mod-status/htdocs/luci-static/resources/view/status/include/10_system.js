'use strict';
'require baseclass';
'require fs';
'require rpc';

var callLuciVersion = rpc.declare({
	object: 'luci',
	method: 'getVersion'
});

var callSystemBoard = rpc.declare({
	object: 'system',
	method: 'board'
});

var callSystemInfo = rpc.declare({
	object: 'system',
	method: 'info'
});

var callCPUBench = rpc.declare({
	object: 'luci',
	method: 'getCPUBench'
});

// Old RPC versions put arbitrary popen errors in cpuinfo. Accept the
// R4 helper's complete record or the kernel architecture. Keep other
// boards' own CPU formats and the existing status layout.
function cpuDescription(info, board) {
	var cpu = typeof (info && info.cpuinfo) == 'string' ? info.cpuinfo.trim() : '';
	var system = typeof (board && board.system) == 'string' ? board.system.trim() : '';
	var r4 = /^bananapi,bpi-r4(?:$|-)/.test(board && board.board_name) ||
		/^Banana Pi BPI-R4\b/i.test(board && board.model);
	var record = /^[^?\r\n]+ x [1-9]\d*(?:C [1-9]\d*T)?(?: \([^()\r\n]*\))?$/;
	var arm = /^(?:ARMv8 Processor rev \d+(?: \(v8l\))?|(?:ARM )?Cortex-A[1-9]\d{0,2}|aarch64|arm64)(?: x ([1-9]\d*))?(?: \(([1-9]\d*)MHz\))?$/i.exec(cpu);

	// Older RPCs may return kHz labelled as MHz. MT7988 has four cores.
	if (arm && (!arm[1] || +arm[1] <= (r4 ? 4 : 4096)) && (!arm[2] || +arm[2] <= 10000))
		return cpu;
	if (!arm && !r4 && !/^ARMv8 Processor rev \d+/.test(system) && record.test(cpu))
		return cpu;
	return system && !/^\?/.test(system) ? system : '';
}

var callCPUInfo = rpc.declare({
	object: 'luci',
	method: 'getCPUInfo'
});

var callCPUUsage = rpc.declare({
	object: 'luci',
	method: 'getCPUUsage',
	reject: true,
	nobatch: true
});

var queryTemperature = rpc.declare({
	object: 'luci',
	method: 'getTempInfo',
	reject: true,
	nobatch: true
});

var callAccelerationStatus = rpc.declare({
	object: 'router.status',
	method: 'getAccelerationStatus',
	nobatch: true
});


// LuCI replaces the whole table on a successful poll. The three optional
// RPCs have independent lifetimes and can finish between table renders.
var live;
function systemSamples(board, uptime, r4) {
	var identity = JSON.stringify([board.board_name, board.hostname, board.release?.revision]);
	if (live && (!board.board_name || !Number.isSafeInteger(uptime))) return live;
	if (live && (live.identity !== identity || uptime < live.uptime))
		live.stop();
	if (live) {
		live.uptime = uptime;
		live.refresh();
		return live;
	}

	var cpu = E('span'), temp = E('span');
	var ppe = E('span', { style: 'display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis' });
	var temperatures = new Map(), checkedPPE, lastPPE, cpuCache;
	var slots = [], stopped = false, suspended = false, paused = false;
	// Keep the last measured values across a full refresh in this tab only.
	// Board identity and boot epoch prevent reusing another router/boot's values.
	var key = 'luci-r4-overview-samples-v1', origin = performance.timeOrigin;
	var boot = board.board_name && board.hostname && Number.isSafeInteger(uptime) && uptime >= 0 ?
		origin + performance.now() - uptime * 1000 : null;
	var cached = {};
	try {
		var saved = JSON.parse(sessionStorage.getItem(key) || 'null');
		if (boot !== null && saved && saved.identity === identity &&
		    Number.isFinite(saved.boot) && Math.abs(saved.boot - boot) < 5000 &&
		    Number.isSafeInteger(saved.uptime) && uptime >= saved.uptime &&
		    saved.rows && typeof saved.rows === 'object')
			cached = saved.rows;
	} catch (_) {}
	// Persist typed measurements, rather than rendered placeholders. A full
	// reload can merge fresh per-radio values with the retained radio samples.
	function persist() {
		if (boot === null || stopped) return;
		try {
			sessionStorage.setItem(key, JSON.stringify({
				identity: identity, boot: boot, uptime: view.uptime,
				rows: {
					cpu: cpuCache && { text: cpuCache.text, at: origin + cpuCache.at },
					temp: Array.from(temperatures, function(pair) {
						return [pair[0], { ...pair[1], at: origin + pair[1].at }];
					}),
					ppe: lastPPE && { ...lastPPE, at: origin + lastPPE.at,
						deadline: origin + lastPPE.deadline }
				}
			}));
		} catch (_) {}
	}
	function validSavedTime(at) {
		return Number.isFinite(at) && boot !== null &&
			at >= boot - 5000 && at <= origin + performance.now();
	}
	if (cached.cpu && validSavedTime(cached.cpu.at) &&
	    /^(?:100|0|[1-9][0-9]?|<1|>99)%$/.test(cached.cpu.text)) {
		var at = cached.cpu.at - origin;
		cpuCache = { text: cached.cpu.text, at: at, until: at + 8000, stale: true };
	}
	if (Array.isArray(cached.temp) && cached.temp.length <= 32)
		cached.temp.forEach(function(pair) {
			if (Array.isArray(pair) && pair.length === 2 &&
			    typeof pair[0] === 'string' && /^(?:CPU|#wifi|(?:2\.4G|5G|6G|[a-zA-Z][\w.-]{0,14}):)$/.test(pair[0]) &&
			    pair[1] && typeof pair[1].value === 'string' &&
			    pair[1].value.length <= 192 && Number.isFinite(pair[1].order) &&
			    validSavedTime(pair[1].at))
				temperatures.set(pair[0], { ...pair[1], at: pair[1].at - origin });
		});
	if (cached.ppe && validSavedTime(cached.ppe.at) &&
	    Number.isSafeInteger(cached.ppe.sampled) && cached.ppe.sampled >= 0 &&
	    Number.isFinite(cached.ppe.deadline) &&
	    cached.ppe.deadline >= cached.ppe.at && cached.ppe.deadline <= cached.ppe.at + 21000 &&
	    /^PPE IPv4: \d+ · IPv6: \d+$/.test(cached.ppe.text))
		lastPPE = { ...cached.ppe, at: cached.ppe.at - origin,
			deadline: cached.ppe.deadline - origin, stale: true };
	var view = live = { identity, uptime, cpu, temp, ppe, refresh, stop };

	function visible() {
		return !stopped && !suspended && !document.hidden && cpu.isConnected;
	}

	function schedule(node, call, timeout, accept, paint) {
		var timer, expiry, generation = 0, pending = false, next = 0, retry = true;
		function draw() {
			clearTimeout(expiry);
			var deadline = paint(node);
			if (!suspended && !stopped && Number.isFinite(deadline))
				expiry = setTimeout(draw, Math.max(1, Math.ceil(deadline - performance.now())));
		}
		function pause() {
			generation++;
			pending = false;
			clearTimeout(timer);
			clearTimeout(expiry);
			draw();
			next = 0;
		}
		function run() {
			if (stopped || suspended || document.hidden || pending || performance.now() < next) return;
			clearTimeout(timer);
			var seq = ++generation, started = performance.now(), limit;
			pending = true;
			Promise.race([
				Promise.resolve().then(function() { return call(); }).catch(function() { return null; }),
				new Promise(function(resolve) { limit = setTimeout(resolve, timeout, null); })
			]).then(function(reply) {
				clearTimeout(limit);
				if (seq !== generation) return;
				pending = false;
				var delay = accept(reply || {}, started);
				draw();
				// Retry one cold read, then fall back to the normal cadence.
				var wait = delay && retry ? delay : 5000;
				retry = !delay || !retry;
				next = performance.now() + wait;
				timer = setTimeout(function tick() {
					if (!cpu.isConnected) { stop(); return; }
					if (!cpu.getClientRects().length) {
						timer = setTimeout(tick, 5000);
						return;
					}
					if (visible()) {
						if (next > performance.now())
							timer = setTimeout(tick, Math.ceil(next - performance.now()));
						else run();
					}
				}, wait);
			});
		}
		node.textContent = _('Sampling…');
		draw();
		slots.push({ run, pause, draw });
	}
	function refresh() {
		slots.forEach(function(slot) { slot.run(); });
	}
	function pause() {
		suspended = true;
		slots.forEach(function(slot) { slot.pause(); });
	}
	function pollStopped() {
		paused = true;
		pause();
	}
	function pollStarted() {
		paused = false;
		if (suspended) resume();
	}
	function resume() {
		if (document.hidden || paused) { pause(); return; }
		if (!cpu.isConnected) { stop(); return; }
		if (!suspended) return;
		suspended = false;
		slots.forEach(function(slot) { slot.draw(); });
		refresh();
	}
	function stop() {
		if (stopped) return;
		stopped = true;
		pause();
		document.removeEventListener('poll-stop', pollStopped);
		document.removeEventListener('poll-start', pollStarted);
		document.removeEventListener('visibilitychange', resume);
		window.removeEventListener('pagehide', pause);
		window.removeEventListener('pageshow', resume);
		live = null;
	}
	function show(node, text, stale) {
		if (text) node.textContent = text;
		node.title = stale ? _('Last sample') : '';
	}
	schedule(cpu, callCPUUsage, 2500, function(reply, started) {
		var value = reply.cpuusage;
		if (reply.state === 'warming') { if (cpuCache) cpuCache.stale = true; return 350; }
		if (typeof value === 'string' && /^(?:100|0|[1-9][0-9]?|<1|>99)%$/.test(value) &&
		    Number.isSafeInteger(reply.age_ms) && reply.age_ms >= 0 &&
		    ['fresh', 'cached', 'unavailable'].includes(reply.state)) {
			var at = started - reply.age_ms;
			if (!cpuCache || at >= cpuCache.at)
				cpuCache = { text: value, at: at, until: at + 8000, stale: reply.state !== 'fresh' };
		}
		else if (cpuCache)
			cpuCache.stale = true;
	}, function(node) {
		if (!cpuCache) return;
		var stale = cpuCache.stale || cpuCache.until <= performance.now() || suspended;
		show(node, cpuCache.text, stale);
		if (stale) node.title += ': ' + new Date(origin + cpuCache.at).toLocaleString();
		persist();
		return cpuCache.until > performance.now() ? cpuCache.until : undefined;
	});

	var tempStarted = performance.now();
	function acceptTemperature(reply, started) {
		tempStarted = started;
		var legacyAge = reply?.age_ms ?? 0;
		var cpuAge = reply?.cpu_age_ms ?? legacyAge;
		var wifiAge = reply?.wifi_age_ms ?? legacyAge;
		var text = typeof reply?.tempinfo === 'string' ? reply.tempinfo.trim() : '';
		function validAge(age) {
			return Number.isSafeInteger(age) && age >= 0 && age < 15000;
		}
		function validValue(value) {
			return /^-?\d{1,3}(?:\.\d{1,2})?°C$/.test(value) &&
			    parseFloat(value) >= -50 && parseFloat(value) <= 150;
		}
		function save(key, value, order, at) {
			if (!temperatures.has(key) || at >= temperatures.get(key).at)
				temperatures.set(key, { value: value, at: at, order: order });
		}
		if (!text || text.length > 256) return;
		var parts = text.split(/,\s*/);
		if (parts[0].startsWith('CPU: ')) {
			var cpu = parts.shift().slice(5).trim();
			if (validAge(cpuAge) && validValue(cpu))
				save('CPU', cpu, 0, started - cpuAge);
		}
		if (!parts[0]?.startsWith('WiFi: ') || !validAge(wifiAge)) return;
		var radios = [], labels = new Set(), grouped = false;
		parts[0].slice(6).trim().split(/\s+/).forEach(function(word, i) {
			var pair = /^((?:2\.4G|5G|6G|[a-zA-Z][\w.-]{0,14}):)?(.+)$/.exec(word);
			if (!pair || !validValue(pair[2])) return;
			if (!pair[1] || labels.has(pair[1])) grouped = true;
			labels.add(pair[1]);
			radios.push({ label: pair[1], value: pair[2], order: parseFloat(pair[1]) || (10 + i) });
		});
		if (!radios.length) return;
		var at = started - wifiAge;
		if (grouped || temperatures.has('#wifi')) {
			// Anonymous or duplicate labels have no stable identity. Replace
			// their whole snapshot rather than merging positions across polls.
			for (var [key, entry] of temperatures)
				if (key !== 'CPU' && entry.at > at) return;
			for (var key of temperatures.keys())
				if (key !== 'CPU') temperatures.delete(key);
		}
		if (grouped)
			save('#wifi', radios.map(function(r) { return (r.label || '') + r.value; }).join(' '), 10, at);
		else
			radios.forEach(function(r) { save(r.label, r.value, r.order, at); });
	}

	function paintTemperature(node) {
		var now = performance.now(), next = Infinity, stale = false;
		var cpu = '', wifi = [], oldest = Infinity;
		temperatures.forEach(function(entry, key) {
			oldest = Math.min(oldest, entry.at);
			var until = entry.at + 15000;
			if (until > now) next = Math.min(next, until);
			if (until <= now || entry.at < tempStarted || suspended) stale = true;
			if (key === 'CPU') cpu = 'CPU: ' + entry.value;
			else wifi.push({ order: entry.order, text: (key[0] === '#' ? '' : key) + entry.value });
		});
		wifi.sort(function(a, b) { return a.order - b.order; });
		var radios = wifi.map(function(w) { return w.text; }).join(' ');
		var text = [cpu, radios && 'WiFi: ' + radios].filter(Boolean).join(', ');
		if (text) {
			show(node, text, stale);
			if (stale) node.title += ': ' + new Date(origin + oldest).toLocaleString();
			persist();
		}
		return next;
	}

	if (r4)
		schedule(temp, queryTemperature, 6500, acceptTemperature, paintTemperature);

	schedule(ppe, callAccelerationStatus, 2500, function(s, started) {
		var checked = s.checked_uptime;
		var validClock = Number.isSafeInteger(checked) && checked >= 0;
		var reset = validClock && (checked < checkedPPE || (lastPPE && checked < lastPPE.sampled));
		if (reset || s.coverage === 'clock_reset') {
			lastPPE = null;
			ppe.textContent = _('Sampling…');
			ppe.title = '';
			persist();
		}
		if (validClock)
			checkedPPE = checked;

		// The RPC validates the snapshot after reading it. Legacy backends
		// also enforce the TTL, but do not report the validation time.
		var sampled = s.sampled_uptime;
		var age = validClock ? checked - sampled : 0;
		var p = s.ppe || {};
		var valid = s.schema === 1 && s.available === true &&
			Number.isSafeInteger(sampled) && sampled >= 0 &&
			(checked === undefined || validClock) && age >= 0 && age <= 20 &&
			p.available === true && p.unit === 'bound_table_entries' &&
			[p.ipv4, p.ipv6, p.other, p.bound, p.capacity].every(function(n) {
				return Number.isSafeInteger(n) && n >= 0;
			}) && p.capacity > 0 && p.capacity <= 196608 &&
			p.ipv4 + p.ipv6 + p.other === p.bound && p.bound <= p.capacity;

		if (valid && (!lastPPE || sampled >= lastPPE.sampled)) {
			var deadline = started + (21 - age) * 1000;
			if (lastPPE && lastPPE.sampled === sampled) {
				lastPPE.deadline = Math.min(deadline, lastPPE.deadline);
			} else {
				lastPPE = { sampled, at: started - age * 1000, deadline,
					text: 'PPE IPv4: %d · IPv6: %d'.format(p.ipv4, p.ipv6) };
			}
		} else {
			if (lastPPE) lastPPE.stale = true;
			if (['no_sample', 'stale', 'clock_reset'].includes(s.coverage)) return 2200;
		}
	}, function(node) {
		if (!lastPPE) return;
		var stale = lastPPE.stale || lastPPE.deadline <= performance.now() || suspended;
		show(node, lastPPE.text, stale);
		if (stale) node.title += ': ' + new Date(origin + lastPPE.at).toLocaleString();
		persist();
		return lastPPE.deadline > performance.now() ? lastPPE.deadline : undefined;
	});
	document.addEventListener('poll-stop', pollStopped);
	document.addEventListener('poll-start', pollStarted);
	document.addEventListener('visibilitychange', resume);
	window.addEventListener('pagehide', pause);
	window.addEventListener('pageshow', resume);
	if (document.hidden) pause();
	else refresh();
	return view;
}

return baseclass.extend({
	title: _('System'),

	load: function() {
		var board = L.resolveDefault(callSystemBoard(), {});
		var isR4 = board.then(function(b) { return b.board_name === 'bananapi,bpi-r4'; });
		var callTempInfo = function() {
			return isR4.then(function(r4) { return r4 ? {} : queryTemperature(); });
		};
		return Promise.all([
			board,
			L.resolveDefault(callSystemInfo(), {}),
			L.resolveDefault(callCPUBench(), {}),
			L.resolveDefault(callCPUInfo(), {}),
			isR4,
			L.resolveDefault(callTempInfo(), {}),
			L.resolveDefault(callLuciVersion(), { revision: _('unknown version'), branch: 'LuCI' })
		]);
	},

	render: function(data) {
		var boardinfo   = data[0],
		    systeminfo  = data[1],
		    cpubench    = data[2],
		    cpuinfo     = data[3],
		    samples     = systemSamples(boardinfo, systeminfo.uptime, data[4]),
		    tempinfo    = data[5],
		    luciversion = data[6];

		luciversion = luciversion.branch + ' ' + luciversion.revision;

		var datestr = null;

		if (systeminfo.localtime) {
			var date = new Date(systeminfo.localtime * 1000);

			datestr = '%04d-%02d-%02d %02d:%02d:%02d'.format(
				date.getUTCFullYear(),
				date.getUTCMonth() + 1,
				date.getUTCDate(),
				date.getUTCHours(),
				date.getUTCMinutes(),
				date.getUTCSeconds()
			);
		}

		var fields = [
			_('Hostname'),         boardinfo.hostname,
			_('Model'),            boardinfo.model + cpubench.cpubench,
			_('Architecture'),     cpuDescription(cpuinfo, boardinfo),
			_('Target Platform'),  (L.isObject(boardinfo.release) ? boardinfo.release.target : ''),
			_('Firmware Version'), (L.isObject(boardinfo.release) ? boardinfo.release.description + ' / ' : '') + (luciversion || ''),
			_('Kernel Version'),   boardinfo.kernel,
			_('Local Time'),       datestr,
			_('Uptime'),           systeminfo.uptime ? '%t'.format(systeminfo.uptime) : null,
			_('Load Average'),     Array.isArray(systeminfo.load) ? '%.2f, %.2f, %.2f'.format(
				systeminfo.load[0] / 65535.0,
				systeminfo.load[1] / 65535.0,
				systeminfo.load[2] / 65535.0
			) : null,
			_('CPU usage (%)'),    samples.cpu,
			_('Hardware acceleration engines'), samples.ppe
		];

		if (data[4])
			tempinfo = { tempinfo: samples.temp };
		if (tempinfo.tempinfo) {
			fields.splice(6, 0, _('Temperature'));
			fields.splice(7, 0, tempinfo.tempinfo);
		}

		var table = E('table', { 'class': 'table' });

		for (var i = 0; i < fields.length; i += 2) {
			table.appendChild(E('tr', { 'class': 'tr' }, [
				E('td', { 'class': 'td left', 'width': '33%' }, [ fields[i] ]),
				E('td', { 'class': 'td left' }, [ (fields[i + 1] != null) ? fields[i + 1] : '?' ])
			]));
		}

		return table;
	}
});
