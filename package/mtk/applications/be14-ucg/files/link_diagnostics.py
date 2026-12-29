"""Local manual samples only. No dependency on Inform state or its cadence."""

from contextlib import ExitStack
from pathlib import Path
import fcntl
import hashlib
import json
import os
import re
import socket
import stat
import subprocess
import time

import native_collect
from mlo_identity import PeerRecords, _COUNTERS, runtime_abi
from radio_stats import _SURVEY_ABI, passive_ready, passive_sample


_LIMIT = 32
_MAX_CACHE = 16384
_MAX_INTERVAL = 120
_MAX_READ = 2.5
_ERRORS = (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError, subprocess.SubprocessError)


def _digest(fields):
    return hashlib.sha256(json.dumps(fields, separators=(",", ":"), sort_keys=True).encode()).hexdigest()


def _baseline(stack, iface, now):
    """Lock only this BSS. A failed/interrupted sample breaks continuity."""
    try:
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if not re.fullmatch(r"[0-9a-f-]{36}", boot):
            return None, {}, {}
        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open("/var/run/be14-mlo-diagnostics-" + iface + ".json", flags, 0o600)
        cache = stack.enter_context(os.fdopen(fd, "r+b"))
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            return None, {}, {}
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        data = cache.read(_MAX_CACHE + 1)
        cache.seek(0)
        cache.truncate()
    except OSError:
        return None, {}, {}
    previous = {}
    try:
        old = json.loads(data) if data and len(data) <= _MAX_CACHE else {}
        if (isinstance(old, dict) and old.get("boot") == boot and type(old.get("at")) in (float, int)
                and 0 <= now - old["at"] <= _MAX_INTERVAL and isinstance(old.get("links"), dict)):
            previous = old
    except (ValueError, OverflowError, RecursionError):
        pass
    return cache, previous, {"boot": boot, "at": now, "links": {}}


def _ubus(obj, method, **args):
    raw = subprocess.check_output(["/bin/ubus", "-S", "-t", "1", "call", obj, method, json.dumps(args)],
                                  timeout=0.45, stderr=subprocess.DEVNULL)
    reply = json.loads(raw)
    if not isinstance(reply, dict):
        raise ValueError("invalid ubus response")
    return reply


def _phy_rates(iface):
    """Directional PHY samples in kbps. Ignore the shared MSDU counters."""
    rates = {}
    try:
        for sta in _ubus("iwinfo", "assoclist", device=iface)["results"]:
            mac = sta["mac"].lower()
            if mac in rates or len(rates) >= 544:
                return {}
            rates[mac] = {}
            for direction in ("rx", "tx"):
                sample = sta.get(direction) or {}
                rate = sample.get("rate")
                modes = sum(sample.get(k) == 1 for k in ("ht", "vht", "he", "eht"))
                # An uninitialized MTK rate word can decode as CCK 1 Mbps.
                if type(rate) is int and rate > 0 and rate != 1000 and modes <= 1 and not sample.get("rate_issue"):
                    rates[mac][direction + "_kbps"] = rate
    except _ERRORS:
        return {}
    return rates


def _identity(row):
    return tuple(row[k] for k in ("bssid", "cookie", "mld_mac", "link_mac", "generation", "ticket",
                                  "link_id", "setup", "valid_links"))


def _public(row):
    link = {k: row[k] for k in ("link_id", "setup", "valid_links", "active_links",
                                 "nstr_bitmap", "tid_map_dl", "tid_map_ul")}
    # The suffix is a display hint only. No joins or cache keys use it.
    link["suffix"] = row["mld_mac"][-8:]
    link["capabilities"] = [k.upper() for k in ("emlsr", "emlmr", "epcs", "mscs")
                            if row.get(k + "_capable")]
    for field in ("peer_max_simultaneous_links_raw", "peer_max_simultaneous_links"):
        link[field] = row.get(field)
    # 0x4d3a 'failed' can also mean failed attempts on older builds.
    link.update(phy=None, activity={"state": "unavailable"}, retry={"state": "unavailable"},
                tx_terminal_drops=None)
    return link


def _counter(n):
    return type(n) is int and 0 <= n < 1 << 63


def _measure(link, values, previous, elapsed):
    """AP directions. Keep missing values distinct from observed zero deltas."""
    if (not isinstance(previous, list) or len(previous) != 4 or not 0.001 <= elapsed <= _MAX_INTERVAL
            or not all(v is None or _counter(v) for v in previous)):
        previous = [None] * 4
    if any(a is not None and b is not None and a < b for a, b in zip(values, previous)):
        previous = [None] * 4
    rx, tx, total, retried = values
    if rx is not None and tx is not None:
        link["activity"] = {"state": "baseline"}
        if None not in previous[:2]:
            down, up = tx - previous[1], rx - previous[0]
            link["activity"] = dict(state="observed", window_ms=round(elapsed * 1000),
                                    rx_active=up > 0, tx_active=down > 0,
                                    rx_delta_bytes=up, tx_delta_bytes=down,
                                    rx_bps=round(8 * up / elapsed), tx_bps=round(8 * down / elapsed))
    if total is None or retried is None:
        return
    if retried > total:
        link["retry"] = {"state": "invalid"}
        return
    link["retry"] = {"state": "baseline"}
    if None in previous[2:] or previous[3] > previous[2]:
        return
    count, retries = total - previous[2], retried - previous[3]
    if retries > count:
        link["retry"] = {"state": "invalid"}
        return
    link["retry"] = dict(state="observed" if count else "no_tx", window_ms=round(elapsed * 1000),
                         total_mpdu=count, retried_mpdu=retries)
    if count:
        link["retry"]["pct"] = round(100 * retries / count, 2)


def _links(sock, workspace, iface, scope, radio, old, new):
    ap = radio["bssid"]
    state, rows = native_collect.link_details_status(iface, ap)
    if not rows:
        return dict(links_state=state, links=[], limited=False)
    before = {p["link_mac"]: _identity(p) for p in rows}
    rates = _phy_rates(iface)
    peers = None
    try:
        if runtime_abi() == 2:
            # View 0 includes association-qualified BML6 MPDUs where supported.
            peers = workspace.peers(sock, iface, ap, 0, PeerRecords, _COUNTERS)
    except _ERRORS:
        pass
    at = new["at"] = time.monotonic()
    final, rows = native_collect.link_details_status(iface, ap)
    if final in ("unavailable", "ambiguous"):
        return dict(links_state=final, links=[], limited=False)
    cookie, records = peers or (None, PeerRecords())
    limited = len(rows) > _LIMIT
    partial = limited or state != "ok" or final != "ok" or len(before) != len(rows)
    result = []
    for row in rows[:_LIMIT]:
        link = _public(row)
        result.append(link)
        mac = row["link_mac"]
        identity = _identity(row)
        if (before.get(mac) != identity or cookie != row["cookie"]
                or records.get(mac) != (2, row["mld_mac"], row["generation"], row["ticket"])
                or records.link_counts.get(mac) != row["valid_links"].bit_count()
                or (mac in records.setup) != row["setup"]):
            partial = True
            continue
        link["tx_terminal_drops"] = row.get("tx_terminal_drops")
        if "management_tx" in row:
            link["management_tx"] = row["management_tx"]
        if rates.keys() == records.keys():
            link["phy"] = rates.get(mac) or None
        metrics = records.metrics.get(mac, {})
        counters = (metrics.get("rx_bytes"), metrics.get("tx_bytes"),
                    records.tx_mpdus.get(mac), metrics.get("tx_retries"))
        values = [v if _counter(v) else None for v in counters]
        key = _digest((scope, identity))
        if new.get("boot"):
            new["links"][key] = values
            _measure(link, values, old.get("links", {}).get(key), at - old.get("at", at))
        if link["activity"]["state"] == "unavailable":
            partial = True
    return dict(links_state="partial" if partial else "ok", links=result, limited=limited)


def _main_ap(iface, radio):
    # Use netifd's live membership. A secondary SSID must not supply the
    # BSSID of a radio-wide BRF1 query or borrow another radio's window.
    main = iface.rstrip("0123456789") + "0"
    radios = _ubus("network.wireless", "status")
    owners = {}
    for name, device in radios.items():
        for vif in device.get("interfaces", ()):
            ap = vif.get("ifname")
            if ap in (iface, main):
                if ap in owners or vif.get("config", {}).get("mode") != "ap":
                    return None
                owners[ap] = name
    if iface not in owners or owners.get(main) != owners[iface]:
        return None
    device = radios[owners[iface]]
    if device.get("up") is not True or any(device.get(k) for k in (
            "pending", "setup_failed", "teardown_failed", "retry_setup_failed")):
        return None
    index = socket.if_nametoindex(main)
    policy = radio if main == iface else native_collect.radio_policy(main)
    info = _ubus("iwinfo", "info", device=main)
    if (not policy or policy["bssid"] != info["bssid"].lower() or policy["channel"] != info["channel"]
            or any(policy.get(k) != radio.get(k) for k in ("channel", "six_ghz", "driver_epoch"))):
        return None
    freq = info["frequency"]
    band = "6e" if policy["six_ghz"] else "ng" if freq < 3000 else "na"
    return dict(name=main, bssid=policy["bssid"], index=index, device=owners[iface], band=band,
                channel=info["channel"], frequency=freq, htmode=info.get("htmode"))


def _airtime(sock, workspace, iface, scope, radio, old, new):
    if not new.get("boot") or _SURVEY_ABI.read_bytes() not in (b"1", b"1\n"):
        return
    main = _main_ap(iface, radio)
    if not main:
        return
    started = time.monotonic()
    values = passive_sample(sock, main, main["band"], main["channel"], main["frequency"], workspace)
    if values is None or _main_ap(iface, radio) != main:
        return
    now = time.monotonic()
    age, busy, tx, rx, primary = values
    age += round((now - started) * 1000)
    if age > 1500 or now < started:
        return
    key = _digest((scope, main))
    since = old.get("since") if old.get("tuned") == key else None
    if type(since) not in (float, int) or not 0 <= since <= now:
        since = now
    new.update(tuned=key, since=since)
    result = dict(state="warming_up", channel=main["channel"], frequency_mhz=main["frequency"])
    if passive_ready(now, since, age):
        result.update(state="ok" if min(busy, tx, rx, primary) >= 0 else "partial",
                      window_us=500000, age_ms=age)
        for name, value in (("busy_pct", busy), ("primary_20_cca_pct", primary),
                            ("tx_pct", tx), ("rx_pct", rx)):
            if 0 <= value <= 100:
                result[name] = value
    return result


def read_diagnostics(iface, index, radio):
    if not re.fullmatch(r"ra[ix]?(?:0|[1-9][0-9]?)", iface):
        return {}
    with ExitStack() as stack:
        start = time.monotonic()
        cache, old, new = _baseline(stack, iface, start)
        sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        workspace = native_collect.Workspace()
        scope = (iface, index, radio["bssid"], radio["channel"], radio["six_ghz"], radio.get("driver_epoch"))
        result = {}
        try:
            result.update(_links(sock, workspace, iface, scope, radio, old, new))
        except _ERRORS:
            new["links"] = {}
        try:
            sample = _airtime(sock, workspace, iface, scope, radio, old, new)
            if sample:
                result["airtime"] = sample
        except _ERRORS:
            pass
        if (native_collect.radio_policy(iface) != radio or socket.if_nametoindex(iface) != index
                or not 0 <= time.monotonic() - start <= _MAX_READ):
            return {}
        if cache is not None:
            data = json.dumps(new, separators=(",", ":")).encode()
            if len(data) <= _MAX_CACHE:
                cache.write(data)
        return result
