"""One-use, opt-in station counters. No collector, timer, network client or configuration."""
import ipaddress
import json
import os
from pathlib import Path
import stat
import time


DIRECTORY = Path("/var/run/be14-ucg-dpi")
REQUEST = DIRECTORY / "request.json"
LAST = DIRECTORY / "last.json"
PROGRAMS = {"app": "be14-ucg-dpi-app", "stats": "be14-ucg-dpi-stats"}
PUBLIC = ("mode", "start", "end", "id", "coverage", "app", "up", "down", "phase", "at", "http")


def read(path):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return {}
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077
            or info.st_size > 2048):
        raise ValueError("invalid local report")
    obj = json.loads(path.read_bytes())
    if not isinstance(obj, dict) or not obj:
        raise ValueError("invalid local report")
    return obj


def public(item):
    data = {k: item[k] for k in PUBLIC if k in item}
    if data.get("phase") == "authenticated_reply":
        data["ucg_accounting"] = "unverified"
    return data


def allowed(state, snapshot):
    return (state.get("gcm") is True and state.get("adopted_mac")
            and not any(k in state for k in ("pending", "adoption_candidate", "adoption_window"))
            and snapshot.get("_be14_lan_complete") is True and not snapshot.get("automatic")
            and not snapshot.get("vap_inventory_incomplete"))


def fresh(item):
    now = int(time.time())
    tick = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1000000
    age = tick - item["tick"]
    return (item["end"] <= now < item["expires"]
            and 0 <= age < min(90000, (item["expires"] - item["end"]) * 1000)
            and abs((now - item["end"]) * 1000 - age) <= 3000
            and 0 <= tick - item["queued"] < 60000)


def unused(item, last):
    # One common high-water mark for all layouts. Never resubmit an
    # uncertain delivery, including after a process restart or clock step.
    return not last or (last["id"] != item["id"] and item["tick"] - item["duration"] >= last["tick"])


def station(payload, snapshot, owner):
    rows = [(vap, sta) for vap in payload.get("vap_table", ()) for sta in vap.get("sta_table", ())
            if owner in (sta.get("mac"), sta.get("mld_mac"))]
    if len(rows) != 1:
        return None
    vap, row = rows[0]
    if ((vap["name"], vap["bssid"]) not in snapshot.get("_be14_lan", ())
            or row.get("active") is not True or row.get("ap_mac") != payload["mac"]
            or row.get("mac") != owner or row.get("is_mlo") or row.get("mld_mac")
            or "by_app" in row or "dpi_stats" in row):
        return None
    return row


def verified_ip(snapshot, row):
    owner = row["mac"]
    ip = row.get("ip")
    if not ip or snapshot.get("_be14_lease_ips", {}).get(owner) != ip:
        return None
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    if not (addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_reserved
            or addr.is_unspecified or not addr.packed[0]):
        return str(addr)


def claim(api, payload, snapshot, state):
    """Called under the agent lock. Consume before post, never change the normal report."""
    api.private_state_dir(DIRECTORY)
    item = read(REQUEST)
    if not item:
        return None, None
    REQUEST.unlink()
    last = read(LAST)
    if not unused(item, last):
        return None, None
    result = dict(public(item), tick=item["tick"], at=int(time.time()))

    def skip(reason):
        api.save(dict(result, phase=reason), LAST)
        return None, None

    if not fresh(item):
        return skip("expired")
    if (not allowed(state, snapshot)
            or payload.get("default") is not False or state["key"] == api.FACTORY_KEY
            or state["adopted_mac"] != payload.get("mac") or state != api.state_for(snapshot["url"])
            or not os.access("/usr/bin/" + PROGRAMS["stats" if item["mode"] == "top" else item["mode"]], os.X_OK)):
        return skip("ineligible")
    owners = [key[1] for key in snapshot.get("_be14_sessions", {})
              if api.session_tag(key) == item["session"]]
    row = station(payload, snapshot, owners[0]) if len(owners) == 1 else None
    if row is None:
        return skip("association_changed")
    app, up, down = (item[k] for k in ("app", "up", "down"))
    if (any(type(v) is not int or v < 0 for v in (app, up, down))
            or not 0 < app <= 0x7fffffff or not 0 < up + down < 2**53):
        return skip("invalid_counters")
    from lan_catalogue import catalogue, gateway_ids
    names, stamp = catalogue()
    if not stamp or stamp != item.get("catalogue") or app not in names.values():
        return skip("catalogue_changed")
    if not fresh(item):
        return skip("expired")
    if item["mode"] == "top":
        ip = verified_ip(snapshot, row)
        if not ip or api.session_tag((item["session"], ip)) != item.get("binding"):
            return skip("address_changed")
        pair = gateway_ids(names).get(app)
        if not pair:
            return skip("catalogue_changed")
        start, end = item["start"], item["end"]
        if (type(start) is not int or type(end) is not int or not 0 < start < end
                or abs((end - start) * 1000 - item["duration"]) > 2000
                or "dpi_stats" in payload or not fresh(item)):
            return skip("invalid_window")
        # One real window, never the cumulative WLAN/CT totals. No invented
        # country, packet counts, DNS names, destinations or second STA copy.
        stat = dict(cat=pair[0], app=pair[1], rxBytes=down, txBytes=up,
                    initialized=start, updated=end)
        host = dict(ip=ip, mac=owners[0], initialized=start, updated=end, stats=[stat])
        result["phase"] = "attempted"
        api.save(result, LAST)
        return dict(payload, dpi_stats=[host]), result
    # These are hypotheses about client DPI statistics, not WLAN counters.
    # Client RX = download. Never modify AP rx_bytes / tx_bytes, or include
    # the request, the Traffic row, an extra identifier or any endpoint.
    data = [dict(app=app, rx_bytes=down, tx_bytes=up)]
    field = dict(by_app=data) if item["mode"] == "app" else dict(dpi_stats=dict(by_app=data))
    vaps = list(payload["vap_table"])
    for i, vap in enumerate(vaps):
        if any(s is row for s in vap.get("sta_table", ())):
            vaps[i] = dict(vap, sta_table=[dict(s, **field) if s is row else s for s in vap["sta_table"]])
            result["phase"] = "attempted"
            api.save(result, LAST)
            return dict(payload, vap_table=vaps), result
    return skip("association_changed")


def finish(api, result, phase, http=None):
    # No write error in optional diagnostics may discard an authenticated
    # reply. A later request may already have superseded this record.
    try:
        with api.locked(blocking=False):
            api.private_state_dir(DIRECTORY)
            if read(LAST) == result:
                api.save(dict(result, phase=phase, http=http), LAST)
    except (api.AgentBusy, OSError, ValueError, TypeError, RecursionError):
        pass
