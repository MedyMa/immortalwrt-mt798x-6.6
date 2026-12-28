"""Attach verified R4 LAN application windows once to normal paired Informs."""
from collections import Counter
import ipaddress
import json
import os
from pathlib import Path
import stat
import time


DIRECTORY = Path("/var/run/be14-ucg-dpi")
LAST = DIRECTORY / "last.json"
WINDOW = Path("/tmp/traffic/window.json")
# The agent alone reuses this index. Never retain clients or traffic windows.
_catalogue_cache = {}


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


def status(api, state):
    try:
        item = read(LAST)
        if item.get("scope") == api.report_scope(state, state["adopted_mac"]):
            fields = ("id", "coverage", "start", "end", "clients", "applications",
                      "up", "down", "at", "phase", "http")
            return dict({k: item[k] for k in fields if k in item}, ucg_accounting="unverified")
    except (OSError, KeyError, ValueError, AttributeError, TypeError, RecursionError):
        pass
    return {"phase": "no_attempt_recorded"}


def current_window():
    # Traffic atomically publishes the same bounded file served by getWindow.
    # No RPC subprocess, conntrack scan, PPE read or wait on the collector.
    parent = WINDOW.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid or parent.st_mode & 0o022:
        return None
    with open(WINDOW, "rb", opener=lambda name, flags: os.open(
            name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)) as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022
                or not 0 < info.st_size <= 56000):
            return None
        raw = stream.read(56001)
        if len(raw) != info.st_size or not os.path.samestat(info, WINDOW.lstat()):
            return None
        return json.loads(raw)


def unused(window, last):
    # Keep the previous version's high-water mark on upgrade. A timeout is
    # an uncertain delivery, never permission to send those bytes again.
    return not last or (window["id"] != last["id"] and
                        window["sample_mono_ms"] - window["interval_ms"] >= last["tick"])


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


def hosts(api, window, payload, snapshot):
    from lan_applications import join, service_id
    from lan_catalogue import catalogue, gateway_pair

    # A long-lived radio association does not prove ownership of the
    # current lease throughout this Traffic window. Never relabel the
    # beginning of a window with an address learned partway through it.
    start_ms = window["sample_mono_ms"] - window["interval_ms"]
    bound = snapshot.get("_be14_bound_since", {})
    stable = {key[1] for key, item in snapshot["_be14_sessions"].items()
              if item.get("binding_confirmed")
              and (item.get("fingerprint_ipv4") or item.get("address_only_paused"))
              and key[1] in bound and bound[key[1]] <= start_ms}
    occurrences = Counter(addr for vap in payload["vap_table"] for sta in vap.get("sta_table", ())
                          for addr in {sta.get("mac"), sta.get("mld_mac")} if addr)
    clients = {}
    for owner, links in api.lan_clients(payload, snapshot).items():
        if len(links) != 1 or occurrences[owner] != 1 or owner not in stable or not api.unicast(owner):
            continue
        sta = links[0]
        if (sta.get("mac") == owner and not sta.get("is_mlo") and not sta.get("mld_mac")
                and "by_app" not in sta and "dpi_stats" not in sta and verified_ip(snapshot, sta)):
            clients[owner] = links
    if not clients:
        return []
    names, _ = catalogue(reuse=_catalogue_cache)
    if not names:
        return []
    start, end = window["start"], window["end"]
    result = []
    for client in join(window, clients, names)["clients"]:
        stats = {}
        for entry in client["applications"]:
            ident = entry["dpi_id"]
            if not ident or service_id(names, entry["application"]) != ident:
                continue
            pair = gateway_pair(names, ident)
            if not pair:
                continue
            # These are disjoint components of the row. Never add the row
            # total, service breakdown, hardware counters or WLAN bytes.
            parts = [entry["evidence"][k] for k in ("flow_hint", "client_dns") if k in entry["evidence"]]
            up = sum(p["up"] for p in parts)
            down = sum(p["down"] for p in parts)
            if not up + down:
                continue
            cat, code = pair
            counters = stats.setdefault(ident, dict(cat=cat, app=code, rxBytes=0, txBytes=0,
                                                     initialized=start, updated=end))
            counters["rxBytes"] += down
            counters["txBytes"] += up
        if stats:
            owner = client["mac"]
            result.append(dict(mac=owner, ip=clients[owner][0]["ip"], initialized=start,
                               updated=end, stats=list(stats.values())))
    return result


def claim(api, payload, snapshot, state, mac):
    def skip(reason):
        snapshot["_be14_app_decision"] = reason
        return None, None

    if not snapshot.get("_be14_lan") or snapshot.get("dpi_reporting") is not True:
        _catalogue_cache.clear()
    if snapshot.get("dpi_reporting") is not True:
        return skip("disabled")
    if (snapshot.get("automatic") or not snapshot.get("_be14_lan_complete")
            or snapshot.get("_be14_radio_limited")
            or snapshot.get("vap_inventory_incomplete")
            or state.get("gcm") is not True or state["key"] == api.FACTORY_KEY
            or any(k in state for k in ("pending", "adoption_candidate", "adoption_window"))
            or payload.get("default") is not False or "dpi_stats" in payload
            or state.get("adopted_mac") != payload["mac"] or state["url"] != snapshot["url"]):
        return skip("ineligible_report")
    if not snapshot.get("_be14_bound_since") or not snapshot.get("_be14_sessions"):
        return skip("no_stable_lan_binding")
    try:
        window = current_window()
    except FileNotFoundError:
        window = None
    if not window or window.get("coverage") == "unavailable":
        return skip("no_traffic_window")
    if window.get("dpi_catalogue") != "ready":
        return skip("catalogue_unavailable")
    from lan_applications import checked_window

    checked_window(window)
    snapshot["_be14_app_interval_ms"] = window["interval_ms"]
    if window["sample_mono_ms"] > snapshot["_be14_station_ms"]:
        return skip("awaiting_station_sample")
    api.private_state_dir(DIRECTORY)
    last = read(LAST)
    scope = api.report_scope(state, payload["mac"])
    if (last.get("scope") == scope and last.get("phase") != "authenticated_reply"
            and window["sample_mono_ms"] - last["tick"] < 1800000):
        return skip("paused_after_unconfirmed_delivery")
    if not unused(window, last):
        return skip("already_consumed")
    if min(snapshot["_be14_bound_since"].values()) > window["sample_mono_ms"] - window["interval_ms"]:
        return skip("awaiting_bound_window")
    rows = hosts(api, window, payload, snapshot)
    if not rows:
        return skip("no_verified_apps")
    stats = [app for host in rows for app in host["stats"]]
    result = dict(scope=scope, phase="attempted", at=int(time.time()), clients=len(rows),
                  applications=len(stats), up=sum(s["txBytes"] for s in stats),
                  down=sum(s["rxBytes"] for s in stats), tick=window["sample_mono_ms"],
                  **{k: window[k] for k in ("id", "coverage", "start", "end")})
    body = api.packet(dict(payload, dpi_stats=rows), mac, state["key"], True)
    # Only the private ACK index carries per-session totals. No application
    # names, IDs, destinations or raw client identifiers are cached here.
    sent = {row["mac"]: dict(id=window["id"], start=window["start"], end=window["end"],
                            observed_ms=snapshot["_be14_station_ms"], inform_at=payload["time"],
                            applications=len(row["stats"]),
                            up=sum(e["txBytes"] for e in row["stats"]),
                            down=sum(e["rxBytes"] for e in row["stats"])) for row in rows}
    deliveries = [(session["application_window"], sent[key[1]])
                  for key, session in snapshot["_be14_sessions"].items() if key[1] in sent]
    # Keep parsing and encryption outside the agent lock. Serialize only
    # the final freshness/ownership check and durable consume-before-post.
    with api.locked(blocking=False):
        if read(LAST) != last or api.state_for(snapshot["url"]) != state:
            return skip("state_changed")
        checked_window(window)
        api.save(result, LAST)
    snapshot["_be14_app_decision"] = "included"
    for delivery, totals in deliveries:
        delivery.update(totals)
    return body, result


def finish(api, result, phase, http=None):
    # No write error in optional diagnostics may discard an authenticated
    # reply. A later request may already have superseded this record.
    # Short contention must not turn a confirmed delivery into a 30 min
    # pause. Never block provisioning indefinitely or replace a newer claim.
    for delay in (0, 0.02, 0.05):
        try:
            if delay:
                time.sleep(delay)
            with api.locked(blocking=False):
                api.private_state_dir(DIRECTORY)
                if read(LAST) == result:
                    api.save(dict(result, phase=phase, http=http), LAST)
            return
        except api.AgentBusy:
            continue
        except (OSError, ValueError, TypeError, RecursionError):
            return
