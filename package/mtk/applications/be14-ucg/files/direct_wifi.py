"""Create a separate local BSS on the native UCG bridge using rpcd's rollback timer."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import time
from urllib.parse import urlsplit

from agent import local, locked, run
from wired import NET, controller_bridge_error, controller_route, interface, net_json, read

JOB = Path("/var/run/be14-direct-wifi.json")
WIRELESS_CONFIG = Path("/etc/config/wireless")
BANDS = ("ng", "na", "6e")


def ubus(obj, method, args=None):
    return json.loads(run(["/bin/ubus", "call", obj, method, json.dumps(args or {})]) or b"{}")


def network_interfaces():
    return {row["interface"]: row for row in ubus("network.interface", "dump").get("interface", [])
            if re.fullmatch(r"[A-Za-z0-9_]+", row.get("interface", ""))}


def provision_uplinks(interfaces, route, url):
    bridges, matches = {}, []
    for name, row in interfaces.items():
        dev = row.get("l3_device") or row.get("device")
        addresses = [a.get("address") for a in row.get("ipv4-address", []) if a.get("address")]
        if not (row.get("up") and addresses and interface(dev) and (NET / dev / "bridge").is_dir()):
            continue
        bridges[name] = dev
        if dev == route.get("dev") and (not route.get("prefsrc") or route["prefsrc"] in addresses):
            matches.append(name)
    if len(matches) == 1:
        host = urlsplit(url).hostname
        if host and ":" not in host and route.get("gateway") in (None, host):
            return bridges, matches[0]
    return bridges, None


def native_bridge(dev, port=None):
    if not interface(dev):
        return False
    settings = NET / dev / "bridge"
    filtering = read(settings / "vlan_filtering")
    if filtering == "0":
        return True
    if filtering != "1":
        return False
    pvid = {r["ifname"]: str(v["vlan"]) for r in net_json("bridge", "-j", "vlan", "show")
            for v in r.get("vlans", []) if "PVID" in v.get("flags", []) and "Egress Untagged" in v["flags"]}
    vlan = pvid.get(dev)
    return bool(vlan and vlan != "0" and vlan == (pvid.get(port) if port else read(settings / "default_pvid")))


def bridge_master(port):
    try:
        return (NET / port / "master").readlink().name if interface(port) else None
    except OSError:
        return None


def config_rows():
    return ubus("uci", "get", {"config": "wireless"})["values"]


def profiles(rows):
    result = {}
    for section, row in rows.items():
        owner = row.get("be14_direct")
        if not isinstance(owner, str) or not re.fullmatch(r"[0-9a-f]{24}", owner):
            continue
        band = section.rsplit("_", 1)[-1]
        if (section != f"be14_direct_{owner}_{band}" or band not in BANDS
                or row.get(".type") != "wifi-iface" or row.get("mode") != "ap"):
            continue
        result.setdefault(owner, []).append(dict(section=section, band=band, device=row.get("device"),
                                                 ssid=row.get("ssid"), network=row.get("network")))
    return result


def revision(rows):
    # rpcd replaces the config file on commit. Include its generation so edits to
    # unreported options (including the PSK) invalidate an open removal dialog.
    stat = WIRELESS_CONFIG.stat()
    snapshot = (stat.st_ino, stat.st_ctime_ns, stat.st_mtime_ns, sorted(rows, key=lambda a: a["section"]))
    return hashlib.sha256(json.dumps(snapshot, sort_keys=True).encode()).hexdigest()


def topology():
    cfg = ubus("uci", "get", {"config": "be14_ucg", "section": "main"})["values"]
    url = cfg.get("inform_url") or ""
    route = controller_route(url)
    bridges, network = provision_uplinks(network_interfaces(), route, url)
    if not network:
        saved = cfg.get("provision_network")
        if saved in bridges and bridges[saved] == route.get("dev"):
            network = saved
    snap = local("overview", provision_network=network or cfg.get("management_network") or "lan",
                 stations=False, direct=True)
    issue = controller_bridge_error(snap) if network else "upstream_route"
    dev = bridges.get(network)
    if not issue and not native_bridge(dev):
        issue = "native_vlan"
    aps = []
    for ap in snap.get("aps") or []:
        port = ap["name"]
        master = bridge_master(port)
        aps.append(dict(ssid=ap["essid"], band=ap["radio"], ifname=port, bridge=master,
                        direct=bool(not issue and master == dev and native_bridge(dev, port)
                                    and read(NET / port / "brport/state") == "3")))
    return dict(network=network, bridge=dev, gateway=urlsplit(url).hostname, issue=issue,
                bands=snap.get("direct_radios") or {}, aps=aps)


def info():
    groups = profiles(config_rows())
    try:
        result = topology()
    except (OSError, KeyError, ValueError, subprocess.SubprocessError):
        result = dict(issue="unavailable", bands={}, aps=[])
    result["profiles"] = [dict(id=owner, revision=revision(rows), ssid=rows[0]["ssid"],
                               bands=[r["band"] for r in rows]) for owner, rows in groups.items()]
    # These are configured policies. Per-client ACLs and individual flows can differ.
    result["masquerade"] = False
    with contextlib.suppress(subprocess.SubprocessError, KeyError):
        zones = ubus("uci", "get", {"config": "firewall", "type": "zone"})["values"]
        for zone in zones.values():
            networks = zone.get("network") or []
            if isinstance(networks, str):
                networks = networks.split()
            if result.get("network") in networks and zone.get("masq") in ("1", "on", "yes", "true"):
                result["masquerade"] = True
    result["proxy"] = False
    for package in ("passwall", "passwall2"):
        with contextlib.suppress(subprocess.SubprocessError):
            if ubus("uci", "get", {"config": package, "section": "@global[0]", "option": "enabled"}).get("value") == "1":
                result["proxy"] = True
                break
    result["request"] = secrets.token_hex(12)
    return result


class DirectError(ValueError):
    pass


def plan(change, rows):
    if change.get("action") == "remove":
        group = profiles(rows).get(change.get("id"))
        if not group or revision(group) != change.get("revision"):
            raise DirectError("conflict")
        return group, None
    if change.get("action") != "create":
        raise DirectError("invalid")
    ssid, key, bands = change.get("ssid"), change.get("key"), change.get("bands")
    if (not isinstance(ssid, str) or not ssid.strip() or len(ssid.encode()) > 32 or not ssid.isprintable()
            or not isinstance(key, str) or not re.fullmatch(r"[ -~]{8,63}", key)):
        raise DirectError("credentials")
    if any(row.get("mode") == "ap" and row.get("ssid") == ssid for row in rows.values()):
        raise DirectError("duplicate")
    path = topology()
    if any(ap["ssid"] == ssid for ap in path["aps"]):
        raise DirectError("duplicate")
    if path["issue"]:
        raise DirectError(path["issue"])
    if (path["network"], path["bridge"], path["gateway"]) != (change.get("network"), change.get("bridge"), change.get("gateway")):
        raise DirectError("conflict")
    if (not isinstance(bands, list) or not 1 <= len(bands) <= 3 or
            any(b not in BANDS or b not in path["bands"] for b in bands) or len(set(bands)) != len(bands)):
        raise DirectError("slot")
    aps = [dict(section=f"be14_direct_{change['request']}_{b}", device=path["bands"][b], band=b) for b in bands]
    if any(ap["section"] in rows for ap in aps):
        raise DirectError("conflict")
    return aps, path


def observed(aps, path, ssid):
    radios = ubus("network.wireless", "status")
    for ap in aps:
        radio = radios.get(ap["device"])
        if radio is None and path is None:
            continue
        if not isinstance(radio, dict) or radio.get("pending"):
            return False
        live = next((v for v in radio.get("interfaces", []) if v.get("section") == ap["section"]), None)
        if path is None:
            if live:
                return False
            continue
        port = (live or {}).get("ifname")
        if (not radio.get("up") or (live or {}).get("config", {}).get("encryption") != "sae"
                or not interface(port) or bridge_master(port) != path["bridge"]
                or read(NET / port / "brport/state") != "3" or not native_bridge(path["bridge"], port)
                or ubus("iwinfo", "info", {"device": port}).get("ssid") != ssid):
            return False
    return True


def apply(change):
    if run(["/sbin/uci", "-q", "changes", "wireless"]).strip():
        raise DirectError("conflict")
    aps, path = plan(change, config_rows())
    session = {"ubus_rpc_session": ubus("session", "create", {"timeout": 120})["ubus_rpc_session"]}
    applied = False
    try:
        ubus("session", "grant", dict(session, scope="uci", objects=[["wireless", "read"], ["wireless", "write"]]))
        if path is None:
            for ap in aps:
                ubus("uci", "delete", dict(session, config="wireless", section=ap["section"]))
        else:
            local("stage_direct", session=session["ubus_rpc_session"], aps=aps, network=path["network"],
                  ssid=change["ssid"], key=change["key"], id=change["request"])
        if path is None and revision(aps) != change["revision"]:
            raise DirectError("conflict")
        ubus("uci", "apply", dict(session, rollback=True, timeout=75))
        applied = True
        current_rows = config_rows()
        if any((ap["section"] in current_rows) != bool(path) for ap in aps):
            raise DirectError("readback")
        deadline = time.monotonic() + 50
        while time.monotonic() < deadline:
            try:
                if observed(aps, path, change.get("ssid")):
                    if path is not None:
                        current = topology()
                        if current["issue"] or any(current[k] != path[k] for k in ("network", "bridge", "gateway")):
                            raise DirectError("uplink_changed")
                    ubus("uci", "confirm", session)
                    applied = False
                    return
            except subprocess.SubprocessError:
                pass  # netifd and iwinfo can briefly disappear during a reload
            time.sleep(1)
        raise DirectError("readback")
    finally:
        try:
            if applied:
                ubus("uci", "rollback", session)
        finally:
            with contextlib.suppress(OSError, subprocess.SubprocessError):
                ubus("session", "destroy", session)


def record(change, state, error=None):
    with tempfile.NamedTemporaryFile(mode="w", dir=JOB.parent, delete=False) as out:
        json.dump(dict(request=change["request"], signature=request_signature(change),
                       state=state, error=error, time=time.monotonic()), out)
    os.replace(out.name, JOB)


def request_signature(change):
    return hashlib.sha256(json.dumps(change, sort_keys=True).encode()).hexdigest()


def progress(token, change=None):
    try:
        job = json.loads(JOB.read_text())
    except (ValueError, FileNotFoundError):
        return {"error": "unconfirmed"}
    if (token is not None and job["request"] != token) or (job["state"] == "working" and time.monotonic() - job["time"] > 120):
        return {"error": "unconfirmed"}
    if change is not None and job["signature"] != request_signature(change):
        return {"state": "failed", "error": "conflict"}
    return dict(state=job["state"], error=job.get("error"))


def start(change):
    token = change.get("request")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9a-f]{24}", token):
        return {"error": "invalid"}
    data = json.dumps(change).encode()
    if len(data) > 4096:
        return {"error": "invalid"}
    prior = progress(token, change)
    if "state" in prior:
        return prior
    with locked(blocking=False):
        prior = progress(token, change)
        if "state" in prior:
            return prior
        if progress(None).get("state") == "working":
            return {"error": "busy"}
        # Reserve the job before the worker takes the provisioning lock. rpcd owns
        # the rollback timer independently of the worker and browser.
        record(change, "working")
        try:
            proc = subprocess.Popen([sys.executable, "-B", __file__], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL, start_new_session=True)
            with proc.stdin:
                proc.stdin.write(data)
        except OSError:
            record(change, "failed", "unavailable")
            raise
    return {"state": "working"}


if __name__ == "__main__":
    os.umask(0o077)
    request = json.load(sys.stdin)
    token = request["request"]
    with locked():
        if progress(token).get("state") == "working":
            try:
                apply(request)
            except DirectError as exc:
                record(request, "failed", str(exc))
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
                record(request, "failed", "unavailable")
            else:
                record(request, "done")
