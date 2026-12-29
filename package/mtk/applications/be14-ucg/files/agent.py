"""Device-side UniFi adoption, inform and BE14 WLAN provisioning."""
from collections import Counter, defaultdict, namedtuple
import contextlib
import fcntl
import ipaddress
from itertools import islice
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import tempfile
import time
import zlib
from urllib.parse import urlsplit

import native_collect
from inform import FACTORY_KEY, HEADER, LIMIT, packet, unpack
from radio_stats import RadioSurveys
from system_stats import SystemStats
from telemetry import interface_snapshot, parse_htmode, wireless_report
from mlo_identity import InformIdentity, vlan_profile
from lan_radio import MODES, display_rate, radio_sample, radio_summary
from wired import NET, PassiveNeighbor, controller_bridge, management_addresses, read, unicast, uplink_report
from wired_host import host_mac, status as wired_host_status
import wlan_policy as policy
import wlan_schedule as schedule
from wlan import (AUTO_FIELDS, BANDS, TRUE, automatic_choices, flat, mlo_matches, plan, provision_network,
                  report_wlans, sys_vaps, valid_wlan_id)

STATE = Path("/etc/be14-ucg/state.json")
LOCK = "/var/run/be14-ucg.lock"
BRIDGE = "/usr/lib/be14-ucg/wireless.lua"
MODEL = "E7"
DEFAULT_VERSION = "8.8.16.20189"
LAST_INFORM = Path("/var/run/be14-ucg.last-inform")
LAST_FAILURE = Path("/var/run/be14-ucg.last-failure")
PARKED = Path("/var/run/be14-ucg-schedule-parked")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")

SYSTEM_STATS = SystemStats()
RADIO_SURVEYS = RadioSurveys()
UPLINK_NEIGHBOR = PassiveNeighbor()
INFORM_IDENTITY = InformIdentity(track_vap_links=True, controller=True)


def firmware_version(value):
    if value in (None, ""):
        return DEFAULT_VERSION
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,5})(?:\.(?:0|[1-9][0-9]{0,5})){2,3}", value):
        raise ValueError("invalid reported firmware version")
    return value


def endpoint(url):
    parts = urlsplit(url)
    if (parts.scheme not in ("http", "https") or parts.path != "/inform" or parts.query or
            parts.fragment or parts.username is not None or parts.password is not None):
        raise ValueError("configure a controller IP and /inform URL")
    ipaddress.ip_address(parts.hostname)
    return parts


def run(argv, **kwargs):
    return subprocess.run(argv, check=True, capture_output=True, timeout=15, **kwargs).stdout


def local(op, **data):
    if op in ("overview", "snapshot", "replace", "release_stale_mlo"):
        try:
            state = json.loads(STATE.read_text())
            if isinstance(state, dict) and state.get("applied_binding"):
                data.update(applied_binding=state["applied_binding"], applied_url=state["url"])
        except (FileNotFoundError, ValueError, KeyError):
            pass
    measure = op == "snapshot" and data.get("stations") is not False
    before = INFORM_IDENTITY.before() if measure else None
    start = time.monotonic() if measure else None
    request = json.dumps(dict(op=op, **data)).encode()
    with tempfile.TemporaryDirectory(prefix="be14-uci-") as private:
        snap = json.loads(run([BRIDGE, private], input=request))
        current = INFORM_IDENTITY.discover(snap.get("aps", ()), before) if measure else None
        if current:
            now = time.monotonic()
            try:
                fresh = json.loads(run([BRIDGE, private], input=request))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
            else:
                snap, before, start = fresh, current, now
    if op == "overview":
        # The local UI shows catalogue matches, independently of ownership.
        snap["_be14_overview"] = True
    if measure:
        INFORM_IDENTITY.remember(snap.get("aps", ()))
        snap["_be14_before"] = before  # private metadata, not a wire field
        snap["_be14_retry_after"] = start
    if snap.get("upstream_bridge") and snap.get("wired_host_enabled") and snap.get("provision_mac"):
        lease = wired_host_status()
        if (lease.get("state") == "leased" and lease.get("parent") == snap["provision_device"]
                and lease.get("mac") == host_mac(snap["provision_mac"]) and lease.get("ip")):
            snap["leased_gateway"] = lease.get("gateway")
    return snap


class AgentBusy(Exception):
    """Another process holds the provisioning lock."""


@contextlib.contextmanager
def locked(blocking=True):
    with open(LOCK, "a") as handle:
        flags = fcntl.LOCK_EX if blocking else fcntl.LOCK_EX | fcntl.LOCK_NB
        try:
            fcntl.flock(handle, flags)
        except BlockingIOError as exc:
            raise AgentBusy from exc
        yield


def private_state_dir(folder):
    # Only tighten permissions on our own directory, never follow a restored symlink.
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("unsafe UniFi state directory")
    if info.st_mode & 0o077:
        folder.chmod(0o700)


def save(state, path=None):
    path = STATE if path is None else path
    private_state_dir(path.parent)
    fd, name = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, "w") as file:
            json.dump(state, file, ensure_ascii=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def state_for(url):
    endpoint(url)
    try:
        info = STATE.lstat()
    except FileNotFoundError:
        return dict(url=url, key=FACTORY_KEY, gcm=False, cfgversion="0")
    private_state_dir(STATE.parent)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise ValueError("unsafe UniFi state file")
    if info.st_mode & 0o077:
        STATE.chmod(0o600)
    state = json.loads(STATE.read_text())
    if (not isinstance(state, dict) or state.get("url") != url or not isinstance(state.get("key"), str)
            or not re.fullmatch(r"[0-9a-f]{32}", state["key"])):
        raise ValueError("saved adoption belongs to another controller or is invalid")
    return state


def contact_record(path, url):
    try:
        target, mac, value, stamp = json.loads(path.read_text())
        if target == url and unicast(mac) and type(stamp) is int and 0 < stamp <= time.time():
            return mac, value, stamp
    except (OSError, TypeError, ValueError):
        pass


def write_marker(path, data, *, stream=False):
    # tmpfs only. Use one encoded write on routine heartbeats but stream
    # large session indexes. A successful rename consumes the temp name.
    marker = tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w")
    try:
        with marker:
            if stream:
                json.dump(data, marker, separators=(",", ":"))
            else:
                marker.write(json.dumps(data, separators=(",", ":")))
        os.replace(marker.name, path)
    except BaseException:
        Path(marker.name).unlink(missing_ok=True)
        raise


def record_contact(path, url, mac, value):
    with contextlib.suppress(OSError):
        write_marker(path, [url, mac, value, int(time.time())])


def inform_receipt(url):
    record = contact_record(LAST_INFORM, url)
    if record:
        mac, version, stamp = record
        try:
            return dict(mac=mac, last_version=firmware_version(version), last_inform=stamp)
        except ValueError:
            pass
    return {}


def rejected_pairing(url, mac):
    failure = contact_record(LAST_FAILURE, url)
    if not failure or failure[:2] != (mac, 400) or time.time() - failure[2] > 45:
        return False
    streak = contact_record(LAST_FAILURE.with_suffix(".rejections"), url)
    if not streak or streak[:2] != (mac, 400):
        return False
    receipt = inform_receipt(url)
    return (failure[2] - streak[2] >= 30
            and (receipt.get("mac") != mac or receipt["last_inform"] <= streak[2]))


def record_failure(state, mac, reason):
    if state["key"] == FACTORY_KEY:
        return
    with locked():
        if state_for(state["url"]) != state:
            return
        url = state["url"]
        path = LAST_FAILURE.with_suffix(".rejections")
        if reason == 400:
            last = contact_record(LAST_FAILURE, url)
            streak = contact_record(path, url)
            if (not last or last[:2] != (mac, 400) or time.time() - last[2] > 45
                    or not streak or streak[0] != mac):
                record_contact(path, url, mac, 400)
        else:
            path.unlink(missing_ok=True)
        record_contact(LAST_FAILURE, url, mac, reason)


def inform_mac(snapshot, state, receipt):
    current = (snapshot.get("mac") or "").lower()
    identity = None
    if state.get("key") not in (None, FACTORY_KEY):
        identity = state.get("adopted_mac") or receipt.get("mac")
    if identity and identity != current:
        if unicast(identity) and any(read(path).lower() == identity for path in NET.glob("*/address")):
            return identity
        if state.get("adopted_mac"):
            raise ValueError("adopted E7 MAC is no longer assigned locally")
    if not unicast(current):
        raise ValueError("invalid management MAC")
    return current


def new_key(key):
    if not isinstance(key, str) or not re.fullmatch(r"[0-9a-fA-F]{32}", key) or key.lower() == FACTORY_KEY:
        raise ValueError("invalid adoption key")
    return key.lower()


def set_pairing(state, key, mac):
    if state["key"] != key:
        # A new pairing at the same URL and MAC still needs its own successful reply.
        LAST_INFORM.unlink(missing_ok=True)
        LAST_FAILURE.unlink(missing_ok=True)
        LAST_FAILURE.with_suffix(".rejections").unlink(missing_ok=True)
        # WLAN revisions, rollback data and scheduled credentials belong to the old pairing.
        url, gcm = state["url"], state.get("gcm", False)
        state.clear()
        state.update(url=url, gcm=gcm, cfgversion="0")
    state["key"] = key
    if unicast(mac):
        state["adopted_mac"] = mac
    else:
        state.pop("adopted_mac", None)


def backup_pairing(state):
    previous = state.copy()
    previous.pop("adoption_candidate", None)
    previous.pop("adoption_window", None)
    save(previous, STATE.with_name("state.previous.json"))


def recovery_requested(state, mac):
    # post() verifies the certificate and IP before accepting any HTTPS response.
    if endpoint(state["url"]).scheme == "https":
        return True
    try:
        boot, identity, deadline = state["adoption_window"]
        return (boot == BOOT_ID.read_text().strip() and identity == mac
                and type(deadline) is int and time.monotonic() < deadline)
    except (KeyError, OSError, ValueError, TypeError):
        return False


def authorize_recovery(state, mac):
    state["adoption_window"] = [BOOT_ID.read_text().strip(), mac, int(time.monotonic()) + 300]


def recover_pairing(url, mac):
    """Request fresh adoption for this rejected identity from a local admin session."""
    with locked(blocking=False):
        config = local("settings")
        if config["url"] != url:
            return {"error": "stale"}
        state = state_for(url)
        if (state["key"] == FACTORY_KEY or "pending" in state or not rejected_pairing(url, mac)
                or inform_mac(config, state, inform_receipt(url)) != mac):
            return {"error": "stale"}
        if not recovery_requested(state, mac):
            authorize_recovery(state, mac)
            save(state)
        return {"requested": True}


class InformRejected(OSError):
    pass


def post(url, data):
    import http.client

    target = endpoint(url)
    client = (http.client.HTTPSConnection if target.scheme == "https" else http.client.HTTPConnection)(
        target.hostname, target.port, timeout=10)
    try:
        client.request("POST", "/inform", data, {"Content-Type": "application/x-binary"})
        response = client.getresponse()
        if response.status == 404:
            return None
        if response.status != 200:
            raise InformRejected(response.status)
        return response.read(LIMIT + HEADER.size + 1)
    finally:
        client.close()


def binding_signature(snapshot):
    if not snapshot.get("bindings"):
        return []
    selected = sorted([band, b["device"], b["section"]] for band, b in snapshot["bindings"].items())
    network = provision_network(snapshot) if snapshot.get("automatic") else snapshot.get("management_network")
    signature = [snapshot["wlan_id"], bool(snapshot.get("automatic")), network, selected]
    if snapshot.get("automatic") and "mlo_busy" in snapshot:
        # Re-request the WLAN after an upgrade, radio mode change or release of the one hardware group.
        signature.append([snapshot["mlo_busy"], sorted(b for b, v in snapshot["bindings"].items() if v.get("mlo_capable"))])
    signature.append(["wlan-policy-1", snapshot.get("driver_policy")])
    return signature


def local_report_candidates(snapshot, state):
    """No provisioning authority. Match only the exact BSS on its live network."""
    if (snapshot.get("vap_inventory_incomplete") or snapshot.get("missing_selection")
            or state.get("wlan_model") != MODEL or state.get("key") in (None, FACTORY_KEY)
            or not unicast(state.get("adopted_mac")) or state.get("url") != snapshot.get("url")
            or not (state.get("gcm") or state.get("url", "").startswith("https://"))):
        return {}
    learned, choices = state.get("report_wlans"), state.get("automatic_wlans")
    if not isinstance(learned, dict) or not isinstance(choices, list):
        return {}
    aps = snapshot.get("aps", ())
    names = Counter((a["radio"], a["essid"]) for a in aps)
    ports = Counter(a["name"] for a in aps)
    macs = Counter(a.get("bssid") for a in aps)
    candidates = {}
    for ap in aps:
        band, ssid, bssid = ap["radio"], ap["essid"], ap.get("bssid")
        if (band not in BANDS.values() or ap.get("inform_binding") != "local"
                or ap.get("standalone") is not True or ap.get("identity_network") or ap.get("inform_mlo")
                or not ap.get("address_device") or not ap.get("address_network")
                or not ap.get("section") or not unicast(bssid) or macs[bssid] != 1
                or ports[ap["name"]] != 1 or names[band, ssid] != 1):
            continue
        catalogue = learned.get(band)
        if not isinstance(catalogue, dict):
            continue
        ident = catalogue.get(ssid)
        if (not valid_wlan_id(ident) or ident == snapshot.get("wlan_id")
                or list(catalogue.values()).count(ident) != 1):
            continue
        offers = [o for o in choices if isinstance(o, dict) and isinstance(o.get("bands"), list)
                  and o.get("id") == ident and o.get("ssid") == ssid and band in o["bands"]]
        if len(offers) == 1:
            candidates[band, ssid] = {k: ap[k] for k in (
                "section", "name", "bssid", "radio", "essid", "address_network", "address_device")}
            candidates[band, ssid]["id"] = ident
    return candidates


def pin_local_reports(snapshot, state, requested):
    candidates = local_report_candidates(snapshot, state)
    if not requested or any(key not in candidates for key in requested) or len(set(requested)) != len(requested):
        raise ValueError("local WLAN association is incomplete or ambiguous")
    return [candidates[key] for key in requested]


def native_default_ports(snapshot):
    # A confirmed switch moves all primary BSSes together. A radio explicitly
    # down contributes no BSS, but an unknown radio cannot prove a clean switch.
    if (snapshot.get("management_network") != "wan" or snapshot.get("management_device") != "br-wan"
            or snapshot.get("vap_inventory_incomplete") or snapshot.get("missing_selection")):
        return set()
    radios = snapshot.get("radios", {})
    expected = set()
    for band in BANDS.values():
        row = radios.get(band, {})
        if row.get("up") is False:
            continue
        if row.get("up") is not True or row.get("ifname") not in ("ra0", "rai0", "rax0"):
            return set()
        expected.add((band, row["ifname"]))
    native = [a for a in snapshot.get("aps", ()) if a.get("native_default") is True]
    if (len(native) != len(expected) or {(a["radio"], a["name"]) for a in native} != expected
            or len({a["name"] for a in native}) != len(native)
            or any(a.get("inform_binding") != "local" or a.get("address_network") != "wan"
                   or a.get("address_device") != "br-wan" for a in native)):
        return set()
    return {(a["name"], a["bssid"]) for a in native}


def linked_local_reports(snapshot, state):
    """Resolve existing statistical pins without changing their saved network."""
    pins = state.get("local_reports")
    if not isinstance(pins, list) or not pins:
        return {}
    upstream = upstream_ports(snapshot, state)
    linked = {}
    for key, current in local_report_candidates(snapshot, state).items():
        matches = pins.count(current)
        # Only compare against the old LAN for pin matching. Driver verification,
        # lease lookup and per-association rate baselines use the live bridge.
        if (current["name"], current["bssid"]) in upstream:
            matches += pins.count(dict(current, address_network="lan", address_device="br-lan"))
        if matches == 1:
            linked[key] = current
    return linked


def primary_candidates(snapshot, state, domain, device, flag):
    """Select local main radios, independently of the management network and WLAN catalogue."""
    if (snapshot.get("vap_inventory_incomplete") or snapshot.get("missing_selection")
            or snapshot.get("url") != state.get("url") or state.get("key") in (None, FACTORY_KEY)
            or not unicast(state.get("adopted_mac"))
            or not (state.get("gcm") or state.get("url", "").startswith("https://"))):
        return set()
    ports = set()
    for ap in snapshot.get("aps", ()):
        radio = snapshot["radios"].get(ap["radio"], {})
        if (ap.get(flag) is True and ap.get("inform_binding") == "local"
                and ap.get("address_network") == domain and ap.get("address_device") == device
                and radio.get("up") is True and radio.get("ifname") == ap["name"]
                and ap["name"] in ("ra0", "rai0", "rax0") and not radio.get("incomplete_associations")):
            ports.add((ap["name"], ap["bssid"]))
    return ports


def lan_candidates(snapshot, state):
    return primary_candidates(snapshot, state, "lan", "br-lan", "lan_primary")


def vlan_candidates(snapshot, state):
    profile = vlan_profile(snapshot)
    if not profile or state.get("pending"):
        return set()
    return primary_candidates(snapshot, state, profile.network, profile.bridge, "vlan_primary")


def upstream_ports(snapshot, state):
    # A statistical pin still requires the same live BSS, catalogue entry and verified port.
    return native_default_ports(snapshot) | vlan_candidates(snapshot, state)


def attach_local_reports(snapshot, state, payload, identity, candidates):
    # Assign the statistical ID only AFTER normalization. Never use this ID as
    # ownership proof for a station, an MLD, another bridge or a configuration.
    snapshot["_be14_native"] = set()
    snapshot["_be14_tagged"] = set()
    if state.get("adopted_mac") != payload.get("mac"):
        return
    native = native_default_ports(snapshot) & identity.native_ports
    tagged = vlan_candidates(snapshot, state) & getattr(identity, "tagged_ports", set())
    if (snapshot.get("automatic") or state.get("key") in (None, FACTORY_KEY)
            or snapshot.get("url") != state.get("url") or state.get("pending")
            or not (state.get("gcm") or state.get("url", "").startswith("https://"))):
        native = set()
    lan = getattr(identity, "lan_ports", set())
    if not candidates and not native and not tagged and not lan:
        return
    idle = {a["name"]: a["local_idle"] for a in snapshot["aps"] if isinstance(a.get("local_idle"), dict)}
    verified = getattr(identity, "local_ports", ())
    for v in payload.get("vap_table", ()):
        pin = candidates.get((v["radio"], v["essid"]))
        port = (v["name"], v["bssid"])
        # A stored statistical pin must never bypass live VLAN validation.
        if port not in tagged and port in snapshot.get("_be14_vlan_local", ()):
            continue
        if (not (port in lan or port in native or port in tagged or (port in verified and pin))
                or (pin and port not in verified)
                or "id" in v or "num_sta" not in v
                or not isinstance(v.get("sta_table"), list) or len(v["sta_table"]) != v["num_sta"]
                or (pin and (pin["name"], pin["bssid"]) != port)):
            continue
        if pin:
            v["id"] = pin["id"]
        # Share the upstream rate path, never a LAN lease or application window.
        if port in tagged:
            snapshot["_be14_tagged"].add(port)
        if port in native or port in tagged:
            snapshot["_be14_native"].add(port)
        for sta in v["sta_table"]:
            owner = sta.get("mld_mac", sta["mac"])
            if ((port in lan and owner not in identity.lan_owners)
                    or (port in native and owner not in identity.native_owners)
                    or (port in tagged and owner not in identity.tagged_owners)):
                continue
            # A verified association has a radio even without an IP or WLAN ID.
            sta.update(essid=v["essid"], bssid=v["bssid"], ap_mac=payload["mac"])
            if port in tagged:
                sta["vlan"] = snapshot["vlan_bridge"]["vid"]
            if v.get("radio_name") and BANDS.get(v["radio_name"]) == v["radio"]:
                sta["radio_name"] = v["radio_name"]
            if not pin and port not in lan and port not in snapshot["_be14_native"]:
                continue
            # A copied snapshot cannot supply a rate for this ACK interval.
            for field in ("throughput", "rx_bytes-r", "tx_bytes-r"):
                sta.pop(field, None)
            sta["active"] = True
            seconds = idle.get(v["name"], {}).get(sta["mac"])
            if type(seconds) is int and type(sta.get("uptime")) is int and 0 <= seconds <= sta["uptime"]:
                sta["idletime"] = seconds
            if sta.get("is_mlo"):
                # finish() selected a single owner row for the entire MLD.
                continue
            ip = identity.local_ipv4.get((v["name"], sta["mac"]))
            if ip:
                sta.setdefault("ip", ip)
                name = identity.local_hostnames.get((v["name"], sta["mac"], sta["ip"]))
                if name and sta["ip"] == ip:
                    sta.setdefault("hostname", name)
            # An observed model is a device hint, never a custom fingerprint.
            hint = identity.local_models.get((v["name"], sta["mac"]))
            if hint:
                sta.setdefault("device_name", hint)


def station_report(snapshot, state, mac, surveys=None, netdev=None):
    """Normalize once for the AP inform and for read-only, on-demand LAN inspection."""
    static_networks = {(a["name"], a["bssid"]): a["identity_network"] for a in snapshot.get("aps", ())
                       if a.get("identity_network")}
    wireless = wireless_report(snapshot, state.get("report_wlans", {}), surveys, netdev)
    candidates = linked_local_reports(snapshot, state)
    wireless.local_pins = {(p["name"], p["bssid"]) for p in candidates.values()}
    wireless.lan_candidates = lan_candidates(snapshot, state)
    wireless.native_candidates = native_default_ports(snapshot)
    wireless.vlan_profile = vlan_profile(snapshot)
    wireless.tagged_candidates = vlan_candidates(snapshot, state)
    snapshot["_be14_vlan_local"] = {(a["name"], a["bssid"]) for a in snapshot.get("aps", ())
                                    if a.get("vlan_primary") is True}
    if wireless.lan_candidates:
        wireless.lan_scope = report_scope(state, mac)
    msg = dict(mac=mac)
    msg.update(INFORM_IDENTITY.finish(wireless, snapshot.get("_be14_before", {}), static_networks))
    # Same kernel clock as Traffic. A scan that ends after this association
    # census must wait for the next report to establish its owner.
    snapshot["_be14_station_ms"] = time.clock_gettime_ns(time.CLOCK_BOOTTIME) // 1_000_000
    snapshot["_be14_lan"] = INFORM_IDENTITY.lan_ports
    snapshot["_be14_lan_ipv6"] = INFORM_IDENTITY.lan_ipv6_status
    snapshot["_be14_sampled"] = INFORM_IDENTITY.sampled
    snapshot["_be14_misplaced"] = {mac: candidate for mac, candidate in INFORM_IDENTITY.misplaced.items()
                                    if mac in INFORM_IDENTITY.lan_owners}
    if snapshot.get("vap_inventory_incomplete"):
        # Preserve verified radio measurements without implying that APs disappeared.
        for field in ("vap_table", "fingerprints", "num_sta"):
            msg.pop(field, None)
    attach_local_reports(snapshot, state, msg, INFORM_IDENTITY, candidates)
    if wireless.lan_candidates:
        snapshot["_be14_lan_complete"] = (
            "num_sta" in msg and wireless.lan_candidates == INFORM_IDENTITY.lan_ports
            and all(s.get("active") is True and s.get("ap_mac") == mac
                    for v in msg.get("vap_table", ()) if (v["name"], v["bssid"]) in wireless.lan_candidates
                    for s in v.get("sta_table", ())))
    snapshot["_be14_lease_ips"] = {}
    if (snapshot.get("_be14_lan_complete") and not snapshot.get("automatic")
            and state.get("gcm") is True):
        # Reuse only IPv4 bindings already present in a verified station
        # row. A stale upstream DHCP lease can otherwise outlive a LAN move.
        clients = lan_clients(msg, snapshot)
        rows = [s for v in msg.get("vap_table", ()) for s in v.get("sta_table", ())]
        addresses = Counter(s.get("ip") for s in rows)
        owners = Counter(addr for s in rows for addr in {s["mac"], s.get("mld_mac")} if addr)
        # A peer still using its old Default address must not veto the
        # remaining LAN. Exclude that peer AND any claim to the same IP.
        misplaced = snapshot["_be14_misplaced"]
        old_ips = {candidate[1] for candidate in misplaced.values()}
        for owner, links in clients.items():
            row = links[0]
            ip = row.get("ip")
            if (len(links) == owners[owner] == 1 and not row.get("is_mlo") and not row.get("mld_mac")
                    and owner not in misplaced and ip and ip not in old_ips and addresses[ip] == 1
                    and INFORM_IDENTITY.lan_leases.get(owner) == ip):
                snapshot["_be14_lease_ips"][owner] = ip
    return msg


def report(snapshot, state):
    mac = inform_mac(snapshot, state, {})
    ipaddress.IPv4Address(snapshot["ip"])
    adopted = state["key"] != FACTORY_KEY
    # The E7 inform shortname and board ID resolve to UAPA697 in the UniFi catalog.
    msg = dict(type="uap", model=MODEL, sysid=0xA697, model_display="BPI-R4 BE14", version=firmware_version(snapshot.get("firmware_version")),
               hostname=socket.gethostname(), serial=mac.replace(":", "").upper(), mac=mac,
               ip=snapshot["ip"], inform_url=state["url"], x_authkey=state["key"],
               default=not adopted, _default_key=not adopted, state=4 if adopted else 1,
               fw_caps=3 | 4096 | 0x400000,  # multiple schedule windows and inverted windows
               support_wifi6e="6e" in snapshot["radios"],
               sshd_port=snapshot["sshd_port"], cfgversion=state["cfgversion"],
               uptime=int(float(Path("/proc/uptime").read_text().split()[0])), time=int(time.time()))
    if snapshot.get("driver_policy"):
        msg["wifi_caps"] = 131072  # WPA3
    modes = [parse_htmode(snapshot["radios"].get(band, {}).get("applied_htmode"))[0]
             for band in ("ng", "na", "6e")]
    eht = modes.count("EHT")
    if eht >= 2:
        msg["wifi_caps2"] = (64 if snapshot.get("driver_policy") else 0) | 1
    elif eht + modes.count(None) < 2 and snapshot.get("driver_policy"):
        # Advertise this complete bitmap only when the missing bands cannot
        # change the outcome. A partial status read must not clear the MLO bit.
        msg["wifi_caps2"] = 64  # AP name in beacon
    if adopted:
        msg.update(SYSTEM_STATS.report(msg["uptime"]))
        msg.update(management_addresses(snapshot))
        netdev = interface_snapshot()
        msg.update(station_report(snapshot, state, mac, RADIO_SURVEYS, netdev))
        msg.update(uplink_report(snapshot, netdev))
        # An adopted U7 record may have acknowledged a WLAN configuration
        # that omitted 6 GHz. Request a fresh one with the E7 capabilities.
        requested = snapshot.get("wlan_id") and binding_signature(snapshot) != state.get("applied_binding")
        if (snapshot.get("automatic") and snapshot.get("wlan_id") and "pending" not in state
                and not mlo_matches(snapshot, state)):
            requested = True
        if snapshot.get("automatic") and any(b.get("be14_ucg_managed") != "1" for band, b in snapshot["bindings"].items()
                                             if band not in state.get("inactive_bands", [])):
            requested = True
        if (requested or "automatic_wlans" not in state or state.get("wlan_model") != MODEL) and (
                state["gcm"] or state["url"].startswith("https://")):
            msg["cfgversion"] = "0"
    return msg


def reload_wifi():
    run(["ubus", "call", "network", "reload"])


def revision(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-zA-Z0-9_.:-]{1,128}", value):
        raise ValueError("invalid configuration revision")
    return value


def active(bindings, expected):
    if set(bindings) != set(expected):
        return False
    for band, target in expected.items():
        live = bindings[band]
        if live.get("section") != target["section"] or live.get("device") != target["device"]:
            return False
        if target.get("skipped"):
            continue
        if target.get("ungroup_only"):
            if (live.get("be14_ucg_mlo") or live.get("mldgroup") != "0"
                    or (live.get("observed") and live.get("profile_group") != "0")):
                return False
            continue
        if target.get("inactive"):
            if live.get("observed") or live.get("be14_ucg_mlo") or not (live.get("missing") or live.get("disabled") == "1"):
                return False
            continue
        settings = target["settings"]
        applied = live.get("applied", {})
        if "profile_policy" in live:
            actual = live["profile_policy"]
            for key in policy.FIELDS:
                if key in ("macfilter", "maclist", "macfile"):
                    continue
                if key in settings and actual.get(key) != settings[key]:
                    return False
            if settings.get("macfilter") in ("allow", "deny") and actual.get("macfilter") != settings["macfilter"]:
                return False
            if settings.get("macfilter") in ("allow", "deny") and not settings.get("macfile"):
                if sorted(actual.get("maclist") or []) != sorted(v.lower() for v in (settings.get("maclist") or [])):
                    return False
            if target.get("verify_beacon_off") and actual.get("beacon_ap_name"):
                return False
            if target.get("verify_acl_off") and actual.get("macfilter") != "disable":
                return False
        if (live.get("observed") != settings["ssid"] or
                (settings.get("be14_ucg_managed") == "1" and not live.get("bridge_attached")) or
                (settings.get("be14_ucg_mlo") and live.get("profile_group") != "1") or
                (target.get("verify_ungrouped") and live.get("profile_group") != "0") or
                any(live.get(k) != v for k, v in settings.items()) or
                any(applied.get(k, "0" if k == "mldgroup" else None) != v for k, v in settings.items()
                    if k not in ("be14_ucg_managed", "be14_ucg_mlo", "be14_ucg_scheduled", "network"))):
            return False
    return True


def confirm_revision(state, version, snapshot, expected):
    confirmed = dict(cfgversion=version, applied_binding=binding_signature(snapshot),
                     inactive_bands=sorted(b for b, target in expected.items() if target.get("inactive")),
                     scheduled_bands=sorted(b for b, target in expected.items() if target.get("scheduled")),
                     restricted_bands=sorted(b for b, target in expected.items() if target.get("restricted")),
                     mlo_status=next((t["mlo_status"] for t in expected.values() if "mlo_status" in t), None),
                     mlo_bands=sorted(b for b, t in expected.items() if t.get("settings", {}).get("be14_ucg_mlo")))
    if confirmed["mlo_bands"] and not mlo_matches(snapshot, confirmed, live=True):
        raise ValueError("MLO links not confirmed, revision withheld")
    if "pending" in state and not state["pending"].get("policy_fields"):
        confirmed["applied_binding"] = confirmed["applied_binding"][:-1]
    if "pending" in state and snapshot.get("automatic") and not state["pending"].get("group_fields"):
        # An older transaction never received the controller's MLO membership.
        # Ask for the current WLAN again after finishing that transaction.
        confirmed["applied_binding"] = confirmed["applied_binding"][:4]
    if state.get("failed_acl") and state["failed_acl"][:2] != [version, binding_signature(snapshot)]:
        state.pop("failed_acl")
    if any(k in state for k in ("pending", "withdrawal_reload", "failed_mlo")) or any(
            state.get(key) != value for key, value in confirmed.items()):
        state.update(confirmed)
        for key in ("pending", "withdrawal_reload", "failed_mlo"):
            state.pop(key, None)
        save(state)


def finish_pending(state, read=None, reload=None, wait=time.sleep):
    read = read or local
    reload = reload or reload_wifi
    pending = state["pending"]
    changes = pending["changes"]
    links = {b: t["settings"] for b, t in pending["expected"].items()
             if t.get("settings", {}).get("be14_ucg_mlo")}
    mlo_reload = bool(links) or any(ch["before"].get("be14_ucg_mlo") or ch["after"].get("be14_ucg_mlo")
                                    for ch in changes.values())

    def still_bound(snap):
        expected, current = pending["expected"], snap["bindings"]
        if (snap["wlan_id"] == pending["wlan_id"] and bool(snap.get("automatic")) == bool(pending.get("automatic"))
                and (not pending.get("automatic") or provision_network(snap) == pending.get("network"))
                and set(current) == set(expected) and
                all(current[band].get(field) == target[field] for band, target in expected.items()
                    for field in ("section", "device"))):
            return True
        # The owner changed the binding. Its old transaction can neither apply nor roll back.
        del state["pending"]
        save(state)
        return False

    def matches(binding, change, which):
        fields = change["before"].keys() | change["after"].keys()
        if mlo_reload and pending.get("group_fields") and pending.get("policy_fields"):
            fields.update(AUTO_FIELDS, policy.FIELDS)
        return (binding.get("section") == change["section"] and binding.get("device") == change["device"]
                and (not change.get("create") or bool(binding.get("missing")) == (which == "before"))
                and all(binding.get(k) == change[which].get(k) for k in fields))

    def replace(updates, rollback=False):
        peers = {b: pending["expected"][b] for b in links if b not in updates}
        read("replace", stations=False, wlan_id=pending["wlan_id"], changes=updates, automatic=bool(pending.get("automatic")),
             mlo_peers=peers,
             network=pending.get("network"), group_fields=pending.get("group_fields", False),
             policy_fields=pending.get("policy_fields", False), closing_only=bool(pending.get("closing_only")), rollback=rollback)
    snap = read("snapshot", stations=False)
    if not still_bound(snap):
        return
    bindings = snap["bindings"]

    def rollback():
        # A failed update on another band must not re-enable a withdrawn or restricted SSID.
        reversible = {c: ch for c, ch in changes.items() if not pending["expected"][c].get("inactive")
                      and not pending["expected"][c].get("ungroup_only")}
        # Do not reopen an existing dedicated AP with a superseded admission list.
        held = [c for c, ch in reversible.items() if pending.get("automatic") and pending.get("policy_fields")
                and ch["after"].get("macfilter") in ("allow", "deny")
                and any(ch["after"].get(k) != ch["before"].get(k) for k in ("macfilter", "maclist", "macfile"))]
        for c in held:
            ch = reversible[c]
            if ch["before"].get("be14_ucg_managed") == "1" and not ch.get("create"):
                paused = dict(ch["after"], disabled="1", mldgroup="0")
                paused.pop("be14_ucg_mlo", None)
                reversible[c] = dict(ch, before=paused)
        if reversible:
            fresh = read("snapshot", stations=False)
            if not still_bound(fresh):
                return
            current = fresh["bindings"]
            previous = {b: reversible.get(b, {}).get("before", t["settings"])
                        for b, t in pending["expected"].items() if t.get("settings")}
            previous_links = [b for b, target in previous.items() if target.get("be14_ucg_mlo")]
            prior = {b: dict(previous[b], managed_secondary=current[b].get("managed_secondary"))
                     for b in previous_links}
            if previous_links and (any(not current[b].get("mlo_capable") for b in previous_links)
                                   or not mlo_matches(dict(fresh, bindings=prior),
                                                      dict(mlo_status="configured", mlo_bands=previous_links))):
                # Removing a newly created link or holding an ACL can strand
                # an otherwise unchanged peer. Detach it in the same checked
                # commit, retaining its SSID, policy and network.
                for band in previous_links:
                    before = dict(previous[band], mldgroup="0")
                    before.pop("be14_ucg_mlo")
                    if band in reversible:
                        reversible[band] = dict(reversible[band], before=before)
                    else:
                        target = pending["expected"][band]
                        reversible[band] = dict(section=target["section"], device=target["device"],
                                                before=before, after=target["settings"])
            if all(matches(current.get(c, {}), ch, "after") for c, ch in reversible.items()):
                reverse = {c: dict(section=ch["section"], device=ch["device"], before=ch["after"],
                                   after=ch["before"], remove=bool(ch.get("create"))) for c, ch in reversible.items()}
                replace(reverse, rollback=True)
            elif not all(matches(current.get(c, {}), ch, "before") for c, ch in reversible.items()):
                raise ValueError("local edit prevents automatic rollback")
            if not mlo_reload or not pending.get("rollback_reload"):
                if mlo_reload:
                    pending["rollback_reload"] = True
                    save(state)
                reload()
        if any(ch["after"].get("be14_ucg_mlo") for ch in changes.values()):
            state["failed_mlo"] = [pending["version"], binding_signature(snap)]
        if held:
            state["failed_acl"] = [pending["version"], binding_signature(snap), sorted(held)]
        if reversible.keys() != changes.keys() or held:
            state.pop("applied_binding", None)
        del state["pending"]
        save(state)

    if pending.get("policy_fields") and pending.get("automatic") and state.get("schedule"):
        cache = state["schedule"]
        if cache.get("binding") == binding_signature(snap)[:4]:
            def newly_closed(row):
                band = row.get("radio") or BANDS.get(row.get("radio_name"))
                if not pending["expected"].get(band, {}).get("settings"):
                    return False
                try:
                    windows = schedule.normalize(row)
                except ValueError:
                    return True
                minute = schedule.site_minute(row["timezone"]) if row.get("timezone") else schedule.current_minute()
                return schedule.blocked(windows, minute)

            # Boot may have parked the scheduled BSS between the UCI write and radio
            # confirmation. Only accept that precise edit to a controller-owned link.
            parked = set()
            if pending.get("started_boot") != BOOT_ID.read_text().strip():
                try:
                    parked = set(PARKED.read_text().splitlines())
                except FileNotFoundError:
                    pass

            def boot_parked(binding, change, side):
                original = change[side]
                if (change["section"] not in parked or original.get("be14_ucg_managed") != "1"
                        or original.get("be14_ucg_scheduled") != "1" or original.get("disabled") == "1"):
                    return False
                after = dict(original, disabled="1")
                if after.pop("be14_ucg_mlo", None):
                    after["mldgroup"] = "0"
                return matches(binding, dict(change, **{side: after}), side)

            was_parked = any(boot_parked(bindings[c], ch, side) for c, ch in changes.items()
                             for side in ("before", "after"))
            # A change in the clock or a reboot must not adopt a concurrent local edit.
            consistent = any(all(matches(bindings[c], ch, side) or boot_parked(bindings[c], ch, side)
                                 for c, ch in changes.items()) for side in ("before", "after"))
            if consistent and (was_parked or any(newly_closed(row) for row in cache["rows"])):
                # Plan the withdrawal before superseding its persisted predecessor.
                # A fresh full revision can reopen eligible links once the clock and bridge settle.
                provision(cache["rows"], state, snap, cache["version"], closing_only=True, supersede=True)
                return
    restored_mlo = mlo_reload and pending.get("started_boot") != BOOT_ID.read_text().strip()
    if restored_mlo or links:
        # sysupgrade can capture the journal and wireless on different sides
        # of a commit. Only resume confirmation of an intact revision. This
        # also covers uncommitted *removal* of MLO and unchanged peer links.
        committed = all(matches(bindings[b], ch, "after") for b, ch in changes.items())
        peers = all(all(bindings[b].get(k) == target.get(k) for k in AUTO_FIELDS + policy.FIELDS)
                    for b, target in links.items() if b not in changes)
        if not peers or (restored_mlo and (snap.get("mlo_recovered") or not committed)):
            del state["pending"]
            state.pop("applied_binding", None)
            save(state)
            return

    if pending.get("rollback"):
        rollback()
        return

    # Resume safely on either side of UCI's atomic file replacement.
    written_here = False
    if changes and all(matches(bindings[c], ch, "before") for c, ch in changes.items()):
        if links and (snap.get("mlo_busy") or snap.get("stale_mlo")
                      or not all(bindings[b].get("mlo_capable") for b in links)):
            # Re-plan if the hardware group or a selected radio became unavailable.
            del state["pending"]
            state.pop("applied_binding", None)
            save(state)
            return
        if pending.get("automatic") and (snap.get("missing_selection") or
                (not pending.get("closing_only") and any(ch["after"].get("disabled") != "1" for ch in changes.values())
                 and not controller_bridge(snap))):
            raise ValueError("controller uplink unavailable")
        replace(changes)
        written_here = True
    elif not all(matches(bindings[c], ch, "after") for c, ch in changes.items()):
        raise ValueError("concurrent local WLAN edit, pending revision withheld")
    try:
        # A restore can boot netifd with the fully committed group before
        # the agent resumes. Never reload that live group a second time.
        if changes and "mlo_reload_at" not in pending:
            restored = False
            if mlo_reload:
                boot = BOOT_ID.read_text().strip()
                # If the committed group predates this boot, netifd already
                # owns startup, including DFS. Do not reload while it settles.
                restored = not written_here and pending.get("started_boot") != boot
                pending.update(mlo_reload_at=int(time.time()), mlo_boot=boot, mlo_uptime=int(time.monotonic()))
                save(state)
            if not restored:
                reload()
        attempts = 1 if mlo_reload else 21
        for attempt in range(attempts):
            fresh = read("snapshot", stations=False)
            if not still_bound(fresh):
                return
            bindings = fresh["bindings"]
            if active(bindings, pending["expected"]):
                if pending.get("closing_only"):
                    state.pop("applied_binding", None)
                    del state["pending"]
                    save(state)
                    return
                confirm_revision(state, pending["version"], fresh, pending["expected"])
                return
            if attempt + 1 < attempts:
                wait(1)
    except (OSError, ValueError, subprocess.SubprocessError):
        if "pending" not in state:
            raise
    # A multi-radio restart can include a DFS channel check. Keep sending informs
    # while the radios settle, and request the reload only once per transaction.
    if "mlo_reload_at" in pending:
        boot = BOOT_ID.read_text().strip()
        now = int(time.monotonic())
        if pending.get("mlo_boot") != boot or "mlo_uptime" not in pending:
            # A reboot or an upgrade from a wall-clock-only transaction.
            pending.update(mlo_boot=boot, mlo_uptime=now)
            save(state)
        # The vendor driver's 5 GHz weather-radar CAC takes 605 seconds.
        target_5g = pending["expected"].get("na", {}).get("settings")
        waiting_for_5g = target_5g and bindings["na"].get("observed") != target_5g["ssid"]
        if now - pending["mlo_uptime"] < (660 if waiting_for_5g else 180):
            return
    pending["rollback"] = True
    save(state)
    rollback()
    raise ValueError("WLAN did not become active, revision withheld")


def adoption_offer(msg):
    if msg.get("_type") == "cmd" and msg.get("cmd") in ("set-adopt", "adopt"):
        return msg.get("key"), {}
    mgmt = flat(msg.get("mgmt_cfg", "")) if msg.get("_type") == "setparam" else {}
    return mgmt.get("authkey"), mgmt


# Retain aggregate measurements and a short-lived index of acknowledged
# rates and delivery totals. No application details or controller secrets.
REPORT_INFO = Path("/var/run/be14-ucg-report.json")


def report_scope(state, mac):
    import hashlib
    return hashlib.sha256((state["url"] + "|" + mac + "|" + state["key"]).encode()).hexdigest()


def report_info(state, *, with_sessions=False):
    try:
        last = json.loads(REPORT_INFO.read_text())
        if (state["key"] != FACTORY_KEY and last.pop("scope") == report_scope(state, state["adopted_mac"])
                and 0 <= time.time() - last["at"] < 120):
            if not 0 <= time.time() - last.get("configured_at", 0) <= 86400:
                last.pop("configuration", None)
                last.pop("configured_at", None)
            last.pop("affiliations", None)
            if not with_sessions:
                last.pop("lan_sessions", None)
            return last
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        pass
    return {}


def counted(row):
    rx, tx = row.get("rx_bytes"), row.get("tx_bytes")
    return type(rx) is int and type(tx) is int and rx >= 0 and tx >= 0


def session_tag(key):
    # Same authenticated AP, driver generation, owner, bridge and exact links.
    # Keep raw addresses, SSIDs and driver cookies out of the rate index.
    import hashlib
    return hashlib.sha256(json.dumps(key, separators=(",", ":")).encode()).hexdigest()[:32]


ActivityLink = namedtuple("ActivityLink", "member count sta vap first first_mpdu on_lan on_native")
ActivitySample = namedtuple("ActivitySample", "at values radio binding_since_ms delivery")


def activity_window(previous, links, values, now):
    if previous is None:
        return None
    prior = previous.values
    dt = now - previous.at
    if not 0.25 <= dt <= 75:
        return None
    # The opening census must fall between the last acknowledged counters
    # and this closing census, even if a reset caught up before the latter.
    rows = []
    total_rx = total_tx = delta_up = delta_down = raw_up = raw_down = 0
    for link, (rx, tx), (a, b) in zip(links, values, prior):
        if (link.on_lan or link.on_native) and not (
                a <= link.first["rx_bytes"] <= rx and b <= link.first["tx_bytes"] <= tx):
            return None
        up, down = rx - a, tx - b
        if up < 0 or down < 0:
            return None
        rate_up, rate_down = int(up / dt), int(down / dt)
        rows.append((up, down, rate_up, rate_down, None, None))
        total_rx += rx
        total_tx += tx
        delta_up += up
        delta_down += down
        raw_up += rate_up
        raw_down += rate_down
    if (delta_up + delta_down) / dt > 0x7fffffff:
        return None
    return rows, (total_rx, total_tx, delta_up, delta_down, raw_up, raw_down)


def sampled_sessions(sessions, previous, now):
    # Bound scratch memory and never split an MLD across calls. A rejected
    # native window is authoritative. Only a missing batch uses Python.
    returning = ((key, links, lan, previous.get(key)) for key, links, lan in sessions)
    while groups := list(islice(returning, 64)):
        buf = native_collect.activity_batch(groups, now)
        index = 0
        for key, links, lan, prior in groups:
            values = tuple((link.sta["rx_bytes"], link.sta["tx_bytes"]) for link in links)
            if prior is None:
                window = None
            elif buf is None:
                window = activity_window(prior, links, values, now)
            else:
                window = native_collect.activity_result(buf, index, len(links))
                index += len(links)
            yield key, links, lan, prior, values, window


class LocalActivity:
    """One acknowledged sample per owner and exact set of associated links."""
    def __init__(self):
        self.previous = {}
        self.address_only_rejected = None

    @staticmethod
    def sessions(payload, snapshot, state):
        lan = snapshot.get("_be14_lan", set())
        native = snapshot.get("_be14_native", set())
        if (not (lan or native or state.get("local_reports")) or state.get("key") in (None, FACTORY_KEY)
                or state.get("adopted_mac") != payload.get("mac")):
            return
        scope = report_scope(state, payload["mac"])
        groups = defaultdict(list)
        before_ports = snapshot.get("_be14_before", {})
        tagged_ports = snapshot.get("_be14_tagged", ())
        for v in payload.get("vap_table", ()):
            port = tuple(v.get(k) for k in ("name", "bssid", "essid", "radio"))
            before = before_ports.get(port)
            pair = port[:2]
            on_lan = pair in lan
            on_native = pair in native
            tagged = pair in tagged_ports
            if not before or not (on_lan or on_native or valid_wlan_id(v.get("id"))):
                continue
            binding, (index, bridge, cookie, peers) = before
            if not binding or not binding[1] or binding[1][0] != "local":
                continue
            metrics = getattr(peers, "metrics", {})
            totals = getattr(peers, "tx_mpdus", {})
            setup = getattr(peers, "setup", ())
            for sta in v.get("sta_table", ()):
                mac = sta.get("mac")
                if (sta.get("active") is not True or sta.get("ap_mac") != payload["mac"]
                        or mac not in peers or not counted(sta)):
                    continue
                first = metrics.get(mac, {})
                if (on_lan or on_native) and (not counted(first) or first["rx_bytes"] > sta["rx_bytes"]
                                              or first["tx_bytes"] > sta["tx_bytes"]):
                    continue
                role, owner, _, _ = peers[mac]
                if role == 2:
                    if not (on_lan or on_native) or sta.get("mld_mac") != owner or sta.get("is_mlo") is not True:
                        continue
                    count = peers.link_counts.get(mac)
                elif role == 1 and owner == mac:
                    count = 1
                else:
                    continue
                member = (mac, port, v.get("id"), binding, index, bridge, cookie, peers[mac],
                          mac in setup, on_lan, on_native)
                # A lease can move without a Wi-Fi reassociation. Neither
                # a rate delta nor a previous ACK may cross the address
                # boundary. Never put an address in the public rate index.
                if (on_lan or tagged) and role == 1:
                    member += (sta.get("ip"),)
                if tagged:
                    member += (sta["vlan"],)
                total = totals.get(mac)
                retries = first.get("tx_retries")
                first_mpdu = None
                if type(retries) is int and type(total) is int and 0 <= retries <= total < 1 << 63:
                    first_mpdu = (total - retries, retries)
                groups[owner].append(ActivityLink(member, count, sta, v, first, first_mpdu, on_lan, on_native))
        for owner, links in groups.items():
            first_link = links[0]
            if first_link.count != len(links):
                continue
            if len(links) == 1:
                members = (first_link.member,)
            else:
                if any(link.count != len(links) or link.on_lan != first_link.on_lan
                       or link.on_native != first_link.on_native for link in links):
                    continue
                links.sort(key=lambda link: link.sta["mac"])
                members = tuple(link.member for link in links)
            yield (scope, owner, members), links, first_link.on_lan

    def prepare(self, payload, snapshot, state):
        previous, self.previous = self.previous, {}
        pending = {}
        # Reference only station objects in this payload. Keep packet
        # baselines private to the acknowledged session, off the wire.
        samples = {}
        snapshot.pop("_be14_rate_ms", None)
        snapshot.pop("_be14_sessions", None)
        snapshot.pop("_be14_native_rates", None)
        snapshot["_be14_bound_since"] = {}
        snapshot.pop("_be14_new_binding", None)
        if (payload.get("default") is not False or state.get("key") in (None, FACTORY_KEY)
                or state.get("adopted_mac") != payload.get("mac")):
            return pending
        now = snapshot.get("_be14_sampled")
        if now is None:
            now = time.monotonic()
        lan = snapshot.get("_be14_lan", set())
        native = snapshot.get("_be14_native", set())
        # Default shares radio observations only. During controller
        # backoff keep the existing byte-rate path running independently.
        if snapshot.get("_be14_radio_limited"):
            native = set()
        sessions = self.sessions(payload, snapshot, state)
        for key, links, on_lan, prior, values, window in sampled_sessions(sessions, previous, now):
            observe_radio = on_lan or (links[0].on_native and bool(native))
            since = None
            delivery = {}
            lease = snapshot.get("_be14_lease_ips", {}).get(key[1])
            stamp = snapshot.get("_be14_station_ms")
            if (on_lan and lease and len(links) == 1 and links[0].sta.get("ip") == lease
                    and type(stamp) is int and stamp > 0):
                # Only carry the start of an uninterrupted chain of
                # authenticated observations. Traffic uses CLOCK_BOOTTIME.
                if window and prior.binding_since_ms is not None and prior.binding_since_ms < stamp:
                    since = prior.binding_since_ms
                    snapshot["_be14_bound_since"][key[1]] = since
                    if (prior.delivery and snapshot.get("dpi_reporting") is True
                            and 0 <= stamp - prior.delivery["observed_ms"] < 120000):
                        delivery.update(prior.delivery)
                else:
                    since = stamp
                    snapshot["_be14_new_binding"] = True
            if not window:
                radio = [radio_sample(link, now) for link in links] if observe_radio else []
                pending[key] = ActivitySample(now, values, radio, since, delivery)
                samples.update((id(link.sta), r) for link, r in zip(links, radio))
                continue
            dt, history = now - prior.at, prior.radio
            deltas, (up_bytes, down_bytes, delta_up, delta_down, raw_up, raw_down) = window
            shown_up, shown_down = raw_up, raw_down
            radio = []
            interval_ms = counter_ms = round(dt * 1000)
            # Network combines affiliated rows. Emit each physical delta
            # only once. AP RX is client upload, AP TX is client download.
            for i, (up, down, rx, tx, clean, retry) in enumerate(deltas):
                sta = links[i].sta
                if observe_radio:
                    single = len(links) == 1 and not sta.get("is_mlo") and not sta.get("mld_mac")
                    # Rates can span the end of a telemetry pause. Retry
                    # counters must start with a new baseline in that case.
                    prior_radio = history[i] if history else None
                    radio.append(radio_sample(links[i], now, prior_radio, down, up if single else 0, clean, retry))
                    samples[id(sta)] = radio[-1]
                    if on_lan and single:
                        shown_up, shown_down, interval_ms = display_rate(
                            radio[-1], prior_radio, dt, up, down, rx, tx, counter_ms)
                        rx, tx = shown_up, shown_down
                sta["rx_bytes-r"] = rx
                sta["tx_bytes-r"] = tx
                sta["throughput"] = rx + tx
            if observe_radio and len(links) > 1 and any("tx_retries_mov" not in link.sta for link in links):
                for link in links:
                    link.sta.pop("tx_retries_mov", None)
                    link.sta.pop("wifi_tx_attempts_mov", None)
            if links[0].on_native:
                # The AP-wide num_sta counts owners, not individual MLO links.
                snapshot.setdefault("_be14_native_rates", {})[key[1]] = shown_up + shown_down
            pending[key] = ActivitySample(now, values, radio, since, delivery)
            if on_lan:
                snapshot["_be14_rate_ms"] = counter_ms
                snapshot.setdefault("_be14_sessions", {})[key] = dict(
                    binding_confirmed=key[1] in snapshot["_be14_bound_since"],
                    # Updated only by an included window. Pending state is
                    # promoted together with the protected Inform reply.
                    application_window=delivery,
                    up=shown_up, down=shown_down, interval_ms=interval_ms, counter_ms=counter_ms,
                    raw_up=raw_up, raw_down=raw_down,
                    # Keep byte evidence for clock comparisons in the local
                    # ACK index only. This is not an extra Inform counter.
                    up_bytes=up_bytes, down_bytes=down_bytes, delta_up=delta_up, delta_down=delta_down,
                    score_age_ms=[sample.get("held_ms", 0) if "quality" in sample else None
                                  for sample in radio],
                    scores=[link.sta.get("satisfaction") for link in links])
        complete_lan = bool(lan and snapshot.get("_be14_lan_complete"))
        complete_upstream = bool(native and "num_sta" in payload and native == upstream_ports(snapshot, state))
        if complete_lan or complete_upstream:
            radio_summary(payload, (lan if complete_lan else set()) | (native if complete_upstream else set()), samples)
        # Cadence is AP-wide. Never change it for mixed or unverified inventories.
        if ((pending or complete_lan) and "num_sta" in payload and not snapshot.get("vap_inventory_incomplete")
                and snapshot.get("_be14_lan_complete", True)
                and all(a.get("inform_binding") == "local" for a in snapshot["aps"])):
            payload["inform_min_interval"] = 1
        return pending


LOCAL_ACTIVITY = LocalActivity()


def tagged_radio_identity(payload, snapshot):
    """Supplement only verified, local tagged BSSes on a protected Inform.

    Network can also see the same MAC on the gateway trunk. Keep the
    VLAN and wireless association on the same observation. A WLAN ID is
    never inferred from the VID, SSID, or a client address.
    """
    tagged = snapshot.get("_be14_tagged")
    if not tagged or snapshot.get("_be14_radio_limited"):
        return False
    present = False
    for vap in payload.get("vap_table", ()):
        if (vap["name"], vap["bssid"]) not in tagged:
            continue
        for sta in vap.get("sta_table", ()):
            if (sta.get("active") is not True or sta.get("ap_mac") != payload["mac"]
                    or sta.get("vlan") != snapshot["vlan_bridge"]["vid"]
                    or sta.get("bssid") != vap["bssid"] or sta.get("vap_name") != vap["name"]
                    or sta.get("radio") != vap["radio"] or not sta.get("channel")
                    or sta["channel"] != vap.get("channel")):
                continue
            present = True
            vap["vlan"] = sta["vlan"]
            sta["is_wired"] = False
            modes = [mode[5:] for mode in MODES if sta.get(mode) is True]
            if len(modes) == 1:
                sta["radio_proto"] = modes[0]
            # Use the unfloored AP measurement only for this interval.
            # Never project the list view's default or a held idle score.
            score = sta.get("satisfaction_real")
            if "satisfaction_now" in sta and type(score) is int and 0 < score <= 100:
                sta["wifi_experience_score"] = score
    return present


def lan_identity(payload, snapshot, state, scope):
    """Annotate existing LAN evidence only on an ordinary paired GCM Inform."""
    if (not scope or state.get("gcm") is not True
            or any(k in state for k in ("pending", "adoption_window", "adoption_candidate"))
            or snapshot.get("automatic") or not snapshot.get("_be14_lan")):
        UPLINK_NEIGHBOR.close()
        return False
    optional = False
    if snapshot.get("_be14_local_lldp") and not payload.get("lldp_table"):
        UPLINK_NEIGHBOR.close()
        payload["lldp_table"] = snapshot["_be14_local_lldp"]
        optional = True
    elif payload.get("uplink") and not payload.get("lldp_table"):
        peers, source = UPLINK_NEIGHBOR.poll(scope, payload["if_table"][0])
        snapshot["_be14_lldp_source"] = source
        if peers is not None:
            payload["lldp_table"] = peers
            optional = True
    else:
        UPLINK_NEIGHBOR.close()

    # Model selection and address evidence are independent. Use the same
    # already-associated station and LAN lease as the application report.
    # This is an AP identity hint, never a gateway port or neighbor entry.
    bound = snapshot.get("_be14_bound_since", {})
    if not bound or not snapshot.get("_be14_lan_complete"):
        return optional
    clients = lan_clients(payload, snapshot)
    hosts = payload.get("fingerprints", {}).get("hosts", [])
    held = LOCAL_ACTIVITY.address_only_rejected
    if held and held[0] == scope and time.monotonic() < held[1]:
        snapshot["_be14_address_only_paused"] = True
    by_mac = defaultdict(list)
    claimed = set()
    for host in hosts:
        by_mac[host["mac"]].append(host)
        if host.get("ip"):
            claimed.add(host["ip"])
    for key, session in snapshot.get("_be14_sessions", {}).items():
        owner = key[1]
        ip = snapshot["_be14_lease_ips"].get(owner)
        links = clients.get(owner, ())
        if (owner not in bound or not ip or ip in claimed or len(links) != 1
                or not unicast(owner) or links[0].get("is_mlo") or links[0].get("mld_mac")
                or links[0].get("mac") != owner or links[0].get("ip") != ip
                or len(by_mac[owner]) > 1):
            continue
        if by_mac[owner]:
            host = by_mac[owner][0]
            if "ip" in host:
                continue
            host["ip"] = ip
        else:
            # Do not assert a model, vendor, DHCP signature or confidence.
            if snapshot.get("_be14_address_only_paused"):
                session["address_only_paused"] = True
                continue
            hosts.append(dict(mac=owner, ip=ip))
            snapshot["_be14_address_only"] = True
        claimed.add(ip)
        session["fingerprint_ipv4"] = True
        optional = True
    if hosts:
        payload.setdefault("fingerprints", {})["hosts"] = hosts
    return optional


def activity_interval(msg, payload, snapshot, state, elapsed):
    """Adjust only protected local heartbeat cycles, never a provisioning reply."""
    requested = msg.get("interval")
    native = snapshot.get("_be14_native", set())
    complete = bool(native and native == upstream_ports(snapshot, state)
                    and all((v["name"], v["bssid"]) in native for v in payload.get("vap_table", ())))
    if (msg.get("_type") != "noop" or type(requested) is not int
            or payload.get("inform_min_interval") != 1
            or not (requested in (1, 2) or ((complete or snapshot.get("_be14_lan_complete"))
                                           and 3 <= requested <= 60))):
        return None
    target = min(requested, 5) if state.get("schedule") else requested
    # Network varies the idle heartbeat within 10-14 s. Keep live view, longer backoff
    # requests, slow polls and mixed/local recovery cycles on their own clock.
    sessions = snapshot.get("_be14_sessions", {})
    if (10 <= requested <= 14 and elapsed < 1.5
            and not snapshot.get("automatic")
            and not state.get("pending") and not state.get("schedule")):
        # Get the second census promptly after a move, without a separate
        # post or a replay. Respect live view, mixed networks and backoff.
        if (snapshot.get("_be14_new_binding") and snapshot.get("_be14_lan_complete")
                and not snapshot.get("_be14_radio_limited")
                and all((v["name"], v["bssid"]) in snapshot["_be14_lan"]
                        for v in payload["vap_table"])):
            target = min(target, 3)
        if snapshot.get("_be14_misplaced"):
            return target
        rates = snapshot.get("_be14_native_rates", {})
        if complete and rates and len(rates) == payload.get("num_sta"):
            rate = sum(rates.values())
        elif (snapshot.get("_be14_lan_complete") and sessions and len(sessions) == payload.get("num_sta")
              and all((v["name"], v["bssid"]) in snapshot["_be14_lan"] for v in payload["vap_table"])):
            rate = sum(s["raw_up"] + s["raw_down"] for s in sessions.values())
            # Traffic replaces its only window each scan. At low rates the
            # idle heartbeat can be longer than a scan. Leave a second chance
            # for a window published while the station census was running.
            period = snapshot.get("_be14_app_interval_ms")
            if period and snapshot.get("_be14_app_decision") in (
                    "included", "already_consumed", "awaiting_station_sample", "awaiting_bound_window",
                    "no_verified_apps"):
                target = min(target, max(3, period // 2000))
        else:
            return target
        if rate >= 16 * 1024:
            target = min(target, 3 if rate >= 128 * 1024 else 5)
    return target


def live_delay(requested, elapsed):
    # No concurrent polls or catch-up loops. Leave at least half the cycle
    # free when radio collection or the controller is slow.
    return max(requested - elapsed, elapsed, 0.5)


def wireless_counts(vaps):
    """Count only links present in this inform. Unknown counters stay unknown."""
    tables = [v["sta_table"] for v in vaps if isinstance(v.get("sta_table"), list)]
    counts = dict(vaps=len(vaps), station_tables=len(tables))
    rows = [s for table in tables for s in table]
    counts["links"] = len(rows) if tables else None
    counts["measured_links"] = sum(counted(s) for s in rows) if tables else None
    for field in ("rx_rate", "tx_rate"):
        counts[field + "_links"] = (sum(type(s.get(field)) is int and s[field] > 0 for s in rows)
                                    if tables else None)
    return counts


def wireless_breakdown(payload, snapshot, state=None):
    # Attribute only exact, unique BSSes from the original measurement.
    # A same-name catalogue entry or an absent ID cannot establish ownership.
    if "vap_table" not in payload:
        return None

    def port(ap):
        return tuple(ap.get(k) for k in ("name", "bssid", "essid", "radio"))

    def unique(rows):
        names = Counter(r.get("name") for r in rows)
        bssids = Counter(r.get("bssid") for r in rows)
        return {port(r) for r in rows if all(port(r)) and names[r["name"]] == bssids[r["bssid"]] == 1}

    aps, vaps = snapshot.get("aps", ()), payload["vap_table"]
    matched = unique(aps) & unique(vaps)
    bindings = {port(ap): ap.get("inform_binding") for ap in aps if port(ap) in matched}
    groups = {"local": [], "managed": [], "unconfirmed": []}
    candidates = linked_local_reports(snapshot, state) if state else {}
    for v in vaps:
        owner = bindings.get(port(v))
        pin = candidates.get((v.get("radio"), v.get("essid")))
        group = "unconfirmed"
        if owner == "local" and "id" not in v:
            group = "local"
        elif owner == "local" and pin and v.get("id") == pin["id"]:
            group = "local"
        elif valid_wlan_id(owner) and v.get("id") == owner:
            group = "managed"
        groups[group].append(v)
    return {k: wireless_counts(v) for k, v in groups.items()}


def lan_clients(payload, snapshot):
    groups = defaultdict(list)
    for v in payload.get("vap_table", ()):
        if (v["name"], v["bssid"]) not in snapshot.get("_be14_lan", ()):
            continue
        for s in v.get("sta_table", ()):
            if s.get("active") is True and s.get("ap_mac") == payload["mac"]:
                groups[s.get("mld_mac", s["mac"])].append(s)
    return groups


def lan_summary(payload, snapshot):
    groups = lan_clients(payload, snapshot)
    rows = [s for links in groups.values() for s in links]
    measured = sum(all(counted(s) for s in links) for links in groups.values())
    rated = sum(all("throughput" in s and "rx_bytes-r" in s and "tx_bytes-r" in s
                    for s in links) for links in groups.values())
    families = [{ipaddress.IPv6Address(addr).packed[0] for s in links
                 for addr in s.get("ipv6_addresses", ())} for links in groups.values()]
    # Totals cover only the reported wireless associations, including LAN
    # traffic. Missing counters cannot become zero or a partial rate.
    result = dict(clients=len(groups), links=len(rows), measured_clients=measured, rated_clients=rated,
                  mlo_clients=sum(any(s.get("is_mlo") for s in links) for links in groups.values()),
                  ipv4_clients=sum(any(s.get("ip") for s in links) for links in groups.values()),
                  ipv6_clients=sum(any(s.get("ipv6_addresses") for s in links) for links in groups.values()),
                  ipv6_global_clients=sum(any(b >> 5 == 1 for b in first) for first in families),
                  ipv6_ula_clients=sum(any(b & 0xfe == 0xfc for b in first) for first in families),
                  old_subnet_clients=len(snapshot.get("_be14_misplaced", {})),
                  ipv6_addresses=sum(len(s.get("ipv6_addresses", ())) for s in rows))
    if snapshot.get("_be14_lan_ipv6") is not None:
        result["ipv6_evidence"] = snapshot["_be14_lan_ipv6"]
    result["verified_lease_clients"] = len(snapshot.get("_be14_lease_ips", {}))
    result["confirmed_binding_clients"] = len(snapshot.get("_be14_bound_since", {}))
    result["address_only_paused"] = bool(snapshot.get("_be14_address_only_paused"))
    result["fingerprint_ipv4_clients"] = sum(
        bool(h.get("ip")) for h in payload.get("fingerprints", {}).get("hosts", ()))
    sessions = list(snapshot.get("_be14_sessions", {}).values())
    if rated and sessions:
        result["counter_window_ms"] = snapshot["_be14_rate_ms"]
        spans = {s["interval_ms"] for s in sessions}
        if len(spans) == 1:
            result["rate_window_ms"] = next(iter(spans))
        else:
            result["rate_window_range_ms"] = [min(spans), max(spans)]
        result["held_scores"] = sum(bool(age) for s in sessions for age in s["score_age_ms"])
    complete = snapshot.get("_be14_lan_complete")
    result["inventory_complete"] = bool(complete)
    if complete and rows and measured == len(groups):
        result["wlan_bytes"] = dict(up=sum(s["rx_bytes"] for s in rows), down=sum(s["tx_bytes"] for s in rows))
    if complete and rows and rated == len(groups):
        result["wlan_bytes_per_second"] = dict(up=sum(s["rx_bytes-r"] for s in rows),
                                               down=sum(s["tx_bytes-r"] for s in rows))
        if len(sessions) == rated:
            result["counter_bytes_per_second"] = dict(up=sum(s["raw_up"] for s in sessions),
                                                      down=sum(s["raw_down"] for s in sessions))
    return result


def observe_report(msg, payload, state, domains, snapshot=None):
    if (state["key"] == FACTORY_KEY or payload.get("default") is not False or
            state.get("adopted_mac") != payload.get("mac")):
        return
    typ = msg.get("_type")
    if typ not in ("setparam", "setstate", "noop"):
        return
    vaps = payload.get("vap_table", [])
    data = wireless_counts(vaps)
    data.update(at=int(time.time()), vaps=len(vaps) if "vap_table" in payload else None,
                uplink_counters=any(counted(r) for r in payload.get("if_table", [])),
                lldp_neighbors=len(payload["lldp_table"]) if "lldp_table" in payload else None)
    if snapshot is not None:
        if "_be14_app_decision" in snapshot:
            data["application_window"] = snapshot["_be14_app_decision"]
        if snapshot.get("_be14_lldp_source"):
            data["lldp_source"] = snapshot["_be14_lldp_source"]
        for row in payload.get("if_table", ()):
            if row.get("name") == payload.get("uplink") and counted(row):
                data["inform_uplink"] = {k: row[k] for k in ("name", "rx_bytes", "tx_bytes")}
        if "_be14_reply_ms" in snapshot:
            data.update(post_at_ms=snapshot["_be14_post_ms"], reply_at_ms=snapshot["_be14_reply_ms"])
        data["inventory_incomplete"] = bool(snapshot.get("vap_inventory_incomplete"))
        data["by_binding"] = wireless_breakdown(payload, snapshot, state)
        if snapshot.get("_be14_lan") and "vap_table" in payload:
            data["lan"] = lan_summary(payload, snapshot)
            sessions = snapshot.get("_be14_sessions", {})
            if snapshot.get("_be14_lan_complete") and 0 < len(sessions) <= 512:
                data["lan_sessions"] = dict(sampled=snapshot["_be14_sampled"], inform_at=payload.get("time"),
                                            rates={session_tag(k): v for k, v in sessions.items()})
            if typ == "noop" and type(msg.get("interval")) is int:
                data["lan"]["requested_seconds"] = msg["interval"]
                if snapshot.get("_be14_target"):
                    data["lan"]["target_seconds"] = snapshot["_be14_target"]
        local = {a["name"] for a in snapshot.get("aps", ()) if a.get("inform_binding") == "local"}
        native = snapshot.get("_be14_native", set())
        if snapshot.get("_be14_lan") or native:
            if snapshot.get("_be14_radio_limited"):
                data["radio_extensions_paused"] = True
                if snapshot.get("_be14_lan"):
                    data["lan_extensions_paused"] = True
            tables = {r["radio"]: r for r in payload.get("radio_table", ())}
            for stats in payload.get("radio_table_stats", ()):
                band = stats["radio"]
                table = tables.get(band, {})
                fields = ("name", "radio", "up", "channel", "bw", "tx_power", "num_sta",
                          "cu_total", "cu_self_tx", "cu_self_rx", "tx_packets", "tx_retries", "tx_retries_pct")
                info = {k: stats[k] for k in fields if k in stats}
                if "satisfaction" in stats:
                    info["operating_satisfaction"] = stats["satisfaction"]
                info.update(table.get("athstats", {}))
                for field in ("spectrum_table", "spectrum_table_time"):
                    if field in table:
                        info[field] = table[field]
                source = snapshot.get("_be14_airtime", {}).get(band)
                if source:
                    info["airtime_source"] = source
                    if source == "brf1":
                        info["airtime_normalized_ms"] = 500
                data.setdefault("radio_stats", []).append(info)
        mapped = [v for v in vaps if v["name"] in local and valid_wlan_id(v.get("id"))]
        data["local_mapped"] = wireless_counts(mapped) if "vap_table" in payload else None
        # Report what actually left the AP even when no WLAN ID was assigned.
        # Never retain client identifiers or infer the PHY from AP capabilities.
        for v in vaps:
            rows = v.get("sta_table")
            if v["name"] not in local or not rows:
                continue
            info = dict(
                radio=v.get("radio"), channel=v.get("channel"), mapped=valid_wlan_id(v.get("id")),
                native_default=((v["name"], v["bssid"]) in native
                                and (v["name"], v["bssid"]) not in snapshot.get("_be14_tagged", ())),
                links=len(rows), radio_links=sum(bool(s.get("radio_name") and s.get("radio")) for s in rows),
                channel_links=sum(bool(s.get("channel")) for s in rows),
                phy_links=sum(any(s.get(k) for k in MODES) for s in rows),
                retry_delta_links=sum("tx_retries_mov" in s for s in rows),
                fresh_experience_links=sum("satisfaction_now" in s for s in rows),
                experience_links=sum("satisfaction" in s for s in rows))
            if (v["name"], v["bssid"]) in snapshot.get("_be14_tagged", ()):
                vid = snapshot["vlan_bridge"]["vid"]
                info.update(vlan=vid, associated_links=sum(
                    s.get("active") is True and s.get("ap_mac") == payload["mac"]
                    and s.get("bssid") == v["bssid"] and s.get("vlan") == vid for s in rows),
                    ipv4_links=sum(bool(s.get("ip")) for s in rows))
            info.update({k: v[k] for k in ("freq", "bw", "tx_power", "avg_client_signal", "cu_total",
                                           "cu_self_tx", "cu_self_rx", "satisfaction") if k in v})
            if all("rx_bytes-r" in s and "tx_bytes-r" in s for s in rows):
                info["wlan_bytes_per_second"] = dict(up=sum(s["rx_bytes-r"] for s in rows),
                                                     down=sum(s["tx_bytes-r"] for s in rows))
            data.setdefault("local_radio", []).append(info)
        if snapshot.get("_be14_tagged"):
            # Keep the receipt scoped to this profile. Link totals include
            # affiliates, so they must not be labelled as client counts.
            profile = snapshot["vlan_bridge"]
            rows = [r for r in data.get("local_radio", ()) if r.get("vlan") == profile["vid"]]
            data["vlan_report"] = dict(
                at=data["at"], bridge=profile["bridge"], network=profile["network"], vid=profile["vid"],
                associated=sum(r["associated_links"] for r in rows),
                addresses=sum(r["ipv4_links"] for r in rows),
                scored=sum(r["experience_links"] for r in rows),
                fresh=sum(r["fresh_experience_links"] for r in rows))
        reported = {(v["name"], v["bssid"]) for v in mapped}
        reported.update(snapshot.get("_be14_lan", ()))
        reported.update(snapshot.get("_be14_native", ()))
        stations = [s for v in vaps if (v["name"], v["bssid"]) in reported for s in v.get("sta_table", ())]
        if stations:
            data["local_activity"] = dict(ipv4_links=sum(bool(s.get("ip")) for s in stations),
                                          sampled_links=sum("throughput" in s for s in stations),
                                          moving_links=sum(s.get("throughput", 0) > 0 for s in stations))
            # Summarize the exact wire sample, without retaining client
            # identifiers. A receipt only confirms transport to Network.
            rates = [s for s in stations if "rx_bytes-r" in s and "tx_bytes-r" in s]
            data["local_rates"] = dict(hostname_links=sum(bool(s.get("hostname")) for s in stations),
                                       sampled_links=len(rates),
                                       upload_links=sum(s["rx_bytes-r"] > 0 for s in rates),
                                       download_links=sum(s["tx_bytes-r"] > 0 for s in rates))
            if typ == "noop" and type(msg.get("interval")) is int:
                data["local_activity"]["requested_seconds"] = msg["interval"]
        data["fingerprint_hosts"] = len(payload.get("fingerprints", {}).get("hosts", ()))
        data["model_links"] = sum(bool(s.get("device_name")) for v in vaps for s in v.get("sta_table", ()))
    # Only BML2-verified MLD links from the normalized payload. Traffic
    # requires matching bridge, current STA evidence and two stable samples.
    links = []
    for vap in vaps:
        dev = domains.get((vap.get("name"), vap.get("bssid")))
        if not dev:
            continue
        for sta in vap.get("sta_table", ()):
            if (sta.get("is_mlo") is True and unicast(sta.get("mac")) and
                    unicast(sta.get("mld_mac"))):
                links.append([dev, sta["mac"], sta["mld_mac"]])
    if links and len(links) <= 512:
        data["affiliations"] = links
    if typ != "noop" and ("system_cfg" in msg or "vap_table" in msg):
        keys = set(msg)
        for key in ("system_cfg", "mgmt_cfg"):
            text = msg.get(key)
            if isinstance(text, str):
                keys.update(line.partition("=")[0].strip() for line in text.splitlines()
                            if "=" in line and not line.lstrip().startswith("#"))
        tokens = {tok for name in keys for tok in re.split(r"[._-]", name.lower())}
        data["configuration"] = dict(wlan=bool({"wireless", "radio"} & tokens or "vap_table" in msg),
                                     dpi="dpi" in tokens, flow=bool({"ipfix", "netflow"} & tokens),
                                     site=bool({"urlstats", "webstats", "domainstats"} & tokens))
    # A heartbeat must not erase the last observed configuration. Scope both
    # to this adoption without retaining its URL, key, MAC or SSIDs in tmpfs.
    scope = report_scope(state, payload["mac"])
    data["scope"] = scope
    if "configuration" in data:
        data["configured_at"] = data["at"]
    else:
        last = report_info(state)
        if "configuration" in last:
            data.update(configuration=last["configuration"], configured_at=last["configured_at"])
    write_marker(REPORT_INFO, data, stream=(data.get("links") or 0) > 32)


def handle(msg, state, snap, authenticated=False):
    typ = msg.get("_type")
    if typ == "noop":
        interval = msg.get("interval", 10)
        return max(3, min(60, interval)) if type(interval) == int else 10
    setting, mgmt = adoption_offer(msg)
    if setting and (state["key"] == FACTORY_KEY or (typ == "cmd" and authenticated)):
        if typ == "cmd" and msg.get("uri") and msg["uri"] != state["url"]:
            raise ValueError("adoption URL differs from the configured controller")
        set_pairing(state, new_key(setting), snap["mac"].lower())
        state["gcm"] = state["gcm"] or mgmt.get("use_aes_gcm") in ("true", "1")
        if not snap["wlan_id"] and not snap["bindings"] and mgmt.get("cfgversion"):
            state["cfgversion"] = state["mgmt_version"] = revision(mgmt["cfgversion"])
        save(state)
        # Provisioning starts with a response encrypted with the per-device key.
        return 1
    if state["key"] == FACTORY_KEY or typ not in ("setparam", "setstate"):
        return 10
    if mgmt.get("use_aes_gcm") in ("true", "1") and not state["gcm"]:
        state["gcm"] = True
        save(state)
    version = revision(msg.get("cfgversion") or mgmt.get("cfgversion") or state["cfgversion"])
    wlan_id = snap["wlan_id"]
    full_wlan = ("vap_table" in msg if "system_cfg" not in msg else
                 re.search(r"(?m)^(?:wireless|radio)\.[0-9]+\.", msg["system_cfg"]) is not None)
    if not full_wlan:
        if "cfgversion" in mgmt and version != state.get("mgmt_version"):
            state["mgmt_version"] = version
            if not wlan_id:
                state["cfgversion"] = version
            save(state)
        return 5
    if authenticated:
        learned = report_wlans(msg)
        offers = automatic_choices(msg, learned)
        if (state.get("report_wlans") != learned or state.get("automatic_wlans") != offers or
                state.get("wlan_model") != MODEL):
            state.update(report_wlans=learned, automatic_wlans=offers, wlan_model=MODEL)
            save(state)
    if bool(wlan_id) != bool(snap["bindings"]):
        raise ValueError("configure the WLAN ID and its local sections together")
    if wlan_id:
        if not authenticated:
            raise ValueError("WLAN provisioning requires GCM or verified HTTPS")
        if not valid_wlan_id(wlan_id):
            raise ValueError("invalid WLAN ID")
        if snap.get("automatic") and snap.get("missing_selection"):
            raise ValueError("selected secondary AP unavailable")
        automatic = bool(snap.get("automatic"))
        rows = sys_vaps(msg["system_cfg"], wlan_id, automatic) if "system_cfg" in msg else msg["vap_table"]
    else:
        rows = []
    return provision(rows, state, snap, version, received=True,
                     closing_only=bool(wlan_id and snap.get("automatic") and not controller_bridge(snap)))


def policy_plan(rows, snap, closing_only):
    automatic = bool(snap.get("automatic"))
    minute = schedule.current_minute()
    try:
        changes, expected = plan(rows, snap, snap["wlan_id"], allow_withdraw=automatic, minute=minute,
                                 closing_only=closing_only)
    except ValueError:
        if not automatic or closing_only:
            raise
        # A busy radio can defer an opening, but another band's withdrawal is already due.
        changes, expected = plan(rows, snap, snap["wlan_id"], allow_withdraw=True, minute=minute, closing_only=True)
        if not changes and not any(t.get("inactive") and snap["bindings"][b].get("observed") for b, t in expected.items()):
            raise
        closing_only = True
    return changes, expected, closing_only


def provision(rows, state, snap, version, received=False, closing_only=False, supersede=False):
    wlan_id = snap["wlan_id"]
    changes, expected, closing_only = policy_plan(rows, snap, closing_only)
    if received:
        selected = [r for r in rows if str(r.get("id", "")) == wlan_id and
                    (r.get("radio") or BANDS.get(r.get("radio_name"))) in snap["bindings"]]
        timed = any(r.get("schedule_enabled", r.get("wlan_schedule_enabled")) in TRUE and
                    not r.get("restricted") for r in selected)
        if snap.get("automatic") and timed:
            # Cache only the selected WLAN from this authenticated reply. The existing
            # adoption state is private and is replaced atomically across power loss.
            cache = dict(rows=selected, version=version, binding=binding_signature(snap)[:4])
            if state.get("schedule") != cache:
                state["schedule"] = cache
                save(state)
        elif state.pop("schedule", None) is not None:
            save(state)
    if not changes:
        if closing_only:
            if supersede:
                state.pop("pending", None)
            previous = state.pop("applied_binding", None)
            if supersede or previous is not None:
                save(state)
        if expected and not active(snap["bindings"], expected):
            still_on = sorted(b for b, t in expected.items() if t.get("inactive") and snap["bindings"][b].get("observed"))
            if still_on:
                request = [version, binding_signature(snap), still_on]
                if state.get("withdrawal_reload") != request:
                    state["withdrawal_reload"] = request
                    save(state)
                    reload_wifi()
            raise ValueError("WLAN live settings differ, revision withheld")
        if closing_only:
            return 5
        confirm_revision(state, version, snap, expected)
        return 5
    failed_acl = state.get("failed_acl")
    if (failed_acl and failed_acl[:2] == [version, binding_signature(snap)]
            and any(b in changes and not expected[b].get("inactive") for b in failed_acl[2])
            and not any(expected[b].get("inactive") for b in changes)):
        return 10
    if (state.get("failed_mlo") == [version, binding_signature(snap)]
            and any(ch["after"].get("be14_ucg_mlo") for ch in changes.values())
            and not any(expected[b].get("inactive") for b in changes)):
        # A rolled-back group must not restart every radio on each new inform.
        return 10
    state["pending"] = dict(changes=changes, expected=expected, version=version, wlan_id=wlan_id,
                            automatic=bool(snap.get("automatic")), group_fields=bool(snap.get("automatic")), policy_fields=True,
                            closing_only=closing_only, network=provision_network(snap), started_boot=BOOT_ID.read_text().strip())
    save(state)
    finish_pending(state)
    return 1


def confirm_candidate(basic, wire_mac, candidate):
    from cryptography.exceptions import InvalidTag

    key, gcm, url = candidate["key"], candidate["gcm"], basic["inform_url"]
    message = dict(basic, x_authkey=key, default=False, _default_key=False, state=4)
    try:
        reply = post(url, packet(message, wire_mac, key, gcm))
    except InformRejected as exc:
        if exc.args == (400,):
            return None
        raise
    if reply is None:
        return None
    try:
        response = unpack(reply, wire_mac, key, gcm)
    except (ValueError, InvalidTag, zlib.error, RecursionError):
        return None
    protected = bool(int.from_bytes(reply[14:16], "big") & 8)
    if not protected and endpoint(url).scheme != "https":
        return None
    replacement = dict(url=url, key=key, cfgversion="0", gcm=gcm or protected, adopted_mac=basic["mac"])
    return replacement, reply, response


def verify_replacement(snapshot, state, identity, wire_mac):
    # Never include station or WLAN data until a per-device reply is verified.
    url = state["url"]
    basic = report(dict(snapshot, mac=identity), dict(url=url, key=FACTORY_KEY, gcm=False, cfgversion="0"))
    cached = state.get("adoption_candidate")
    if cached and cached.get("mac") == identity:
        confirmed = confirm_candidate(basic, wire_mac, cached)
        if confirmed is not None:
            return confirmed
    reply = post(url, packet(basic, wire_mac, FACTORY_KEY, False))
    if reply is None:
        return None
    msg = unpack(reply, wire_mac, FACTORY_KEY)
    setting, mgmt = adoption_offer(msg)
    if not setting or (msg.get("uri") and msg["uri"] != url):
        return None
    candidate = dict(key=new_key(setting), mac=identity,
                     gcm=bool(state.get("gcm")) or mgmt.get("use_aes_gcm") in ("true", "1"))
    if candidate["key"] == state["key"] or candidate == cached:
        return None
    with locked():
        if state_for(url) != state or not recovery_requested(state, identity) or not rejected_pairing(url, identity):
            return None
        config = local("settings")
        if config["url"] != url or inform_mac(config, state, inform_receipt(url)) != identity:
            return None
        # A controller may issue this key only once. Keep it alongside the
        # active pairing so a lost confirmation or daemon restart can resume.
        state["adoption_candidate"] = candidate
        save(state)
    return confirm_candidate(basic, wire_mac, candidate)


def application_body(payload, snapshot, state, mac):
    try:
        import app_usage
        api = sys.modules[__name__]
        body, item = app_usage.claim(api, payload, snapshot, state, mac)
        if item is not None:
            return body, lambda phase, http=None: app_usage.finish(api, item, phase, http)
    except (AgentBusy, ImportError, OSError, ValueError, KeyError, TypeError, AttributeError,
            IndexError, RecursionError, OverflowError, SyntaxError, zlib.error):
        snapshot["_be14_app_decision"] = "invalid_or_unavailable"
    return packet(payload, mac, state["key"], state["gcm"]), None


def tick():
    import http.client
    from cryptography.exceptions import InvalidTag

    started = time.monotonic()
    snap = local("snapshot")
    state = state_for(snap["url"])
    if snap.get("automatic") and snap.get("wlan_id") and snap.get("stale_mlo") and "pending" not in state:
        with locked():
            if "pending" not in state_for(snap["url"]):
                local("release_stale_mlo", stations=False)
                reload_wifi()
        return 1
    if "pending" in state:
        with locked():
            state = state_for(snap["url"])
            if "pending" in state:
                try:
                    finish_pending(state)
                except (OSError, ValueError, subprocess.SubprocessError):
                    print("Pending WLAN revision could not be confirmed", file=sys.stderr, flush=True)
        snap = local("snapshot")
        state = state_for(snap["url"])
    cache = state.get("schedule")
    if ("pending" not in state and cache and state["key"] != FACTORY_KEY and snap.get("automatic")
            and cache.get("binding") == binding_signature(snap)[:4]
            and not snap.get("missing_selection")):
        try:
            changes, targets, _ = policy_plan(cache["rows"], snap, not controller_bridge(snap))
            if changes or any(t.get("inactive") and snap["bindings"][b].get("observed") for b, t in targets.items()):
                with locked():
                    if state_for(snap["url"]) != state:
                        return 1
                    fresh = local("snapshot", stations=False)
                    if (fresh["url"] != state["url"] or fresh.get("missing_selection")
                            or cache["binding"] != binding_signature(fresh)[:4]):
                        return 1
                    provision(cache["rows"], state, fresh, cache["version"], closing_only=not controller_bridge(fresh))
                snap = local("snapshot")
                state = state_for(snap["url"])
        except (ValueError, OSError, subprocess.SubprocessError):
            # A local edit or an unavailable BSS must still allow new controller replies.
            print("Scheduled WLAN update deferred", file=sys.stderr, flush=True)
    if state["key"] != FACTORY_KEY and not state.get("adopted_mac"):
        # Upgrade using the last acknowledged sender even if the UCG is currently down.
        receipt = inform_receipt(state["url"])
        if receipt and inform_mac(snap, state, receipt) == receipt["mac"]:
            with locked():
                if state_for(snap["url"]) != state:
                    return 1
                state["adopted_mac"] = receipt["mac"]
                save(state)
    # Configuration replies may replace snap with a station-free snapshot.
    measured = snap
    payload = report(snap, state)
    domains = {(a.get("name"), a.get("bssid")): a.get("address_device")
               for a in snap.get("aps", ()) if a.get("address_network")}
    mac = bytes.fromhex(payload["mac"].replace(":", ""))
    scope = None
    optional_radio = optional_lan = False
    if state["key"] != FACTORY_KEY and state.get("adopted_mac") == payload.get("mac"):
        scope = report_scope(state, payload["mac"])
        measured["_be14_radio_limited"] = RADIO_SURVEYS.limited(scope)
    pending_activity = LOCAL_ACTIVITY.prepare(payload, measured, state)
    if scope is not None:
        optional_radio = RADIO_SURVEYS.optional_fields(
            payload, measured["_be14_radio_limited"], measured.get("_be14_native", ()))
        optional_radio |= tagged_radio_identity(payload, measured)
    if measured.get("_be14_radio_limited"):
        UPLINK_NEIGHBOR.close()
    else:
        optional_lan = lan_identity(payload, measured, state, scope)
    body, dpi_finish = application_body(payload, measured, state, mac)

    replacement = None
    try:
        measured["_be14_post_ms"] = time.time_ns() // 1_000_000
        reply = post(state["url"], body)
        measured["_be14_reply_ms"] = time.time_ns() // 1_000_000
    except InformRejected as exc:
        if measured.get("_be14_address_only") and exc.args[0] in (400, 422):
            # Quarantine the address-only shape first. A fresh heartbeat
            # can still carry the existing model, station and radio fields.
            LOCAL_ACTIVITY.address_only_rejected = scope, time.monotonic() + 1800
            if dpi_finish:
                dpi_finish("rejected", exc.args[0])
            return 3
        if dpi_finish:
            # An optional report rejection must not trigger re-adoption.
            dpi_finish("rejected", exc.args[0])
            return 1
        if (optional_radio or optional_lan) and exc.args[0] in (400, 422):
            # Try one normal fresh heartbeat before treating this as a
            # pairing failure. No replay of the rejected packet or counters.
            RADIO_SURVEYS.rejected = scope, time.monotonic() + 1800
            UPLINK_NEIGHBOR.close()
            print("BE14 optional telemetry paused after Inform rejection", file=sys.stderr, flush=True)
            return 3
        record_failure(state, payload["mac"], exc.args[0])
        if (exc.args != (400,) or not recovery_requested(state, payload["mac"]) or "pending" in state
                or not rejected_pairing(state["url"], payload["mac"])):
            raise
        result = verify_replacement(snap, state, payload["mac"], mac)
        if result is None:
            return 10
        replacement, reply, msg = result
    except (OSError, http.client.HTTPException):
        if dpi_finish:
            dpi_finish("transport_unconfirmed")
            return 1
        record_failure(state, payload["mac"], "transport")
        raise
    if reply is None:
        if dpi_finish:
            dpi_finish("rejected", 404)
            return 1
        record_failure(state, payload["mac"], 404)
        return 5 if state["key"] == FACTORY_KEY else 15
    if replacement is None:
        try:
            msg = unpack(reply, mac, state["key"], state["gcm"])
        except (ValueError, InvalidTag, zlib.error, RecursionError):
            if dpi_finish:
                dpi_finish("invalid_reply", 200)
                return 1
            record_failure(state, payload["mac"], "reply")
            raise
        if dpi_finish:
            # GCM authentication confirms only the envelope, never storage.
            dpi_finish("authenticated_reply", 200)
    with locked():
        # The controller can take several seconds to reply. Only apply it to
        # the adoption and AP selection that produced this inform.
        if state_for(snap["url"]) != state:
            return 1
        if msg.get("_type") != "noop" or replacement is not None:
            fresh = local("snapshot", stations=False)
            fields = ("url", "mac", "management_network", "provision_network", "provision_device",
                      "firmware_version", "wlan_id", "automatic", "missing_selection")
            if (any(snap.get(k) != fresh.get(k) for k in fields)
                    or binding_signature(snap) != binding_signature(fresh)):
                return 1
            snap = fresh
        snap["mac"] = payload["mac"]
        if replacement is not None:
            if not recovery_requested(state, payload["mac"]) or not rejected_pairing(state["url"], payload["mac"]):
                return 1
            backup_pairing(state)
            save(replacement)
            state = replacement
        if state["key"] != FACTORY_KEY:
            if not state.get("adopted_mac") or "adoption_candidate" in state or "adoption_window" in state:
                state.pop("adoption_candidate", None)
                state.pop("adoption_window", None)
                state["adopted_mac"] = payload["mac"]
                save(state)
            # tmpfs only. A saved adoption can outlive a reachable controller.
            record_contact(LAST_INFORM, state["url"], payload["mac"], payload["version"])
            with contextlib.suppress(OSError):
                LAST_FAILURE.unlink(missing_ok=True)
                LAST_FAILURE.with_suffix(".rejections").unlink(missing_ok=True)
        # An authenticated GCM reply can itself negotiate the switch from CBC.
        if int.from_bytes(reply[14:16], "big") & 8 and state["key"] != FACTORY_KEY and not state["gcm"]:
            state["gcm"] = True
            save(state)
        if "pending" in state:
            return 10
        protected = bool(int.from_bytes(reply[14:16], "big") & 8) or endpoint(state["url"]).scheme == "https"
        interval = handle(msg, state, snap, protected)
        if protected and replacement is None and msg.get("_type") in ("noop", "setparam", "setstate"):
            target = activity_interval(msg, payload, measured, state, time.monotonic() - started)
            measured["_be14_target"] = target
            # Never delay WLAN provisioning or invalidate a good reply on I/O errors.
            with contextlib.suppress(OSError, ValueError, KeyError, TypeError, AttributeError):
                observe_report(msg, payload, state, domains, measured)
            LOCAL_ACTIVITY.previous = pending_activity
            if target is not None:
                return live_delay(target, time.monotonic() - started)
        return min(interval, 5) if state.get("schedule") else interval


def main():
    os.umask(0o077)
    if len(sys.argv) != 1:
        if sys.argv[1:] == ["recover-adoption"]:
            try:
                config = local("settings")
                mac = inform_mac(config, state_for(config["url"]), inform_receipt(config["url"]))
                result = recover_pairing(config["url"], mac)
            except (AgentBusy, OSError, ValueError, KeyError, subprocess.SubprocessError):
                print("Adoption recovery unavailable. Check the agent and controller settings.", file=sys.stderr)
                return 1
            print("Adoption recovery requested" if result.get("requested") else "No eligible rejected pairing")
            return 0 if result.get("requested") else 1
        if len(sys.argv) != 4 or sys.argv[1] != "set-adopt":
            return 1
        with locked():
            config = local("settings")
            state = state_for(config["url"])
            if sys.argv[2] != state["url"]:
                return 1
            key = new_key(sys.argv[3])
            if state["key"] != key:
                mac = (config.get("mac") or "").lower()
                if state["key"] != FACTORY_KEY:
                    mac = inform_mac(config, state, inform_receipt(state["url"]))
                    if "pending" in state or not rejected_pairing(state["url"], mac):
                        return 1
                    candidate = dict(key=key, mac=mac, gcm=bool(state.get("gcm")))
                    if recovery_requested(state, mac) and state.get("adoption_candidate") == candidate:
                        return 0
                    authorize_recovery(state, mac)
                    state["adoption_candidate"] = candidate
                    save(state)
                    return 0
                # SSH adoption can arrive while netifd is bringing the management bridge up.
                # The first successful per-device inform then supplies the MAC.
                set_pairing(state, key, mac)
                save(state)
        return 0
    # The LuCI status process shares this module but never sends an Inform.
    import http.client
    from cryptography.exceptions import InvalidTag

    while True:
        try:
            interval = tick()
        except (OSError, ValueError, KeyError, TypeError, RecursionError, InvalidTag, zlib.error,
                http.client.HTTPException, subprocess.SubprocessError) as exc:
            # Controller replies and local UCI documents may contain credentials.
            LOCAL_ACTIVITY.previous.clear()
            print("BE14 inform failed (" + type(exc).__name__ + ")", file=sys.stderr, flush=True)
            interval = 10
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
