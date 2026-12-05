"""Device-side UniFi adoption, inform and BE14 WLAN provisioning."""
import contextlib
import fcntl
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time
import zlib
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag
from inform import FACTORY_KEY, HEADER, LIMIT, packet, unpack
from radio_stats import RadioSurveys
from system_stats import SystemStats
from telemetry import wireless_report
from wired import NET, controller_bridge, management_addresses, read, unicast, uplink_report
from wired_host import host_mac, status as wired_host_status
import wlan_policy as policy
import wlan_schedule as schedule
from wlan import BANDS, TRUE, automatic_choices, flat, plan, provision_network, report_wlans, sys_vaps, valid_wlan_id

STATE = Path("/etc/be14-ucg/state.json")
LOCK = "/var/run/be14-ucg.lock"
BRIDGE = "/usr/lib/be14-ucg/wireless.lua"
MODEL = "E7"
DEFAULT_VERSION = "8.8.14.20179"
LAST_INFORM = Path("/var/run/be14-ucg.last-inform")
LAST_FAILURE = Path("/var/run/be14-ucg.last-failure")
PARKED = Path("/var/run/be14-ucg-schedule-parked")
BOOT_ID = Path("/proc/sys/kernel/random/boot_id")

SYSTEM_STATS = SystemStats()
RADIO_SURVEYS = RadioSurveys()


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
    with tempfile.TemporaryDirectory(prefix="be14-uci-") as private:
        snap = json.loads(run([BRIDGE, private], input=json.dumps(dict(op=op, **data)).encode()))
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


def save(state):
    STATE.parent.mkdir(mode=0o700, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=STATE.parent)
    try:
        with os.fdopen(fd, "w") as file:
            json.dump(state, file, ensure_ascii=True)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, STATE)
        directory = os.open(STATE.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def state_for(url):
    endpoint(url)
    if not STATE.exists():
        return dict(url=url, key=FACTORY_KEY, gcm=False, cfgversion="0")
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


def record_contact(path, url, mac, value):
    with contextlib.suppress(OSError):
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False, mode="w") as marker:
            json.dump([url, mac, value, int(time.time())], marker)
        os.replace(marker.name, path)


def inform_receipt(url):
    record = contact_record(LAST_INFORM, url)
    if record:
        mac, version, stamp = record
        try:
            return dict(mac=mac, last_version=firmware_version(version), last_inform=stamp)
        except ValueError:
            pass
    return {}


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
        # WLAN revisions, rollback data and scheduled credentials belong to the old pairing.
        url, gcm = state["url"], state.get("gcm", False)
        state.clear()
        state.update(url=url, gcm=gcm, cfgversion="0")
    state["key"] = key
    if unicast(mac):
        state["adopted_mac"] = mac
    else:
        state.pop("adopted_mac", None)


class InformRejected(OSError):
    pass


def post(url, data):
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
        msg["wifi_caps2"] = 64  # AP name in beacon
    if sum(str(r.get("applied_htmode", "")).startswith("EHT") for r in snapshot["radios"].values()) >= 2:
        msg["wifi_caps2"] = msg.get("wifi_caps2", 0) | 1  # AP MLO capability
    if adopted:
        msg.update(SYSTEM_STATS.report(msg["uptime"]))
        msg.update(management_addresses(snapshot))
        msg.update(wireless_report(snapshot, state.get("report_wlans", {}), RADIO_SURVEYS))
        msg.update(uplink_report(snapshot))
        # An adopted U7 record may have acknowledged a WLAN configuration
        # that omitted 6 GHz. Request a fresh one with the E7 capabilities.
        requested = snapshot.get("wlan_id") and binding_signature(snapshot) != state.get("applied_binding")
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
    mlo_reload = any(ch["before"].get("be14_ucg_mlo") or ch["after"].get("be14_ucg_mlo")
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
        return (binding.get("section") == change["section"] and binding.get("device") == change["device"]
                and (not change.get("create") or bool(binding.get("missing")) == (which == "before"))
                and all(binding.get(k) == change[which].get(k) for k in change["before"].keys() | change["after"].keys()))
    def replace(updates, rollback=False):
        read("replace", stations=False, wlan_id=pending["wlan_id"], changes=updates, automatic=bool(pending.get("automatic")),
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
            previous_links = [band for band, t in pending["expected"].items() if t.get("settings")
                              and reversible.get(band, {}).get("before", t["settings"]).get("be14_ucg_mlo")]
            if (len(previous_links) < 2 or fresh.get("mlo_busy") or fresh.get("stale_mlo")
                    or any(not current[b].get("mlo_capable") for b in previous_links)):
                for band in previous_links:
                    if band in reversible:
                        before = dict(reversible[band]["before"], mldgroup="0")
                        before.pop("be14_ucg_mlo")
                        reversible[band] = dict(reversible[band], before=before)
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
        if len(reversible) != len(changes) or held:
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
    if pending.get("rollback"):
        rollback()
        return

    # Resume safely on either side of UCI's atomic file replacement.
    if changes and all(matches(bindings[c], ch, "before") for c, ch in changes.items()):
        links = [b for b, target in pending["expected"].items() if target.get("settings", {}).get("be14_ucg_mlo")]
        if links and (snap.get("mlo_busy") or snap.get("stale_mlo") or not all(bindings[b].get("mlo_capable") for b in links)):
            # A local MLO or radio edit won the race before this transaction wrote any UCI changes.
            del state["pending"]
            state.pop("applied_binding", None)
            save(state)
            return
        if pending.get("automatic") and (snap.get("missing_selection") or
                (not pending.get("closing_only") and any(ch["after"].get("disabled") != "1" for ch in changes.values())
                 and not controller_bridge(snap))):
            raise ValueError("controller uplink unavailable")
        replace(changes)
    elif not all(matches(bindings[c], ch, "after") for c, ch in changes.items()):
        raise ValueError("concurrent local WLAN edit, pending revision withheld")
    try:
        if changes and "mlo_reload_at" not in pending:
            if mlo_reload:
                pending.update(mlo_reload_at=int(time.time()), mlo_boot=BOOT_ID.read_text().strip(),
                               mlo_uptime=int(time.monotonic()))
                save(state)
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


def handle(msg, state, snap, authenticated=False):
    typ = msg.get("_type")
    if typ == "noop":
        interval = msg.get("interval", 10)
        return max(3, min(60, interval)) if type(interval) == int else 10
    mgmt = flat(msg.get("mgmt_cfg", "")) if typ == "setparam" else {}
    adopt = typ == "cmd" and msg.get("cmd") in ("set-adopt", "adopt")
    setting = msg.get("key") if adopt else mgmt.get("authkey")
    if setting and (state["key"] == FACTORY_KEY or (adopt and authenticated)):
        if adopt and msg.get("uri") and msg["uri"] != state["url"]:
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


def tick():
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
    payload = report(snap, state)
    mac = bytes.fromhex(payload["mac"].replace(":", ""))
    body = packet(payload, mac, state["key"], state["gcm"])

    def failed(reason):
        if state["key"] != FACTORY_KEY:
            record_contact(LAST_FAILURE, state["url"], payload["mac"], reason)

    try:
        reply = post(state["url"], body)
    except InformRejected as exc:
        failed(exc.args[0])
        raise
    except (OSError, http.client.HTTPException):
        failed("transport")
        raise
    if reply is None:
        failed(404)
        return 5 if state["key"] == FACTORY_KEY else 15
    try:
        msg = unpack(reply, mac, state["key"], state["gcm"])
    except (ValueError, InvalidTag, zlib.error):
        failed("reply")
        raise
    with locked():
        # The controller can take several seconds to reply. Only apply it to
        # the adoption and AP selection that produced this inform.
        if state_for(snap["url"]) != state:
            return 1
        if msg.get("_type") != "noop":
            fresh = local("snapshot", stations=False)
            fields = ("url", "mac", "management_network", "provision_network", "provision_device",
                      "firmware_version", "wlan_id", "automatic", "missing_selection")
            if (any(snap.get(k) != fresh.get(k) for k in fields)
                    or binding_signature(snap) != binding_signature(fresh)):
                return 1
            snap = fresh
        snap["mac"] = payload["mac"]
        if state["key"] != FACTORY_KEY:
            if not state.get("adopted_mac"):
                state["adopted_mac"] = payload["mac"]
                save(state)
            # tmpfs only. A saved adoption can outlive a reachable controller.
            record_contact(LAST_INFORM, state["url"], payload["mac"], payload["version"])
            with contextlib.suppress(OSError):
                LAST_FAILURE.unlink(missing_ok=True)
        # An authenticated GCM reply can itself negotiate the switch from CBC.
        if int.from_bytes(reply[14:16], "big") & 8 and state["key"] != FACTORY_KEY and not state["gcm"]:
            state["gcm"] = True
            save(state)
        if "pending" in state:
            return 10
        protected = bool(int.from_bytes(reply[14:16], "big") & 8) or endpoint(state["url"]).scheme == "https"
        interval = handle(msg, state, snap, protected)
        return min(interval, 5) if state.get("schedule") else interval


def main():
    os.umask(0o077)
    if len(sys.argv) != 1:
        if len(sys.argv) != 4 or sys.argv[1] != "set-adopt":
            return 1
        with locked():
            config = local("settings")
            state = state_for(config["url"])
            if sys.argv[2] != state["url"]:
                return 1
            key = new_key(sys.argv[3])
            if state["key"] not in (FACTORY_KEY, key):
                return 1
            if state["key"] == FACTORY_KEY:
                # SSH adoption can arrive while netifd is bringing the management bridge up.
                # The first successful per-device inform then supplies the MAC.
                set_pairing(state, key, (config.get("mac") or "").lower())
                save(state)
        return 0
    while True:
        try:
            interval = tick()
        except (OSError, ValueError, KeyError, TypeError, RecursionError, InvalidTag, zlib.error,
                http.client.HTTPException, subprocess.SubprocessError) as exc:
            # Controller replies and local UCI documents may contain credentials.
            print("BE14 inform failed (" + type(exc).__name__ + ")", file=sys.stderr, flush=True)
            interval = 10
        time.sleep(interval)


if __name__ == "__main__":
    sys.exit(main())
