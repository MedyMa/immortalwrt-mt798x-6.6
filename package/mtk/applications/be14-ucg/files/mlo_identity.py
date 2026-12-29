"""Apply live per-BSS peer MLD identities to an outgoing UCG inform only."""
from collections import defaultdict, namedtuple
from pathlib import Path
import fcntl
import hashlib
import ipaddress
import json
import re
import socket
import struct
import subprocess
import time

import native_collect

_REQ = struct.Struct("@16sPHH")
_SIZE = 4 + 544 * 18
_IFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")


def live_links(sock, iface, bssid):
    # A short request makes the old hardened driver return E2BIG cheaply.
    # Reserve the full WEXT u16 maximum in case of an older, unbounded driver.
    from array import array
    if not _IFACE.fullmatch(iface):
        return {}
    buf = array("B", bytes(65535))
    req = bytearray(_REQ.pack(iface.encode(), buf.buffer_info()[0], _SIZE, 0x4d31).ljust(32, b"\0"))
    try:
        fcntl.ioctl(sock, 0x8bff, req)  # RTPRIV_IOCTL_GET_MAC_TABLE_STRUCT
    except OSError:
        return {}
    length = _REQ.unpack_from(req)[2]
    if not 4 <= length <= _SIZE or bytes(buf[:4]) != b"BML1" or (length - 4) % 18:
        return {}
    owners = defaultdict(set)
    for ap, link, owner in struct.iter_unpack("6s6s6s", bytes(buf[4:length])):
        if any(m[0] & 1 or m == bytes(6) for m in (ap, link, owner)):
            continue
        if ap.hex(":") == bssid and ap not in (link, owner):
            owners[link.hex(":")].add(owner.hex(":"))
    return {link: next(iter(ids)) for link, ids in owners.items() if len(ids) == 1}


def network_scope(ifaces):
    # Never infer identity from L3 hints. For VLAN-aware bridges only a single
    # unambiguous PVID is usable; trunk or dynamic/unknown membership fails closed.
    scope, filtered = {}, {}
    for iface in ifaces:
        if not _IFACE.fullmatch(iface):
            continue
        try:
            master = (Path("/sys/class/net") / iface / "master").readlink().name
            mode = (Path("/sys/class/net") / master / "bridge/vlan_filtering").read_text().strip()
        except OSError:
            continue
        if mode == "0":
            scope[iface] = (master, None)
        elif mode == "1":
            filtered[iface] = master
    if filtered:
        try:
            rows = json.loads(subprocess.check_output(["bridge", "-j", "vlan", "show"],
                              timeout=1, stderr=subprocess.DEVNULL))
        except (OSError, ValueError, subprocess.SubprocessError):
            return scope
        seen = set()
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict):
                continue
            iface, vlans = row.get("ifname"), row.get("vlans")
            if not isinstance(iface, str) or iface not in filtered:
                continue
            if iface in seen:
                scope.pop(iface, None)
                continue
            seen.add(iface)
            if not isinstance(vlans, list) or len(vlans) != 1:
                continue
            v = vlans[0]
            if not isinstance(v, dict):
                continue
            vid = v.get("vlan")
            if (type(vid) is int and 1 <= vid <= 4094 and v.get("vlanEnd", vid) == vid
                    and isinstance(v.get("flags"), list) and "PVID" in v["flags"]):
                scope[iface] = (filtered[iface], vid)
    return scope


def normalize(report, query=None, scopes=network_scope):
    # Older LuCI versions have no pre-census token. Keep their physical-link
    # display, without probing an unadvertised driver or claiming deduplication.
    if query is None:
        return report
    vaps = [v for v in report.get("vap_table", ()) if v.get("sta_table")]
    if not vaps:
        return report
    matches = []
    confirmed = set()
    raw = defaultdict(list)
    bssids = {v.get("bssid") for v in report["vap_table"]}
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for v in vaps:
                lookup = query(sock, v["name"], v.get("bssid"))
                for sta in v["sta_table"]:
                    link = sta["mac"]
                    raw[link].append(v)
                    owner = lookup.get(link)
                    if owner == link:
                        confirmed.add((v["name"], link))
                    if owner and owner != link and owner not in bssids:
                        matches.append((owner, link, v, sta))
    except OSError:
        return report
    if not matches:
        return report
    scope = scopes({v["name"] for v in vaps})
    by_owner = defaultdict(list)
    for row in matches:
        by_owner[row[0]].append(row)
    by_link = {r[1] for r in matches}
    aliases = {}
    for owner, rows in by_owner.items():
        # An owner can itself equal the setup-link MAC. Accept that row only
        # if the driver also marked it as the same current MLD (below).
        related = raw.get(owner, [])
        if any((v["name"], owner) not in confirmed for v in related):
            continue
        group = [r[2] for r in rows] + related
        ports = [v["name"] for v in group]
        domains = {(v.get("essid"), v.get("id"), scope.get(v["name"])) for v in group}
        if (len(domains) != 1 or any(p not in scope for p in ports) or
                len(ports) != len(set(ports)) or any(len(raw[r[1]]) != 1 for r in rows)
                or owner in by_link or any(r[1] in by_owner for r in rows)):
            continue
        for _, link, _, sta in rows:
            aliases[link] = sta["mac"] = owner
    if not aliases:
        return report

    clients = defaultdict(set)
    for v in vaps:
        clients[v["radio"]].update(s["mac"] for s in v["sta_table"])
    for table in ("radio_table", "radio_table_stats"):
        for r in report.get(table, ()):
            if "num_sta" in r:
                r["num_sta"] = len(clients[r["radio"]])
    if "num_sta" in report:
        report["num_sta"] = len(set().union(*clients.values()))
    fp = report.get("fingerprints")
    if fp and "hosts" in fp:
        models = defaultdict(list)
        for host in fp["hosts"]:
            addr = aliases.get(host["mac"], host["mac"])
            models[addr].append(dict(host, mac=addr))
        fp["hosts"] = [hs[0] for _, hs in sorted(models.items()) if all(h == hs[0] for h in hs)]
    return report


# BML2 is distinct from BML1: an old driver, absent role, partial result or
# unsupported flag is never evidence that this is an ordinary station.
_ABI_PATH = Path("/sys/module/mt_wifi/parameters/be14_identity_abi")
_HEADER = struct.Struct("<4sQ")
_PEER = struct.Struct("<6s6s6sBQQ")
_STATS_PATH = _ABI_PATH.with_name("be14_link_stats_abi")
_STATS_PEER = struct.Struct("<6s6s6sBQQBBB5Q")
_MPDU_PATH = _ABI_PATH.with_name("be14_mpdu_abi")
_MPDU_PEER = struct.Struct(_STATS_PEER.format + "Q")
_UPLINK_PATH = _ABI_PATH.with_name("be14_uplink_abi")
_UPLINK_PEER = struct.Struct(_STATS_PEER.format + "4sBII")
_DUAL_PATH = _ABI_PATH.with_name("be14_dual_abi")
_INFORM6_PATH = _ABI_PATH.with_name("be14_inform6_abi")
_DUAL_PEER = struct.Struct(_UPLINK_PEER.format + "16sBII")
_COUNTERS = ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets", "tx_retries")


class PeerRecords(dict):
    # Only identities participate in the before/after comparison. Traffic
    # counters may advance between reads of the same accepted association.
    def __init__(self):
        super().__init__()
        self.metrics = {}
        self.tx_mpdus = {}
        self.setup = set()
        self.link_counts = {}
        self.uplink = {}
        self.uplink6 = {}


def has_link_stats():
    try:
        return _STATS_PATH.read_bytes() in (b"1", b"1\n")
    except OSError:
        return False


_MAC = re.compile(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}")


def runtime_abi():
    try:
        data = _ABI_PATH.read_bytes()
    except OSError:
        return None
    return 2 if data in (b"2", b"2\n") else None


def _unicast(v):
    return isinstance(v, str) and _MAC.fullmatch(v) and not int(v[:2], 16) & 1 and v != "00:00:00:00:00:00"


def _port(v):
    n, b, s, r = (v.get(k) for k in ("name", "bssid", "essid", "radio"))
    if isinstance(n, str) and _IFACE.fullmatch(n) and _unicast(b) and isinstance(s, str) and s and r in ("ng", "na", "6e"):
        return n, b, s, r


def _dual_roles(sock, iface, bssid, mlo=True):
    # BML8 has the BML7 layout but also admits secured single-link GUAs.
    # Never send an unknown private ioctl to a module during a staged upgrade.
    for path, single in ((_INFORM6_PATH, True), (_DUAL_PATH, False)):
        if not single and not mlo:
            break
        try:
            if path.read_bytes() not in (b"1", b"1\n"):
                continue
            result = _live_roles(sock, iface, bssid, uplink=True, dual=True, inform6=single)
            if result is not None:
                return result
        except OSError:
            continue


def _controller_roles(sock, iface, bssid):
    result = _counter_roles(sock, iface, bssid)
    if not result or not result[1]:
        return result
    records = result[1]
    mlo = any(row[0] == 2 for row in records.values())
    extra = _dual_roles(sock, iface, bssid, mlo)
    # An optional observation must never replace MPDU data or hide a VAP.
    if extra is None and (mlo or iface in ("ra0", "rai0", "rax0")):
        try:
            if _UPLINK_PATH.read_bytes() in (b"1", b"1\n"):
                extra = _live_roles(sock, iface, bssid, uplink=True)
        except OSError:
            return result
    if (extra is not None and extra == result and extra[1].setup == records.setup
            and extra[1].link_counts == records.link_counts):
        records.uplink6 = extra[1].uplink6
        # BML4 also brackets ordinary stations. Preserve the independent
        # MPDU counters and use RX only to corroborate local addresses.
        records.uplink = extra[1].uplink
        records.has_uplink = True
    return result


def _counter_roles(sock, iface, bssid):
    # Keep legacy peer discovery usable during staged upgrades.
    try:
        if _MPDU_PATH.read_bytes() in (b"1", b"1\n"):
            return _live_roles(sock, iface, bssid, mpdu=True)
    except OSError:
        pass
    return _live_roles(sock, iface, bssid)


def _live_roles(sock, iface, bssid, uplink=False, mpdu=False, dual=False, inform6=False):
    from array import array
    extended = has_link_stats()
    record = _STATS_PEER if extended else _PEER
    flag, expected = (0x4d33, b"BML3") if extended else (0x4d32, b"BML2")
    if inform6 and not dual:
        return None
    if dual:
        if not extended or not uplink:
            return None
        record, flag, expected = _DUAL_PEER, 0x4d39, b"BML7"
        if inform6:
            flag, expected = 0x4d3b, b"BML8"
    elif uplink:
        if not extended:
            return None
        record, flag, expected = _UPLINK_PEER, 0x4d35, b"BML4"
    if mpdu:
        if uplink or not extended:
            return None
        record, flag, expected = _MPDU_PEER, 0x4d38, b"BML6"
    cap = _HEADER.size + 544 * record.size
    buf = array("B", bytes(65535))
    req = bytearray(_REQ.pack(iface.encode(), buf.buffer_info()[0], cap, flag).ljust(32, b"\0"))
    fcntl.ioctl(sock, 0x8bff, req)
    size = _REQ.unpack_from(req)[2]
    if not _HEADER.size <= size <= cap or (size - _HEADER.size) % record.size:
        return None
    magic, cookie = _HEADER.unpack_from(buf)
    if magic != expected or not cookie:
        return None
    out = PeerRecords()
    out.has_uplink = uplink
    for ap, raw_link, raw_owner, role, gen, ticket, *extra in record.iter_unpack(bytes(buf[_HEADER.size:size])):
        link, owner = raw_link.hex(":"), raw_owner.hex(":")
        if (ap.hex(":") != bssid or not _unicast(link) or link in out or link == bssid
                or role not in (0, 1, 2) or (role == 0 and (gen or any(raw_owner)))
                or (role != 0 and (not gen or not _unicast(owner) or owner == bssid))
                or (role == 1 and owner != link) or bool(ticket) != (role == 2)):
            return None
        out[link] = (role, owner, gen, ticket)
        if extended:
            if dual:
                *extra, raw, age, port, bridge = extra
                if any(raw) or age or port or bridge:
                    addr = ipaddress.IPv6Address(raw)
                    single = inform6 and role == 1 and raw[0] >> 5 == 1
                    if ((role != 2 and not single) or age >= 120 or not port or not bridge or port == bridge
                            or not (raw[0] >> 5 == 1 or raw[0] & 0xfe == 0xfc or addr.is_link_local)):
                        return None
                    out.uplink6[link] = str(addr), port, bridge, age
            if uplink:
                *extra, raw, age, port, bridge = extra
                if age == 255 and role and not (any(raw) or port or bridge):
                    out.uplink[link] = False
                elif any(raw) or age or port or bridge:
                    if not role or not any(raw) or age >= 120 or not port or not bridge or port == bridge:
                        return None
                    out.uplink[link] = str(ipaddress.IPv4Address(raw)), port, bridge, age
            setup, links, mask, *values = extra
            if mpdu:
                total = values.pop()
                if mask & 8 and role:
                    out.tx_mpdus[link] = total
                    mask &= ~8
                elif total:
                    return None
            bits = (1, 1, 2, 2, 4)
            if (setup not in (0, 1) or (setup and role != 2) or (not role and (links or mask))
                    or mask & ~7 or any(v and not mask & bit for v, bit in zip(values, bits))
                    or (role == 1 and links != 1) or (role == 2 and (mask & 2 or not 1 <= links <= 16))):
                return None
            if setup:
                out.setup.add(link)
            if role:
                out.metrics[link] = {field: v for field, v, bit in zip(_COUNTERS, values, bits) if mask & bit}
                out.link_counts[link] = links
    return cookie, out


def _census(ports, query=_controller_roles, scopes=network_scope):
    out = {}
    if ports and runtime_abi() == 2:
        try:
            dom = scopes({p[0] for p in ports})
            # Never share a sample across the two identity fences. Within
            # each fence, reuse the ioctl buffer across all its interfaces.
            view = next((i for i, fn in enumerate((_controller_roles, _display_roles, _station_roles))
                         if query is fn), None)
            reader = native_collect.Workspace() if native_collect.library and view is not None else None
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for p in ports:
                    try:
                        idx = socket.if_nametoindex(p[0])
                        result = (reader.peers(sock, p[0], p[1], view, PeerRecords, _COUNTERS)
                                  if reader else query(sock, p[0], p[1]))
                        if idx != socket.if_nametoindex(p[0]):
                            continue
                    except OSError:
                        continue
                    if result is not None:
                        cookie, records = result
                        out[p] = (idx, dom.get(p[0]), cookie, records)
        except (OSError, TypeError, ValueError, subprocess.SubprocessError):
            pass
    if len({v[2] for v in out.values()}) > 1:
        return {}  # module switched between BSS queries
    return out


def _json_rows(args, kind, *, required=False):
    try:
        result = json.loads(subprocess.check_output(args, timeout=1, stderr=subprocess.DEVNULL))
        if isinstance(result, kind):
            return result
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return None if required else kind()


VlanProfile = namedtuple("VlanProfile", "network bridge vid gateway subnet")
VlanPath = namedtuple("VlanPath", "profile indexes forwarding")


def vlan_profile(snapshot):
    p = snapshot.get("vlan_bridge")
    if not isinstance(p, dict):
        return None
    network, bridge, vid, gw = (p.get(k) for k in ("network", "bridge", "vid", "gateway"))
    if (not isinstance(network, str) or not re.fullmatch("[A-Za-z][A-Za-z0-9_]{0,11}", network)
            or network in ("lan", "wan", "wan6", "loopback")
            or not isinstance(bridge, str) or not re.fullmatch("[A-Za-z][A-Za-z0-9_-]{0,14}", bridge)
            or bridge in ("br-lan", "br-wan", "lo", "eth2", "wan")
            or type(vid) is not int or not 2 <= vid <= 4094 or not isinstance(gw, str)):
        return None
    try:
        gateway = ipaddress.IPv4Address(gw)
    except ValueError:
        return None
    if (gateway.packed[-1] in (0, 255) or gateway.is_loopback or gateway.is_link_local
            or gateway.is_multicast or gateway.is_reserved or not gateway.packed[0]):
        return None
    return VlanProfile(network, bridge, vid, gateway, ipaddress.IPv4Network((gw, 24), strict=False))


def _vlan_path(profile, root=Path("/sys/class/net")):
    """Fingerprint the running trunk. A bridge name alone cannot prove a VID."""
    bridge, parent, upper = profile.bridge, "br-wan", "br-wan." + str(profile.vid)
    try:
        members = {p.name for p in (root / bridge / "brif").iterdir()}
        if (upper not in members or members - {upper, "ra0", "rai0", "rax0"}
                or any((root / b / "bridge/vlan_filtering").read_text().strip() != "0"
                       for b in (bridge, parent))
                or (root / "eth2/master").readlink().name != parent
                or (root / "eth2/carrier").read_text().strip() != "1"
                or ((root / parent / "brif/wan").exists()
                    and (root / "wan/operstate").read_text().strip() not in ("down", "lowerlayerdown"))
                or any((root / p / "brport/state").read_text().strip() != "3" for p in (upper, "eth2"))):
            return None
        indexes = tuple(int((root / name / "ifindex").read_text()) for name in (bridge, parent, upper, "eth2"))
        if min(indexes) <= 0 or int((root / upper / "iflink").read_text()) != indexes[1]:
            return None
        forwarding = frozenset(p for p in members - {upper}
                               if (root / p / "brport/state").read_text().strip() == "3")
    except (OSError, ValueError):
        return None
    rows = _json_rows(["ip", "-j", "-d", "link", "show", "dev", upper], list)
    if len(rows) != 1 or not isinstance(rows[0], dict):
        return None
    row = rows[0]
    info = row.get("linkinfo")
    if (row.get("ifname") != upper or row.get("ifindex") != indexes[2] or row.get("master") != bridge
            or not isinstance(info, dict) or info.get("info_kind") != "vlan"):
        return None
    data = info.get("info_data")
    if isinstance(data, dict) and data.get("protocol") == "802.1Q" and data.get("id") == profile.vid:
        return VlanPath(profile, indexes, forwarding)


def _bridge_samples(trunk):
    """Resolve traffic which bypassed WEXT RX accounting, never infer a lease."""
    p, index = trunk.profile, trunk.indexes[0]
    policy = Path("/var/run/vlan-bridge.policy")
    try:
        saved = policy.read_bytes()
        fields = saved.decode("ascii").split()
        if (len(fields) != 10 or fields[:4] != [p.network, p.bridge, str(p.vid), str(index)]
                or fields[5] != str(p.gateway) or not _unicast(fields[6])):
            return {}
        raw = _json_rows(["nft", "-jn", "list", "table", "bridge", "vlan_bridge"], dict)
        if policy.read_bytes() != saved:
            return {}
    except (OSError, ValueError):
        return {}
    # A single table dump reads both directions. Any other contemporary
    # claim in either direction vetoes attribution, even without a reply.
    sides = {f"{direction}_{index}": {} for direction in ("uplink", "downlink")}
    addresses, owners = defaultdict(set), defaultdict(set)
    if not isinstance(raw.get("nftables"), list):
        return {}
    for row in raw["nftables"]:
        entry = row.get("set") if isinstance(row, dict) else None
        if (not isinstance(entry, dict) or not isinstance(entry.get("name"), str)
                or entry["name"] not in sides):
            continue
        side = sides[entry["name"]]
        if (entry.get("timeout") != 60 or entry.get("family") != "bridge"
                or entry.get("table") != "vlan_bridge" or not isinstance(entry.get("elem"), list)
                or len(entry["elem"]) > 512):
            return {}
        for item in entry["elem"]:
            elem = item.get("elem") if isinstance(item, dict) else None
            if not isinstance(elem, dict) or not isinstance(elem.get("val"), dict):
                return {}
            pair, left = elem["val"].get("concat"), elem.get("expires")
            if (not isinstance(pair, list) or len(pair) != 2 or not isinstance(pair[1], str)
                    or type(left) is not int or not 0 <= left <= 60):
                return {}
            mac, ip = pair
            if not left or not _unicast(mac):
                continue
            try:
                addr = ipaddress.IPv4Address(ip)
            except ValueError:
                return {}
            if addr not in p.subnet or addr in (p.gateway, p.subnet.network_address, p.subnet.broadcast_address):
                continue
            addresses[mac].add(ip)
            owners[ip].add(mac)
            side[mac, ip] = 60 - left
    up, down = sides.values()
    return {mac: (ip, max(up[mac, ip], down[mac, ip]))
            for mac, ip in up.keys() & down.keys()
            if len(addresses[mac]) == len(owners[ip]) == 1}


def _l3_device(scope, device, vlan_cache):
    if (not scope or not isinstance(device, str) or not _IFACE.fullmatch(device)
            or not _IFACE.fullmatch(scope[0])):
        return False
    bridge, vid = scope
    if vid is None:
        return device == bridge
    if device == bridge:
        if "self" not in vlan_cache:
            vlan_cache["self"] = _json_rows(["bridge", "-j", "vlan", "show"], list)
        matches = [r.get("vlans") for r in vlan_cache["self"] if isinstance(r, dict) and r.get("ifname") == bridge]
        if len(matches) != 1 or not isinstance(matches[0], list):
            return False
        rows = [v for v in matches[0] if isinstance(v, dict) and isinstance(v.get("flags"), list)
                and "PVID" in v["flags"]]
        return (len(rows) == 1 and type(rows[0].get("vlan")) is int
                and rows[0]["vlan"] == vid and rows[0].get("vlanEnd", vid) == vid
                and "Egress Untagged" in rows[0]["flags"])
    # Do not guess from a device name: a VLAN upper can be renamed.
    if "links" not in vlan_cache:
        vlan_cache["links"] = _json_rows(["ip", "-j", "-d", "link", "show"], list)
    matches = [r for r in vlan_cache["links"] if isinstance(r, dict) and r.get("ifname") == device]
    if len(matches) != 1 or matches[0].get("link") != bridge:
        return False
    info = matches[0].get("linkinfo")
    if not isinstance(info, dict) or info.get("info_kind") != "vlan":
        return False
    data = info.get("info_data")
    return (isinstance(data, dict) and type(data.get("id")) is int and data["id"] == vid
            and data.get("protocol") == "802.1Q")


def _foreign_neighbor(row):
    # iproute2 may encode a present flag as JSON null.
    flags = row.get("flags", [])
    return (not isinstance(flags, list) or any(k in row or k in flags for k in
            ("router", "proxy", "extern_learn", "extern_valid")))


def _lan_neighbors(rows, output, evidence=None):
    """Retain only unique on-link unicast NDP candidates for the native LAN."""
    unique = {}
    link_local = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("dst"), str):
            return
        if ":" not in row["dst"]:
            continue
        try:
            addr = ipaddress.IPv6Address(row["dst"])
        except ValueError:
            return
        if (addr.is_link_local and row.get("dev") == "br-lan" and not _foreign_neighbor(row)
                and row.get("state") in (["REACHABLE"], ["STALE"], ["DELAY"], ["PROBE"])):
            link_local.add(str(row.get("lladdr", "")).lower())
        if "%" in row["dst"] or not (addr.packed[0] >> 5 == 1 or addr.packed[0] & 0xfe == 0xfc):
            continue
        # Even an unresolved or remote entry can contradict the join.
        unique[addr] = None if addr in unique else row
    for addr, row in unique.items():
        if not row or row.get("dev") != "br-lan" or _foreign_neighbor(row) or row.get("flags"):
            continue
        mac = str(row.get("lladdr", "")).lower()
        age = row.get("confirmed")
        if (_unicast(mac) and row.get("state") in (["REACHABLE"], ["STALE"], ["DELAY"], ["PROBE"])
                and type(age) is int and 0 <= age < 300):
            output[mac].append((str(addr), age))
    if evidence is not None:
        evidence["link_local"] = link_local


def _lan_prefixes(rows):
    networks, local = defaultdict(set), set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("addr_info"), list):
            return set(), set()
        for info in row["addr_info"]:
            if not isinstance(info, dict) or info.get("family") != "inet6":
                continue
            try:
                ip = ipaddress.IPv6Address(info.get("local", ""))
            except ValueError:
                return set(), set()
            local.add(str(ip))
            if (info.get("scope") == "global" and info.get("prefixlen") == 64
                    and (ip.packed[0] >> 5 == 1 or ip.packed[0] & 0xfe == 0xfc)):
                usable = (not any(k in info for k in ("peer", "tentative", "deprecated", "dadfailed", "optimistic"))
                          and info.get("preferred_life_time") != 0 and info.get("valid_life_time") != 0)
                networks[ip.packed[:8]].add(row.get("ifname") if usable else None)
    return {net for net, owners in networks.items() if owners == {"br-lan"}}, local


def _local_lease_evidence(rows, leases, devices, claims, local_addresses=None, lan_evidence=None):
    """Candidates only. The second driver census and the local BSS must still agree."""
    lan_rx = local_addresses is not None
    if not isinstance(leases, list):
        return {}
    by_ip, by_mac = defaultdict(list), defaultdict(list)
    for lease in leases:
        if not isinstance(lease, dict):
            return {}
        ip, mac = lease.get("ipaddr"), str(lease.get("macaddr", "")).lower()
        if isinstance(ip, str):
            by_ip[ip].append(mac)
            by_mac[mac].append(ip)
    # Another bridge's entry can veto the join, never supply an address.
    ips, owners, pending = defaultdict(list), defaultdict(list), {}
    lan_live, wan_stale, lan_neighbors = {}, {}, set()
    for row in rows:
        if not isinstance(row, dict):
            return {}
        ip, mac, dev = row.get("dst"), str(row.get("lladdr", "")).lower(), row.get("dev")
        if not isinstance(ip, str) or ":" in ip:
            continue
        ips[mac].append(ip)
        owners[ip].append(mac)
        age = row.get("confirmed")
        if (lan_evidence is not None and row.get("flags", []) in ([], ["offload"])
                and not _foreign_neighbor(row)):
            timed = type(age) is int and age >= 0
            if dev == "br-lan" and row.get("state") in (["REACHABLE"], ["STALE"], ["DELAY"], ["PROBE"]):
                lan_neighbors.add((mac, ip))
                if timed and row["state"] == ["REACHABLE"]:
                    lan_live[mac] = ip, age
            elif timed and dev == "br-wan" and row.get("state") == ["STALE"]:
                wan_stale[mac] = ip, age
        if (isinstance(dev, str) and len(devices.get(dev, ())) == 1 and _unicast(mac)
                and row.get("state") in (["STALE"], ["DELAY"], ["PROBE"])
                and row.get("flags", []) == [] and not _foreign_neighbor(row)
                and type(age) is int and 0 <= age):
            if age < 300 or (lan_rx and dev == "br-lan"):
                pending[mac] = dev, ip, age if age < 300 else None
    if not pending and not lan_rx:
        return {}
    result = {}
    subnets, own = _local_subnets(local_addresses)
    for lease in leases:
        mac = str(lease.get("macaddr", "")).lower()
        ip = lease.get("ipaddr")
        if not _unicast(mac) or not isinstance(ip, str):
            continue
        ttl = lease.get("expires")
        # Reuse the full lease and neighbour indexes, including REACHABLE
        # hosts. Only corroborate an independently accepted station IP.
        if (lan_evidence is not None and lan_rx and devices.get("br-lan") == {"lan"}
                and type(ttl) is int and ttl > 0 and by_ip[ip] == [mac] and by_mac[mac] == [ip]
                and owners.get(ip, []) in ([], [mac])
                and not claims.get(("br-lan", ip), set()) - {mac}):
            try:
                if _lan_ipv4(ip, subnets, own):
                    if not ips.get(mac) or (ips[mac] == [ip] and (mac, ip) in lan_neighbors):
                        lan_evidence.setdefault("leases", {})[mac] = ip
                    elif len(ips[mac]) == 2 and mac in lan_live and mac in wan_stale:
                        # After a Default -> LAN move the previous gateway
                        # subnet can still have a STALE entry for this MAC.
                        # Never ignore two LAN claims or a live WAN peer.
                        current, age = lan_live[mac]
                        old, old_age = wan_stale[mac]
                        addr = ipaddress.IPv4Address(old)
                        matches = [(dev, net) for (dev, _), nets in subnets.items()
                                   for net in nets if addr in net]
                        if (current == ip and old != ip and age < old_age and old not in own
                                and len(matches) == 1 and matches[0][0] == "br-wan"
                                and addr not in (matches[0][1].network_address, matches[0][1].broadcast_address)):
                            lan_evidence.setdefault("moved", {})[mac] = ip, age
            except ValueError:
                continue
        if mac in pending:
            dev, candidate, age = pending[mac]
            if candidate != ip or ips[mac] != [ip] or owners[ip] != [mac]:
                continue
        elif (lan_rx and not ips[mac] and not owners[ip]
              and devices.get("br-lan") == {"lan"}):
            # None requires the matching bracketed RX and dynamic FDB in
            # finish(). Never pass it through the stale neighbor path.
            dev, age = "br-lan", None
        else:
            continue
        if (type(ttl) is not int or ttl <= 0 or by_ip[ip] != [mac] or by_mac[mac] != [ip]
                or ip in own
                or claims.get((dev, ip), set()) - {mac}):
            continue
        try:
            address = ipaddress.IPv4Address(ip)
        except ValueError:
            continue
        if (address.is_multicast or address.is_loopback or address.is_link_local
                or address.is_reserved or not address.packed[0]):
            continue
        matches = [(name, net) for (name, _), nets in subnets.items() for net in nets if address in net]
        if (len(matches) == 1 and matches[0][0] == dev and
                address not in (matches[0][1].network_address, matches[0][1].broadcast_address)):
            # Keep the name bound to this exact lease. Publish neither
            # field until the FDB and association-age tests have passed.
            result[dev, mac] = ip, age, _lease_hostname(lease)
    return result


def _l3_evidence(devices, cache=None, claims=None, controller=False, display_v6=None, claims6=None,
                 local_leases=None, lan_ndp=None, local_addresses=None, lan_evidence=None):
    # Only current, positive evidence. An absent lease source is normal on
    # a bridged AP; unscoped dnsmasq/luci-rpc host hints are not a substitute.
    addresses, names, owners = defaultdict(set), defaultdict(set), defaultdict(set)
    if not devices:
        return addresses, names

    def add(dev, mac, value, name=None, family=None):
        if not _unicast(mac) or not isinstance(value, str) or "%" in value:
            return
        try:
            ip = ipaddress.ip_address(value)
        except ValueError:
            return
        if ((family and ip.version != family) or ip.is_multicast or ip.is_unspecified or ip.is_loopback
                or (ip.version == 4 and str(ip) == "255.255.255.255")):
            return
        key = dev, mac, ip.version
        addresses[key].add(str(ip))
        owners[dev, str(ip)].add(mac)
        if isinstance(name, str) and 0 < len(name) <= 96 and name.strip() and not re.search(r"[\x00-\x1f\x7f<>]", name):
            names[dev, mac, str(ip)].add(name)

    # A bridge can keep forwarding long after the AP stops exchanging
    # packets with a peer. Keep aging neighbors separate from live evidence.
    pending, pending6 = defaultdict(list), defaultdict(dict)
    args = (["ip", "-j", "-s", "neigh", "show"] if cache is not None or local_leases is not None else
            ["ip", "-j", "neigh", "show", "nud", "reachable"])
    rows = _json_rows(args, list, required=True) if local_addresses is not None else _json_rows(args, list)
    if lan_ndp is not None and rows is not None:
        _lan_neighbors(rows, lan_ndp, lan_evidence)
    for row in rows or ():
        if not isinstance(row, dict):
            continue
        dev, mac, value = row.get("dev"), str(row.get("lladdr", "")).lower(), row.get("dst")
        flags = row.get("flags", [])
        if (not isinstance(dev, str) or dev not in devices or not _unicast(mac)
                or not isinstance(flags, list) or "proxy" in flags or row.get("proxy")
                or (controller and _foreign_neighbor(row))):
            continue
        if (row.get("state") == ["REACHABLE"] or
                (cache is None and local_leases is None and "state" not in row)):
            add(dev, mac, value)
        elif (len(devices[dev]) == 1 and row.get("state") in (["STALE"], ["DELAY"], ["PROBE"])
              and isinstance(value, str) and not flags and not row.get("extern_learn")):
            try:
                ip = ipaddress.ip_address(value)
            except ValueError:
                continue
            if ip.version == 6:
                if (display_v6 is not None and "%" not in value and not ip.ipv4_mapped
                        and not (ip.is_multicast or ip.is_unspecified or ip.is_loopback)):
                    pending6[dev, str(ip)][mac] = row.get("confirmed")
                continue
            if not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_reserved):
                pending[dev, mac].append((str(ip), row.get("confirmed")))
    if claims6 is not None:
        for key, peers in owners.items():
            if ":" in key[1]:
                claims6[key].update(peers)
        for key, peers in pending6.items():
            claims6[key].update(peers)
    # An aging NDP record is only a display candidate. Never use it for
    # inform, model discovery or as a substitute for a live conflicting owner.
    for (dev, ip), peers in pending6.items():
        if len(peers) == 1 and not owners.get((dev, ip)):
            mac, age = next(iter(peers.items()))
            if type(age) is int and 0 <= age < 300:
                display_v6[dev, mac].append((ip, age))
    groups = _json_rows(["ubus", "-t", "1", "call", "dhcp", "ipv4leases"], dict).get("device", {})
    for dev, group in groups.items() if isinstance(groups, dict) else ():
        if dev not in devices or len(devices[dev]) != 1 or not isinstance(group, dict):
            continue
        leases = group.get("leases")
        for row in leases if isinstance(leases, list) else ():
            if (not isinstance(row, dict) or type(row.get("valid")) != int
                    or (row["valid"] <= 0 and row["valid"] != -1)):
                continue
            flags, mac = row.get("flags"), row.get("mac")
            if (not isinstance(flags, list) or "bound" not in flags or "removing" in flags or
                    "reconfiguring" in flags or not isinstance(mac, str) or not re.fullmatch("[0-9A-Fa-f]{12}", mac)):
                continue
            add(dev, ":".join(mac[i:i + 2] for i in range(0, 12, 2)).lower(), row.get("address"),
                None if "broken-hostname" in flags else row.get("hostname"), 4)
    # Do this before dropping address conflicts. A rejected lease must
    # never reappear via a weaker source. Cache data cannot veto live data.
    if cache is not None:
        if claims is None:
            claims = defaultdict(set)
        for (dev, ip), macs in owners.items():
            if ":" not in ip:
                claims[dev, ip].update(macs)
        for (dev, mac), values in pending.items():
            for ip, _ in values:
                claims[dev, ip].add(mac)
        for (dev, mac), values in pending.items():
            if len(values) != 1 or addresses.get((dev, mac, 4)):
                continue
            ip, age = values[0]
            if (len(claims[dev, ip]) == 1 and not owners.get((dev, ip))
                    and type(age) is int and age >= 0 and (controller or age < 3600)):
                # Informs validate older entries against uninterrupted, live
                # radio evidence in _mld_address. LuCI keeps its one-hour cap.
                cache[dev, mac] = ip, age
    for (dev, ip), macs in owners.items():
        if len(macs) > 1:
            for mac in macs:
                addresses[dev, mac, ipaddress.ip_address(ip).version].discard(ip)
                names.pop((dev, mac, ip), None)
    # dnsmasq + odhcpd-ipv6only does not expose dhcp.ipv4leases.
    # Global leases never supply a station or resolve conflicting owners.
    if local_leases is not None or (not groups and any(
            family == 4 and values for (_, _, family), values in addresses.items())):
        leases = _json_rows(["ubus", "-t", "1", "call", "luci-rpc", "getDHCPLeases",
                             '{"family":4}'], dict).get("dhcp_leases")
        _lease_names(leases, devices, addresses, names)
        if local_leases is not None and rows is not None:
            local_leases.update(_local_lease_evidence(rows, leases, devices, claims or {}, local_addresses,
                                                      lan_evidence))
    return addresses, names


def _lease_hostname(lease):
    name = lease.get("hostname")
    if (isinstance(name, str) and len(name) <= 96
            and re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]*", name)):
        return name


def _lease_names(leases, devices, addresses, names):
    if not isinstance(leases, list):
        return
    candidates = defaultdict(list)
    for lease in leases:
        if not isinstance(lease, dict):
            continue
        value, expires = lease.get("ipaddr"), lease.get("expires")
        if isinstance(value, str) and type(expires) is int and expires > 0:
            candidates[value].append(lease)
    ports = defaultdict(set)
    for (dev, mac, family), ips in addresses.items():
        if family == 4:
            for ip in ips:
                ports[ip].add((dev, mac))
    for ip, rows in candidates.items():
        if len(rows) != 1 or len(ports[ip]) != 1:
            continue
        dev, mac = next(iter(ports[ip]))
        lease = rows[0]
        name = _lease_hostname(lease)
        if (len(devices.get(dev, ())) == 1 and str(lease.get("macaddr", "")).lower() == mac
                and _unicast(mac) and name and not names.get((dev, mac, ip))):
            names[dev, mac, ip].add(name)


_FDB = struct.Struct("=IIHH6s2x")


def _native_ports(data, owners=None):
    if data[:4] != b"FDB1" or (len(data) - 4) % _FDB.size or len(data) > 4 + 65536 * _FDB.size:
        return {}
    names, ports = {}, defaultdict(list)

    def name(index):
        if index not in names:
            names[index] = socket.if_indextoname(index)
        return names[index]

    for master, port, vid, age, addr in _FDB.iter_unpack(memoryview(data)[4:]):
        if not master or addr[0] & 1 or not any(addr):
            return {}
        bridge = name(master)
        # Keep validating the complete dump even when the bridge carries
        # thousands of unrelated hosts. Only allocate per-owner evidence
        # for addresses that could pass the two association snapshots.
        if owners is not None and addr not in owners:
            if port and age < 300 and vid <= 4094:
                name(port)
            continue
        rows = ports[bridge, addr.hex(":")]
        # Keep a veto for all duplicates, even when only one was dynamic.
        if rows or not port or age >= 300 or vid > 4094:
            rows[:] = [None]
        else:
            rows.append((name(port), vid or None, age))
    return ports


def _learned_ports(owners=None):
    # An interrupted dump or vanishing interface invalidates the whole
    # observation. Only older installations without the helper use iproute2.
    try:
        return _native_ports(subprocess.check_output(
            ["/usr/sbin/mtwifi-fdb"], timeout=1, stderr=subprocess.DEVNULL), owners)
    except FileNotFoundError:
        pass
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
        return {}
    # Only the bridge master's dynamic entry proves the forwarding port.
    # A self entry, static mapping, remote VTEP or ambiguous VLAN cannot.
    ports = defaultdict(list)
    for r in _json_rows(["bridge", "-j", "-s", "fdb", "show"], list):
        if not isinstance(r, dict) or not isinstance(r.get("master"), str):
            continue
        mac, flags = str(r.get("mac", "")).lower(), r.get("flags")
        if not _unicast(mac):
            continue
        vid, age = r.get("vlan"), r.get("updated")
        if (r.get("state") != "" or flags not in ([], ["offload"]) or "dst" in r
                or type(age) is not int or not 0 <= age < 300
                or (vid is not None and type(vid) is not int)):
            ports[r["master"], mac].append(None)
        else:
            ports[r["master"], mac].append((r.get("ifname"), vid, age))
    return ports


def _cache_hint(candidate, ports, scope, owner, iface, uptime):
    if not scope or not candidate or type(candidate[1]) is not int or type(uptime) is not int:
        return
    learned = ports.get((scope[0], owner), ())
    if len(learned) != 1 or not learned[0] or learned[0][:2] != (iface, scope[1]):
        return
    ip, confirmed = candidate
    # Both quantities are ages in whole seconds. Allow for rounding,
    # and reject confirmations from an earlier association.
    if max(confirmed, learned[0][2]) + 1 < uptime:
        return ip


def _ipv4_roles(sock, iface, bssid):
    # BML4 is optional. Never lose the station list if the extension is
    # unavailable, permission is denied, or an older module just took over.
    try:
        if _UPLINK_PATH.read_bytes() in (b"1", b"1\n"):
            result = _live_roles(sock, iface, bssid, uplink=True)
            if result is not None:
                return result
    except OSError:
        pass
    return _live_roles(sock, iface, bssid)


def _display_roles(sock, iface, bssid):
    result = _dual_roles(sock, iface, bssid, mlo=False)
    return result if result is not None else _ipv4_roles(sock, iface, bssid)


def _station_roles(sock, iface, bssid):
    result = _dual_roles(sock, iface, bssid)
    return result if result is not None else _ipv4_roles(sock, iface, bssid)


def _display_census(ports):
    return _census(ports, query=_display_roles)


def _local_subnets(rows=None):
    subnets, own = defaultdict(set), set()
    if rows is None:
        rows = _json_rows(["ip", "-j", "-4", "address", "show"], list)
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("addr_info"), list):
            continue
        name, index = row.get("ifname"), row.get("ifindex")
        for info in row["addr_info"]:
            if not isinstance(info, dict) or not isinstance(info.get("local"), str):
                continue
            own.add(info["local"])
            prefix = info.get("prefixlen")
            if (not isinstance(name, str) or type(index) is not int or info.get("family") != "inet"
                    or type(prefix) is not int or not 1 <= prefix <= 30 or info.get("scope") != "global"
                    or "peer" in info or "tentative" in info or "dadfailed" in info):
                continue
            try:
                subnets[name, index].add(ipaddress.IPv4Network((info["local"], prefix), strict=False))
            except ValueError:
                continue
    return subnets, own


def _lan_ipv4(ip, subnets, own):
    addr = ipaddress.IPv4Address(ip)
    if (ip in own or not addr.packed[0] or addr.is_loopback or addr.is_link_local
            or addr.is_multicast or addr.is_reserved):
        return False
    matches = [(dev, net) for (dev, _), nets in subnets.items() for net in nets if addr in net]
    return (len(matches) == 1 and matches[0][0] == "br-lan"
            and addr not in (matches[0][1].network_address, matches[0][1].broadcast_address))


def _observed_hints(keys, vaps, bad, before, after, domains, devices, learned, claims, cache, recent=None,
                    station_view=False, ingress6=None, local_addresses=None, misplaced=None, trunk=None, forwarded=None):
    # Keep this separate from leases and fingerprints. An
    # authenticated peer can still choose its own source address. A dynamic
    # bridge entry for its owner must point at the same native ingress port.
    candidates, owners, blocked = {}, defaultdict(set), set()
    previous = dict(recent or {})
    if recent is not None:
        recent.clear()
    now = int(time.monotonic())
    # Even a BSS that changed while iwinfo was running can contradict a
    # cache hit on a stable port. Either snapshot can veto a hint, but only
    # the stable group below can supply one. Never compare across VLANs.
    for census in ({p: item[1] for p, item in before.items()}, after):
        for _, scope, _, records in census.values():
            if not scope or scope[1] is not None:
                continue
            for link, sample in getattr(records, "uplink", {}).items():
                if sample:
                    owners[scope[0], sample[0]].add(records[link][1])
    for owner, group in keys.items():
        # Tagged or unobserved peers keep their independent neighbor path.
        if any(not realm[2] or realm[2][1] is not None for _, _, _, _, _, realm, _ in group):
            continue
        values, ports, setup = {}, {}, set()
        members = []
        can_hold = recent is not None
        invalid = False
        for i, s, link, _, role, realm, _ in group:
            p = _port(vaps[i])
            dev = domains.get(p)
            prev, cur = before[p][1][3], after[p][3]
            if (i in bad or not dev or realm[2] != (dev, None) or len(devices[dev]) != 1
                    or (role == 2 and (prev.link_counts.get(link) != len(group) or
                        cur.link_counts.get(link) != len(group) or (link in prev.setup) != (link in cur.setup)))):
                invalid = True
            can_hold &= all(getattr(r, "has_uplink", False) for r in (prev, cur))
            members.append((p, realm, after[p][:3], link, cur[link], link in cur.setup))
            if role == 1 or link in cur.setup:
                setup.add(after[p][0])
            ports[after[p][0]] = (p[0], dev, s.get("uptime"))
            first, last = (getattr(r, "uplink", {}).get(link) for r in (prev, cur))
            if first is None and last is None:
                continue
            # A forwarded packet can move between members even while
            # reading the two snapshots. Both ports must belong to this
            # connection, and the final one must match the dynamic FDB.
            switched = (station_view and role == 2 and first and last and
                        first[0] == last[0] and first[2] == last[2] and
                        first[1] in {after[_port(vaps[j])][0] for j, *_ in group})
            if not first or not last or (first[:3] != last[:3] and not switched):
                blocked.add(owner)
                continue
            key = (*last[:3], dev)
            values[key] = min(last[3], values.get(key, last[3]))
            for sample in (first, last):
                if type(s.get("uptime")) is not int or sample[3] + 1 >= s["uptime"]:
                    blocked.add(owner)
        # The setup link anchors the identity, not necessarily the data
        # path. Accept another member only when the driver's actual ingress
        # and the unique, dynamic FDB entry agree. Reject ambiguous samples.
        session = _digest(sorted(members)) if can_hold else None
        if values:
            age = min(values.values())
            newest = [v for v in values if values[v] == age]
            # Ages have whole-second resolution. Two active MLO links can
            # tie for the same source. Only the current FDB port breaks a
            # tie in the display path. Keep controller selection strict.
            if len(newest) > 1 and (recent is not None or station_view):
                current = learned.get((newest[0][3], owner), ())
                if len(current) == 1 and current[0]:
                    newest = [v for v in newest if v[1] in ports and ports[v[1]][0] == current[0][0]]
            if (len(newest) != 1 or len({(a, br, d) for a, _, br, d in values}) != 1
                    or any(port not in ports for _, port, _, _ in values)):
                blocked.add(owner)
                continue
            ip, port, master, dev = newest[0]
            seen = now - age
        elif (trunk and forwarded and owner in forwarded and owner not in blocked
              and not invalid and all(domains.get(_port(vaps[i])) == trunk.profile.bridge
                                      and vaps[i]["name"] in trunk.forwarding for i, *_ in group)):
            # Traffic evidence is short-lived and must belong to this
            # association. Do not extend it through the WEXT display cache.
            dev, master, session = trunk.profile.bridge, trunk.indexes[0], None
            current = learned.get((dev, owner), ())
            if len(current) != 1 or not current[0]:
                continue
            matching = [idx for idx, row in ports.items() if row[0] == current[0][0]]
            if len(matching) != 1:
                continue
            ip, age = forwarded[owner]
            port, seen = matching[0], now - age
            owners[dev, ip].add(owner)
        elif session and session in previous and owner not in blocked:
            ip, port, master, seen = previous[session]
            if port not in ports or not 0 <= now - seen < 300:
                continue
            dev = ports[port][1]
            # Old data cannot veto a current observation or a neighbor.
            if (owners.get((dev, ip), set()) - {owner} or claims.get((dev, ip), set()) - {owner}
                    or any(d == dev and addr != ip and owner in macs for (d, addr), macs in claims.items())):
                continue
            owners[dev, ip].add(owner)
        else:
            continue
        if invalid or len(setup) != 1 or len({v[1] for v in ports.values()}) != 1:
            blocked.add(owner)
            continue
        learned_at = learned.get((dev, owner), ())
        iface, _, uptime = ports.get(port, (None, None, None))
        # The bridge learns one port per MLD, not one per protocol.
        # A newer authenticated IPv6 frame may have moved that entry.
        # Keep the original IPv4 ingress and age for all cache checks.
        expected = iface
        if station_view and group[0][4] == 2 and ingress6:
            evidence = ingress6.get((dev, master, owner))
            if evidence and evidence[1] <= now - seen:
                expected = evidence[0]
        if (type(uptime) is not int or now - seen + 1 >= uptime
                or len(learned_at) != 1 or not learned_at[0]
                or learned_at[0][:2] != (expected, None) or learned_at[0][2] + 1 >= uptime
                or claims.get((dev, ip), set()) - {owner}
                or any(d == dev and addr != ip and owner in macs for (d, addr), macs in claims.items())):
            blocked.add(owner)
        candidates[owner] = dev, ip, master, iface, session, port, seen
    hints = {}
    if candidates:
        subnets, own = _local_subnets(local_addresses)
        for owner, (dev, ip, master, iface, session, port, seen) in candidates.items():
            addr = ipaddress.IPv4Address(ip)
            # On an unnumbered AP only the verified trunk can establish
            # the subnet. Still require two WCID samples and the dynamic FDB.
            if trunk and dev == trunk.profile.bridge:
                net = trunk.profile.subnet
                if (master != trunk.indexes[0] or addr not in net or addr == trunk.profile.gateway
                        or any(name != dev and addr in net for (name, _), nets in subnets.items() for net in nets)
                        or (subnets[dev, master] and subnets[dev, master] != {net})):
                    blocked.add(owner)
                else:
                    subnets[dev, master].add(net)
            if (misplaced is not None and dev == "br-lan" and owner not in blocked
                    and keys[owner][0][4] == 1 and owners[dev, ip] == {owner}
                    and ip not in own and now - seen <= 3 and addr.is_private
                    and not (addr.is_link_local or addr.is_loopback or addr.is_reserved or addr.is_multicast)
                    and subnets.get((dev, master)) and
                    [name for (name, _), nets in subnets.items() for net in nets
                     if addr in net and addr not in (net.network_address, net.broadcast_address)] == ["br-wan"]):
                # Only a recovery candidate. Never send this address to
                # Network or use it for host attribution on the new LAN.
                misplaced[owner] = (iface, ip, port, master)
            if (owners[dev, ip] != {owner} or ip in own or addr.is_link_local or addr.is_loopback
                    or addr.is_multicast or addr.is_reserved or addr.packed[0] == 0
                    or not any(addr in net and addr not in (net.network_address, net.broadcast_address)
                               for net in subnets[dev, master])):
                blocked.add(owner)
            if owner not in blocked:
                hints[owner, iface] = ip
                if session:
                    # Cache the observation time, never the display time.
                    recent[session] = (ip, port, master, seen)
    for k in list(cache):
        if k[1] in blocked or (owners.get((k[0], cache[k][0]), set()) - {k[1]}):
            del cache[k]
    return hints


def _observed_ipv6(keys, vaps, bad, before, after, domains, devices, learned, claims, ingress,
                   local_ports=None, lan_owners=(), previous=None, current=None, local_addresses=None):
    # A bridged AP may never exchange L3 traffic with a station. An RX
    # observation can decorate a verified owner, never establish one.
    controller = local_ports is not None
    for census in ({p: row[1] for p, row in before.items()}, after):
        for _, scope, _, records in census.values():
            if scope and scope[1] is None:
                for link, sample in getattr(records, "uplink6", {}).items():
                    claims[scope[0], sample[0]].add(records[link][1])
    pending = []
    for owner, group in keys.items():
        if any(row[0] in bad for row in group):
            continue
        if group[0][4] == 2:
            if _setup_link(group, vaps, before, after) is None:
                continue
        elif group[0][4] == 1 and len(group) == 1:
            p = _port(vaps[group[0][0]])
            if controller and p[:2] not in local_ports and not group[0][5][1]:
                continue
        else:
            continue
        dev = domains.get(_port(vaps[group[0][0]]))
        if not dev or len(devices[dev]) != 1 or any(
                realm[2] != (dev, None) or domains.get(_port(vaps[i])) != dev
                for i, _, _, _, _, realm, _ in group):
            continue
        # Firmware can redirect a frame to the setup WCID. Validate the
        # actual ingress against all members of this same stable group.
        ports = {after[_port(vaps[i])][0]: (vaps[i]["name"], sta.get("uptime"))
                 for i, sta, *_ in group}
        for i, sta, link, _, _, realm, _ in group:
            p = _port(vaps[i])
            first, last = (getattr(r, "uplink6", {}).get(link)
                           for r in (before[p][1][3], after[p][3]))
            # The setup WCID can stay the same across an ingress switch.
            # Require both samples on this MLD and the same bridge/address.
            if (not first or not last or first[0] != last[0] or first[2] != last[2]
                    or first[1] not in ports):
                continue
            prior_uptime = ports[first[1]][1]
            if type(prior_uptime) is not int or first[3] + 1 >= prior_uptime:
                continue
            addr, port, bridge, age = last
            # Link-local and ULA observations remain available in the MLO
            # station view. Only global unicast can supplement an inform.
            if controller and ipaddress.IPv6Address(addr).packed[0] >> 5 != 1:
                continue
            iface, uptime = ports.get(port, (None, None))
            if (claims[dev, addr] != {owner} or type(sta.get("uptime")) is not int or
                    max(age, first[3]) + 1 >= sta["uptime"] or
                    not _cache_hint((addr, max(age, first[3])), learned, realm[2],
                                    owner, iface, uptime)):
                continue
            pending.append((dev, bridge, owner, addr, iface, age, uptime))
    result = defaultdict(set)
    if pending:
        links, local, prefixes = set(), set(), set()
        if local_addresses is None:
            local_addresses = _json_rows(["ip", "-j", "address", "show"], list)
        for row in local_addresses:
            if (not isinstance(row, dict) or type(row.get("ifindex")) is not int or
                    not isinstance(row.get("ifname"), str) or not isinstance(row.get("addr_info"), list)):
                continue
            links.add((row["ifname"], row["ifindex"]))
            for info in row["addr_info"]:
                if isinstance(info, dict) and isinstance(info.get("local"), str):
                    try:
                        ip = ipaddress.IPv6Address(info["local"])
                    except ValueError:
                        continue
                    local.add(str(ip))
                    if (info.get("family") == "inet6" and info.get("scope") == "global"
                            and info.get("prefixlen") == 64 and ip.packed[0] >> 5 == 1
                            and "peer" not in info and not any(k in info for k in
                                ("tentative", "deprecated", "dadfailed", "optimistic"))
                            and info.get("preferred_life_time") != 0 and info.get("valid_life_time") != 0):
                        prefixes.add((row["ifname"], row["ifindex"], ip.packed[:8]))
        secondary = defaultdict(list)
        if controller or any(keys[owner][0][4] == 1 for _, _, owner, *_ in pending):
            # Include all NDP states in conflict detection. Only a fresh
            # confirmation may corroborate a previously observed LAN RX.
            args = ["ip", "-j", "-6", "neigh", "show"]
            if lan_owners:
                args.insert(2, "-s")
            rows = _json_rows(args, list, required=True)
            if rows is None:
                prefixes.clear()
            for row in rows or ():
                if (not isinstance(row, dict) or not isinstance(row.get("dev"), str)
                        or not isinstance(row.get("dst"), str)):
                    prefixes.clear()
                    break
                try:
                    addr = str(ipaddress.IPv6Address(row["dst"]))
                except ValueError:
                    prefixes.clear()
                    break
                flags = row.get("flags", [])
                veto = _foreign_neighbor(row)
                mac = "" if veto else str(row.get("lladdr", "")).lower()
                claims[row["dev"], addr].add(mac)
                # NDP can corroborate a previous verified RX, never add an
                # address by itself. Ignore ambiguous or remote entries.
                confirmed = row.get("confirmed")
                if (mac in lan_owners and row["dev"] == "br-lan" and not flags
                        and row.get("state") in (["REACHABLE"], ["STALE"], ["DELAY"], ["PROBE"])
                        and type(confirmed) is int and 0 <= confirmed < 120 and "%" not in addr):
                    secondary[mac].append((confirmed, addr))
        now = time.monotonic()
        for dev, bridge, owner, addr, iface, age, uptime in pending:
            raw = ipaddress.IPv6Address(addr).packed
            if controller or keys[owner][0][4] == 1:
                if ((dev, bridge, raw[:8]) not in prefixes or int.from_bytes(raw[8:], "big") <= 1
                        or claims[dev, addr] != {owner}):
                    continue
            if (dev, bridge) in links and addr not in local:
                result[dev, owner].add(addr)
                if dev == "br-lan" and owner in lan_owners and current is not None:
                    # Reassociation, a changed link set or a new bridge
                    # invalidates every prior observation for this owner.
                    members = []
                    for i, _, link, *_ in keys[owner]:
                        p = _port(vaps[i])
                        records = after[p][3]
                        members.append((p, before[p][0], after[p][:3], link, records[link],
                                        link in getattr(records, "setup", ())))
                    session = (bridge, owner, tuple(sorted(members)))
                    seen = current.setdefault(session, {})
                    seen[addr] = now - age
                    for confirmed, other in sorted(secondary.get(owner, ()))[:8]:
                        last_rx = (previous or {}).get(session, {}).get(other)
                        packed = ipaddress.IPv6Address(other).packed
                        if (last_rx is not None and 0 <= now - last_rx < 120 and other not in seen
                                and packed[:8] == raw[:8] and int.from_bytes(packed[8:], "big") > 1
                                and confirmed + 1 < uptime and other not in local
                                and claims[dev, other] == {owner}):
                            result[dev, owner].add(other)
                            seen[other] = last_rx
                key = dev, bridge, owner
                if key not in ingress or age < ingress[key][1]:
                    ingress[key] = iface, age
    return result


def _digest(parts):
    return hashlib.sha256(json.dumps(parts, separators=(",", ":")).encode()).hexdigest()


def _setup_link(group, vaps, before, after):
    setup = []
    for i, _, link, *_ in group:
        p = _port(vaps[i])
        prior, current = before[p][1][3], after[p][3]
        if (getattr(prior, "link_counts", {}).get(link) != len(group)
                or getattr(current, "link_counts", {}).get(link) != len(group)
                or (link in prior.setup) != (link in current.setup)):
            return None
        if link in current.setup:
            setup.append(i)
    return setup[0] if len(setup) == 1 else None


def _report_link(group, vaps, before, after, setup, active=None):
    # Only choose where to attach an independently verified MLD address.
    # Preserve every physical MAC and both of its own rate samples. When
    # WCID ingress was verified, do not fall back to an idle setup link.
    def rank(row):
        i, station, link, *_ = row
        p = _port(vaps[i])
        first, last = (getattr(records, "metrics", {}).get(link, {})
                       for records in (before[p][1][3], after[p][3]))
        # Count traffic only across the two snapshots of this association.
        # Lifetime totals, rate magnitude and RSSI do not establish activity.
        fields = ("rx_bytes", "tx_bytes")
        moving = (all(k in first and k in last and last[k] >= first[k] for k in fields)
                  and any(last[k] > first[k] for k in fields))
        # A 1 Mbps WEXT word is suppressed on MLO by finish() below.
        directions = sum(station.get(k) not in (None, 1000) for k in ("rx_rate", "tx_rate"))
        return (not moving, -directions, i != setup, vaps[i]["name"])

    candidates = (r for r in group if active is None or r[0] in active)
    return min(candidates, key=rank)[0]


def _mld_address(group, vaps, before, after, domains, ip, neighbors, cache, previous, current):
    # Network selects the row with the MLD MAC, then a row with an IP,
    # then the lowest link MAC. On a bridge that can switch the summary
    # to an idle affiliate as soon as a neighbor leaves REACHABLE.
    _, _, _, owner, _, realm, _ = group[0]
    dev = realm[2][0]
    active, members = {}, []
    for i, _, link, *_ in group:
        p = _port(vaps[i])
        if domains.get(p[:2]) != (realm[3], dev):
            return None
        first, last = before[p][1][3], after[p][3]
        if not all(getattr(r, "has_uplink", False) for r in (first, last)):
            return None
        members.append((p, after[p][:3], link, last[link], link in last.setup))
        # BML4 is indexed by physical WCID. Its bridge ingress can be
        # a different member. Do not infer the radio from the FDB alone.
        if first.uplink.get(link) and last.uplink.get(link):
            active[i] = last.uplink[link][3]
    if not active:
        return None
    # A kernel neighbor must still independently agree on every poll.
    # After an hour require continuous proof from the same association.
    # Only a new radio sample advances the deadline, never the poll time.
    session = _digest((realm, ip, sorted(members)))
    now = int(time.monotonic())
    live = neighbors.get((dev, owner, 4))
    if live:
        if live != {ip}:
            return None
    else:
        value, age = cache.get((dev, owner), (None, None))
        if value != ip or (age >= 3600 and (session not in previous or not 0 <= now - previous[session] < 120)):
            return None
    current[session] = now - min(active.values())
    return active


def _controller_retries(station, link, prior, current):
    # Network divides retries by retries + wifi_tx_attempts + wifi_tx_dropped.
    # A lone retry counter is therefore displayed as 100%, even with tx_packets.
    # MTK counts a retried MPDU once. Report the complementary MPDU count,
    # never the MLD-wide MSDU count or an interface drop counter.
    for field in ("tx_retries", "wifi_tx_attempts", "wifi_tx_dropped"):
        station.pop(field, None)

    def pair(records):
        total = getattr(records, "tx_mpdus", {}).get(link)
        retry = getattr(records, "metrics", {}).get(link, {}).get("tx_retries")
        if total is not None and retry is not None and 0 <= retry <= total < 1 << 63:
            return total, retry

    old, new = pair(prior), pair(current)
    if old and new and (new[0] or current[link][0] == 2) and 0 <= new[1] - old[1] <= new[0] - old[0]:
        station.update(tx_retries=new[1], wifi_tx_attempts=new[0] - new[1])


def inform_binding(ap):
    # On a cold start discover() may read two snapshots in one poll.
    # A missing or contradictory mapping in the first must not be erased
    # by a second read. L3 loss on the *same* proven bridge is harmless.
    group = ap.get("inform_mlo")
    device = (ap.get("address_device") or ap.get("bridge_device")) if group else None
    if ap.get("standalone") is True and not group and ap["inform_binding"] == "local":
        return ("local", None, ap.get("address_device"), ap.get("address_network"), ap.get("section"))
    return ap["inform_binding"], group, device


class InformIdentity:
    def __init__(self, sample=None, track_vap_links=False, controller=False):
        self.ports = {}
        self.controller = controller
        self.station_view = False
        self.display_sources = None
        self.confirmed_sources = {}
        self.lan_ipv6 = {}
        self.lan_scope = None
        self.sample = sample or (_census if controller else _display_census)
        self.track_vap_links = bool(track_vap_links)

    def _snapshot(self, ports):
        if self.station_view and not self.controller and self.sample is _display_census:
            return _census(ports, query=_station_roles)
        return self.sample(ports)

    def before(self):
        return {p: (self.ports[p], v) for p, v in self._snapshot(self.ports).items()}

    def remember(self, aps):
        # Bracket ownership and security as well as the SSID and bridge.
        self.ports = {}
        for ap in aps:
            if (port := _port(ap)):
                network = ap.get("identity_network")
                if self.controller and ap.get("inform_binding"):
                    network = (network, inform_binding(ap))
                self.ports[port] = network

    def discover(self, aps, before):
        self.remember(aps)
        if any(v.get("sta_table") and (p := _port(v)) and
               (p not in before or self.ports[p] != before[p][0]) for v in aps):
            current = self.before()
            if any(p not in before or net != before[p][0] for p, (net, _) in current.items()):
                return current

    def finish(self, report, before, static_networks):
        counts = {} if self.track_vap_links and not self.controller else None
        self.vap_link_counts = counts
        self.incomplete_vaps = set()
        self.mld_links = set()
        prior_sources, self.confirmed_sources = self.confirmed_sources, {}
        prior_ipv6, self.lan_ipv6 = self.lan_ipv6, {}
        scope = getattr(report, "lan_scope", None)
        if not scope or scope != self.lan_scope:
            prior_ipv6 = {}
        self.lan_scope = scope
        self.model_edits = {}
        self.local_ports = set()
        self.native_ports = set()
        self.native_owners = set()
        self.tagged_ports = set()
        self.tagged_owners = set()
        self.lan_ports = set()
        self.lan_owners = set()
        self.lan_ipv6_status = None
        self.lan_leases = {}
        self.misplaced = {}
        self.sampled = None
        self.local_models = {}
        self.local_ipv4 = {}
        self.local_hostnames = {}
        vaps = report.get("vap_table", ())
        if runtime_abi() != 2:
            for table in ("vap_table", "radio_table", "radio_table_stats"):
                for entry in report.get(table, ()):
                    entry.pop("num_sta", None)
                    if table == "vap_table":
                        entry.pop("sta_table", None)
            report.pop("num_sta", None)
            report.pop("fingerprints", None)
            return report
        rows, keys, raw = {}, defaultdict(list), defaultdict(list)
        tickets = defaultdict(list)
        names, bssids = defaultdict(list), defaultdict(list)
        bad, uncertain, partial, ports = set(), set(), set(), set()
        for i, v in enumerate(vaps):
            p = _port(v)
            if isinstance(v.get("name"), str):
                names[v["name"]].append(i)
            if isinstance(v.get("bssid"), str):
                bssids[v["bssid"]].append(i)
            if "sta_table" not in v:
                partial.add(v["radio"])
            elif isinstance(v["sta_table"], list) and p:
                ports.add(p)
        ports = {p for p in ports if len(names[p[0]]) == 1 and len(bssids[p[1]]) == 1}
        l3_domains, bridge_domains = {}, {}
        vlan_cache, devices = {}, defaultdict(set)
        for p, (_, (_, scope, _, records)) in before.items():
            meta = getattr(report, "address_domains", {}).get(p[:2])
            if records and meta and _l3_device(scope, meta[1], vlan_cache):
                l3_domains[p] = meta[1]
                devices[meta[1]].add(meta[0])
            elif self.controller and records and not meta:
                # A separately proven network-to-bridge mapping can confirm
                # MLO membership, never neighbors, leases, or remembered IPs.
                bridge = getattr(report, "bridge_domains", {}).get(p[:2])
                if bridge and _l3_device(scope, bridge[1], vlan_cache):
                    bridge_domains[p] = bridge
        cache, ip_claims = {}, defaultdict(set)
        display_v6 = defaultdict(list) if self.station_view and not self.controller else None
        has_v6 = any(getattr(item[3], "uplink6", None) for _, item in before.values())
        claims6 = defaultdict(set) if has_v6 else None
        recent = None if self.controller else self.display_sources
        pins = getattr(report, "local_pins", ()) if self.controller else ()
        lan = getattr(report, "lan_candidates", set()) if self.controller else set()
        native = getattr(report, "native_candidates", set()) if self.controller else set()
        profile = getattr(report, "vlan_profile", None)
        tagged = getattr(report, "tagged_candidates", set()) if profile else set()
        trunk = _vlan_path(profile) if tagged else None
        need_bridge = trunk and any(
            p[:2] in tagged and p in l3_domains and records and
            any(link not in getattr(records, "uplink", {}) for link in records)
            for p, (_, (_, _, _, records)) in before.items())
        observe = bool(need_bridge or recent) or any(
            getattr(records, "uplink", None) and (not self.controller or
                (getattr(records, "has_uplink", False) and
                 (p[:2] in lan or p[:2] in tagged or any(row[0] == 2 for row in records.values()))))
            for p, (_, (_, _, _, records)) in before.items())
        local_leases = {} if any(p[:2] in pins or p[:2] in lan for p in l3_domains) else None
        local_addresses, lan_ndp, lan_evidence = None, None, None
        if (lan and devices.get("br-lan") == {"lan"}) or trunk:
            local_addresses = _json_rows(["ip", "-j", "address", "show"], list)
        if lan and devices.get("br-lan") == {"lan"}:
            lan_ndp = defaultdict(list)
            lan_evidence = {}
        neighbors, hostnames = _l3_evidence(devices, cache if observe or not self.controller else None,
                                            ip_claims, self.controller, display_v6, claims6, local_leases,
                                            lan_ndp, local_addresses, lan_evidence)
        forwarded = _bridge_samples(trunk) if need_bridge and local_addresses else {}
        learned = {}
        if cache or observe or display_v6 or has_v6 or local_leases or lan_ndp:
            owners = {bytes.fromhex(owner.replace(":", "")) for _, (_, _, _, records) in before.values()
                      for role, owner, _, _ in records.values() if role}
            if owners:
                learned = _learned_ports(owners)
        after = self._snapshot(ports)
        if trunk and trunk != _vlan_path(profile):
            trunk = None
        self.sampled = time.monotonic()
        proof = getattr(report, "bindings", {}) if self.controller else {}

        def realm_for(vap, port, scope):
            network = static_networks.get(port[:2])
            ident = vap.get("id")
            if self.controller:
                # A local group has no WLAN ID. A managed group requires
                # an exact catalogue match as well as the live group.
                binding = proof.get(port[:2])
                matched = binding and binding[1] and binding[0] == (ident or "local")
                ident = None
                if matched:
                    bridge = bridge_domains.get(port)
                    if port in l3_domains and report.address_domains.get(port[:2]) == (network, l3_domains[port]):
                        ident = (binding, "l3", l3_domains[port])
                    elif bridge and bridge[0] == network:
                        ident = (binding, "bridge", bridge[1])
            return port[2], ident, scope, network

        # The first observation or a conflict may arrive between the two
        # reads. Check it before falling back to an older neighbor entry.
        if cache and not observe:
            observe = any(getattr(item[3], "uplink", None) for item in after.values())
        for i, v in enumerate(vaps):
            p, ss = _port(v), v.get("sta_table")
            if ss is None:
                continue
            if isinstance(ss, list):
                for s in ss:
                    if isinstance(s, dict) and _unicast(s.get("mac")):
                        raw[s["mac"]].append(i)
            if (not p or not isinstance(ss, list) or len(names[p[0]]) != 1 or len(bssids[p[1]]) != 1):
                bad.add(i)
                continue
            if not ss:
                # No station metrics to bind to a generation: raw [] plus a
                # fresh empty kernel result suffices, even at cold start. A
                # missing query, still-active peer or netdev rollover is not 0.
                previous = before.get(p)
                if (p not in after or after[p][3]
                        or (previous is not None and (previous[1][0], previous[1][2]) != (after[p][0], after[p][2]))):
                    bad.add(i)
                continue
            network = static_networks.get(p[:2])
            if p[:2] in proof:
                network = (network, proof[p[:2]])
            if p not in before or p not in after or before[p] != (network, after[p]):
                bad.add(i)
                continue
            _, net, _, records = after[p]
            if len(ss) != len(records):
                bad.add(i)
                continue
            seen = set()
            for s in ss:
                link = s.get("mac") if isinstance(s, dict) else None
                if not _unicast(link) or link in seen or link not in records:
                    bad.add(i)
                    continue
                seen.add(link)
                role, key, gen, ticket = records[link]
                if role == 0:
                    uncertain.add(i)
                    continue
                if role not in (1, 2) or not gen or key in bssids or link in bssids:
                    bad.add(i)
                    continue
                group = realm_for(v, p, net)
                if role == 2 and (not net or not group[3] or (self.controller and not group[1])):
                    bad.add(i)
                    continue
                row = (i, s, link, key, role, group, ticket)
                rows.setdefault(i, []).append(row)
                keys[key].append(row)
                if ticket:
                    tickets[ticket].append(row)
        # Even an unstable VAP can contradict another VAP's positive claim.
        # Use before/after facts separately to veto conflicting owners/groups;
        # never use an unstable VAP to positively establish a client identity.
        for census in ({p: val[1] for p, val in before.items()}, after):
            claims, owners = defaultdict(set), defaultdict(set)
            for i, v in enumerate(vaps):
                p = _port(v)
                if p not in census:
                    continue
                _, net, cookie, records = census[p]
                realm = realm_for(v, p, net)
                for role, key, gen, ticket in records.values():
                    if role:
                        # Tickets can be reused after a driver reload, even
                        # when both reads of each individual port agree.
                        claims[key].add((cookie, ticket, realm))
                        if ticket:
                            owners[ticket].add(key)
            for key, known in claims.items():
                if len(known) > 1:
                    bad.update(r[0] for r in keys.get(key, ()))
            for known in owners.values():
                if len(known) > 1:
                    for key in known:
                        bad.update(r[0] for r in keys.get(key, ()))
        # Optional LuCI-only count of physical associations, never UCG client
        # identities. Two identical BML2 port reads bracket the iwinfo rows;
        # role 0 is still a driver-confirmed SST_ASSOC entry on this exact AP.
        # Cross-VAP owner uncertainty is immaterial to anonymous link counts.
        if counts is not None:
            verified = {}
            for i, v in enumerate(vaps):
                p, ss = _port(v), v.get("sta_table")
                if p not in ports or p not in after or not isinstance(ss, list):
                    continue
                previous = before.get(p)
                if previous is None or previous[1] != after[p]:
                    if previous is not None or ss or after[p][3]:
                        continue
                observed = [s.get("mac") if isinstance(s, dict) else None for s in ss]
                if (all(_unicast(mac) and mac not in bssids for mac in observed)
                        and len(set(observed)) == len(ss) and set(observed) == set(after[p][3])):
                    verified[i] = (p[0], after[p][1], len(ss))
            # A reused address need not suppress two independently observed
            # physical counts in distinct bridge/PVID domains. Same-domain
            # overlap or an unverified port remains ambiguous on both sides.
            ambiguous = set()
            for indexes in raw.values():
                if len(indexes) > 1:
                    domains = {verified[j][1] for j in indexes if j in verified}
                    if (None in domains or len(domains) != len(indexes)
                            or any(vid is not None and (br, None) in domains for br, vid in domains)):
                        ambiguous.update(indexes)
            for i, (iface, _, n) in verified.items():
                if i not in ambiguous:
                    counts[iface] = n
        for idx in raw.values():
            if len(idx) != 1:
                bad.update(idx)
        for claims in tickets.values():
            if len({r[3] for r in claims}) != 1:
                bad.update(r[0] for r in claims)
        for key, group in keys.items():
            idx = {r[0] for r in group}
            observed = set(raw.get(key, ()))
            # A raw owner with no matching driver evidence is not an alias.
            if (observed != {r[0] for r in group if r[2] == key} or len(idx) != len(group)
                    or (len(group) > 1 and (any(r[4] != 2 or not r[5][2] or not r[5][3] for r in group)
                        or len({r[6] for r in group}) != 1
                        or len({r[5] for r in group}) != 1
                        or len({vaps[r[0]]["radio"] for r in group}) != len(group)))):
                bad.update(idx | observed)
        # Network groups affiliated station rows by mld_mac. Require the whole
        # driver group, with the same unique setup link in both snapshots.
        primary = {}
        if self.controller:
            bad.update(uncertain)
            for owner, group in keys.items():
                if group[0][4] != 2:
                    continue
                setup = _setup_link(group, vaps, before, after)
                if setup is not None:
                    primary[owner] = setup
                else:
                    bad.update(r[0] for r in group)
            # Withholding a VAP also withholds every MLD touching that VAP.
            # Do not let a valid row on a different band imply a complete list.
            pending = list(bad)
            while pending:
                for _, _, _, owner, role, _, _ in rows.get(pending.pop(), ()):
                    if role == 2 and owner in primary:
                        del primary[owner]
                        for item in keys[owner]:
                            if item[0] not in bad:
                                bad.add(item[0])
                                pending.append(item[0])
        ingress6 = {}
        observed6 = {}
        if has_v6 and not self.controller:
            observed6 = _observed_ipv6(keys, vaps, bad | uncertain, before, after, l3_domains,
                                       devices, learned, claims6, ingress6)
        hints = (_observed_hints(keys, vaps, bad | uncertain, before, after,
                                 l3_domains, devices, learned, ip_claims, cache, recent,
                                 station_view=display_v6 is not None, ingress6=ingress6,
                                 local_addresses=local_addresses,
                                 misplaced=self.misplaced if lan else None,
                                 trunk=trunk if local_addresses else None,
                                 forwarded=forwarded) if observe else {})
        confirmed, active = {}, {}
        if self.controller:
            for (owner, _), ip in hints.items():
                if owner not in primary:
                    continue
                selected = _mld_address(keys[owner], vaps, before, after, report.address_domains, ip,
                                        neighbors, cache, prior_sources, self.confirmed_sources)
                if selected is not None:
                    active[owner] = selected
                    confirmed[owner] = ip
            for owner, setup in primary.items():
                primary[owner] = _report_link(keys[owner], vaps, before, after, setup, active.get(owner))
        self.incomplete_vaps = {vaps[i].get("name") for i in bad | uncertain}
        # A reporting alias may decorate verified ordinary rows only. It
        # cannot make a partial census or an unproven bridge trustworthy.
        if self.controller:
            # No domain grants a WLAN ID. A local MLO-capable AP can
            # carry both ordinary clients and affiliated links. Require the
            # same binding and untagged bridge on both sides of the census.
            for i, v in enumerate(vaps):
                p = _port(v)
                if (not p or i in bad or i in uncertain or p not in before or p not in after
                        or p[:2] not in proof or sum(p[:2] in ports for ports in (lan, native, tagged)) != 1):
                    continue
                if p[:2] in tagged:
                    if not trunk or p[0] not in trunk.forwarding:
                        continue
                    domain, ports_verified = profile.network, self.tagged_ports
                elif p[:2] in lan:
                    domain, ports_verified = "lan", self.lan_ports
                else:
                    domain, ports_verified = "wan", self.native_ports
                bridge = profile.bridge if p[:2] in tagged else "br-" + domain
                binding = proof[p[:2]]
                network = static_networks.get(p[:2])
                if (binding[0] == "local" and before[p] == ((network, binding), after[p])
                        and after[p][1] == (bridge, None)
                        and getattr(report, "address_domains", {}).get(p[:2]) == (domain, bridge)
                        and ((network == domain and binding[1] and binding[2] == bridge)
                             or (not network and binding[2:4] == (bridge, domain)))):
                    ports_verified.add(p[:2])
            # Only whole groups can contribute. Keep native counters out of
            # LAN address, DHCP and application attribution.
            subnets, own = _local_subnets(local_addresses or ())
            for owner, group in keys.items():
                if self.tagged_ports and all(_port(vaps[i])[:2] in self.tagged_ports for i, *_ in group):
                    self.tagged_owners.add(owner)
                    # A local lease, old ARP entry or the previous LAN cannot
                    # establish this address. Select one owner row per MLD.
                    confirmed.pop(owner, None)
                    dev = profile.bridge
                    live = neighbors.pop((dev, owner, 4), ())
                    observed = {hints[owner, vaps[i]["name"]] for i, *_ in group
                                if (owner, vaps[i]["name"]) in hints}
                    if local_addresses and len(observed) == 1 and (not live or live == observed):
                        confirmed[owner] = next(iter(observed))
                    continue
                if self.native_ports and all(_port(vaps[i])[:2] in self.native_ports for i, *_ in group):
                    self.native_owners.add(owner)
                    continue
                if not all(i not in bad and _port(vaps[i])[:2] in self.lan_ports for i, *_ in group):
                    continue
                self.lan_owners.add(owner)
                live = neighbors.get(("br-lan", owner, 4), ())
                if len(group) == 1 and group[0][4] == 1 and live:
                    i, sta, link, *_ = group[0]
                    port = _port(vaps[i])
                    # A still-REACHABLE ARP entry can predate a DHCP move.
                    # Contradictory RX evidence can veto the old identity,
                    # but never makes an unverified new IP authoritative.
                    evidence = (getattr(records, "uplink", {}).get(link)
                                for records in (before[port][1][3], after[port][3]))
                    if any(sample and sample[0] not in live for sample in evidence):
                        neighbors.pop(("br-lan", owner, 4), None)
                        continue
                    moved = (lan_evidence or {}).get("moved", {}).get(owner)
                    if (moved and len(live) == 1 and moved[0] in live
                            and hints.get((owner, port[0])) == moved[0]
                            and not learned.get(("br-wan", owner))
                            and _cache_hint(moved, learned, ("br-lan", None), owner, port[0], sta.get("uptime"))):
                        lan_evidence.setdefault("leases", {})[owner] = moved[0]
                if (owner in self.misplaced or any(not _lan_ipv4(ip, subnets, own) for ip in live)
                        or (owner in confirmed and not _lan_ipv4(confirmed[owner], subnets, own))):
                    # A switch can leave the old address REACHABLE briefly.
                    # Do not leak it into a new association or a fingerprint.
                    neighbors.pop(("br-lan", owner, 4), None)
                    confirmed.pop(owner, None)
                    continue
                lease = (local_leases or {}).get(("br-lan", owner))
                if not lease or neighbors.get(("br-lan", owner, 4)) or owner in confirmed:
                    continue
                # A recent driver observation can substitute for an absent
                # ARP entry only with the same unique DHCP lease. The hints
                # already require both RX samples, bridge index and FDB.
                if any(hints.get((owner, vaps[i]["name"])) == lease[0] for i, *_ in group):
                    confirmed[owner] = lease[0]
                    if lease[2]:
                        hostnames.setdefault(("br-lan", owner, lease[0]), set()).add(lease[2])
                    continue
                # Never let a global lease override conflicting radio evidence.
                if any(link in getattr(records, "uplink", {}) for i, _, link, *_ in group
                       for records in (before[_port(vaps[i])][1][3], after[_port(vaps[i])][3])):
                    continue
                for i, sta, *_ in group:
                    ip = _cache_hint(lease[:2], learned, ("br-lan", None), owner,
                                     vaps[i]["name"], sta.get("uptime"))
                    if ip:
                        confirmed[owner] = ip
                        if lease[2]:
                            hostnames.setdefault(("br-lan", owner, ip), set()).add(lease[2])
                        break
            for i, v in enumerate(vaps):
                p = _port(v)
                if (i in bad or i in uncertain or p not in before or p not in after
                        or p[:2] not in proof or len(proof[p[:2]]) != 5
                        or before[p] != ((None, proof[p[:2]]), after[p])):
                    continue
                binding = proof[p[:2]]
                if (binding[0] == "local" and binding[2] and binding[3]
                        and report.address_domains.get(p[:2]) == (binding[3], binding[2])
                        and _l3_device(after[p][1], binding[2], vlan_cache)
                        and all(row[4] == 1 for row in rows.get(i, ()))):
                    self.local_ports.add(p[:2])
                    dev = binding[2]
                    if (not local_leases or p[:2] not in pins or p[:2] in self.lan_ports
                            or (profile and dev == profile.bridge)
                            or after[p][1] != (dev, None)):
                        continue
                    for _, sta, link, owner, *_ in rows.get(i, ()):
                        if neighbors.get((dev, owner, 4)):
                            continue
                        lease = local_leases.get((dev, owner))
                        if not lease:
                            continue
                        ip = _cache_hint(lease[:2], learned, after[p][1], owner, p[0], sta.get("uptime"))
                        if ip:
                            self.local_ipv4[p[0], link] = ip
                            if lease[2]:
                                self.local_hostnames[p[0], link, ip] = lease[2]
            if has_v6:
                observed6 = _observed_ipv6(keys, vaps, bad | uncertain, before, after, l3_domains,
                                           devices, learned, claims6, {}, self.local_ports | self.lan_ports,
                                           self.lan_owners, prior_ipv6, self.lan_ipv6, local_addresses)
            prefixes, local = set(), set()
            if self.lan_ports and lan_evidence is not None:
                prefixes, local = _lan_prefixes(local_addresses or ())
                self.lan_leases = lan_evidence.get("leases", {})
                # Only summary counts leave this census. Link-local addresses
                # are never candidates for the station table.
                self.lan_ipv6_status = dict(
                    address_snapshot=bool(local_addresses),
                    neighbor_snapshot="link_local" in lan_evidence,
                    global_64=sum(p[0] >> 5 == 1 for p in prefixes),
                    ula_64=sum(p[0] & 0xfe == 0xfc for p in prefixes),
                    link_local_clients=len(self.lan_owners & lan_evidence.get("link_local", set())),
                    ndp_candidates=sum(len(lan_ndp.get(m, ())) for m in self.lan_owners))
            if self.lan_owners:
                for owner in self.lan_owners:
                    # An NDP entry is useful even on firmware without BML8.
                    # Restrict it to this association's forwarding port and
                    # currently preferred LAN /64. Do not extend its lifetime.
                    accepted = dict.fromkeys(observed6.get(("br-lan", owner), ()), -1)
                    for addr, age in (lan_ndp or {}).get(owner, ()):
                        if claims6 and claims6.get(("br-lan", addr), set()) - {owner}:
                            continue
                        if any(_cache_hint((addr, age), learned, ("br-lan", None), owner,
                                           vaps[i]["name"], sta.get("uptime"))
                               for i, sta, *_ in keys[owner]):
                            accepted.setdefault(addr, age)
                    scoped = []
                    for addr in accepted.keys() - local:
                        packed = ipaddress.IPv6Address(addr).packed
                        if packed[:8] in prefixes and int.from_bytes(packed[8:], "big") > 1:
                            scoped.append((accepted[addr], addr))
                    # Bound the wire row in the presence of an address flood.
                    neighbors["br-lan", owner, 6] = {addr for _, addr in sorted(scoped)[:8]}
                    observed6.pop(("br-lan", owner), None)
        configured = {h["mac"]: h["custom"]["product_model"]
                      for h in report.get("fingerprints", {}).get("hosts", ())
                      if h.get("custom", {}).get("product_model")}
        models, manual, clients = defaultdict(set), defaultdict(set), defaultdict(set)
        for i, v in enumerate(vaps):
            if i in bad:
                partial.add(v["radio"])
                v.pop("sta_table", None)
                v.pop("num_sta", None)
                continue
            if i in uncertain:
                partial.add(v["radio"])
                v.pop("num_sta", None)
                valid = [r[1] for r in rows.get(i, ())]
                if valid:
                    v["sta_table"] = valid
                else:
                    v.pop("sta_table", None)
            for _, s, link, key, role, group, _ in rows.get(i, ()):
                records = after[_port(v)][3]
                metrics = getattr(records, "metrics", {}).get(link)
                if metrics is not None:
                    for field in _COUNTERS:
                        s.pop(field, None)
                    s.update(metrics)
                    for direction in ("rx", "tx"):
                        packets, octets = direction + "_packets", direction + "_bytes"
                        if s.get(octets) and s.get(packets) == 0:
                            s.pop(packets)
                        elif s.get(packets) and s.get(octets) == 0:
                            s.pop(octets)
                if self.controller:
                    _controller_retries(s, link, before[_port(v)][1][3], records)
                clients[v["radio"]].add(key)
                if link in configured:
                    manual[key].add(configured[link])
                if role == 2:
                    self.mld_links.add((v["name"], link))
                    # A zero WEXT word on an MLO affiliate can coexist
                    # with shared packet counters. It cannot establish CCK.
                    for field in ("rx_rate", "tx_rate"):
                        if s.get(field) == 1000:
                            s.pop(field)
                            s.pop("nss", None)
                    if self.controller:
                        s.update(is_mlo=True, mld_mac=key)
                    else:
                        s["mac"] = key
                    s.update(essid=v["essid"], bssid=v["bssid"])
                # Scope ordinary hosts independently of cross-link MLD identity.
                # No raw global hint may escape when an AP has no L3 proof.
                for field in ("ip", "ipv6", "ipv6_addresses", "hostname", "ip_hint", "uplink_ip"):
                    s.pop(field, None)
                s.pop("device_name", None)  # Manual overrides are restored separately.
                dev = l3_domains.get(_port(v))
                if not dev:
                    continue
                if (self.controller and profile and dev == profile.bridge and _port(v)[:2] in tagged
                        and key not in self.tagged_owners):
                    continue
                ips = neighbors.get((dev, key, 4), ())
                v6 = neighbors.get((dev, key, 6), ())
                proof = getattr(report, "model_addresses", {}).get((v["name"], link))
                if proof and (role != 2 or link == key) and proof[2] == dev:
                    try:
                        src = str(ipaddress.ip_address(proof[1]))
                    except ValueError:
                        src = None
                    if src in ips or src in v6:
                        s["device_name"] = proof[0]
                if role != 2 or not self.controller or link == key or (key not in raw and i == primary[key]):
                    if len(ips) == 1:
                        s["ip"] = next(iter(ips))
                    elif not ips and key in confirmed:
                        s["ip"] = confirmed[key]
                    elif not self.controller and not ips and (key, v["name"]) in hints:
                        s["uplink_ip"] = hints[key, v["name"]]
                    elif not self.controller and not ips:
                        hint = _cache_hint(cache.get((dev, key)), learned, group[2], key, v["name"], s.get("uptime"))
                        if hint:
                            s["ip_hint"] = hint
                    if "ip" in s:
                        scoped_names = hostnames.get((dev, key, s["ip"]), ())
                        if len(scoped_names) == 1:
                            s["hostname"] = next(iter(scoped_names))
                    candidates = display_v6.get((dev, key)) if display_v6 and role == 2 else None
                    if candidates and _setup_link(keys[key], vaps, before, after) is not None:
                        # Aging NDP is display-only and requires a complete
                        # stable MLD plus a current forwarding entry on this VLAN.
                        v6 = set(v6)
                        for candidate in candidates:
                            addr = _cache_hint(candidate, learned, group[2], key, v["name"], s.get("uptime"))
                            if addr:
                                v6.add(addr)
                    if (dev, key) in observed6:
                        v6 = set(v6) | observed6[dev, key]
                    if v6:
                        s["ipv6"] = sorted(v6)
                if s.get("device_name"):
                    models[key].add(s["device_name"])
                if self.controller and "ipv6" in s:
                    s["ipv6_addresses"] = s.pop("ipv6")
        # Network sums these fields across all affiliated rows. Withhold an
        # incomplete counter from the wire so a partial sum cannot look exact.
        for key in primary:
            group = keys[key]
            # A sampled idle affiliate contributes zero. Do not manufacture
            # a percentage for an entirely idle MLD.
            if not any(s.get("tx_retries") or s.get("wifi_tx_attempts") for _, s, *_ in group):
                for _, s, *_ in group:
                    s.pop("tx_retries", None)
                    s.pop("wifi_tx_attempts", None)
            for field in (*_COUNTERS, "wifi_tx_attempts"):
                if any(field not in station for _, station, *_ in group):
                    for _, station, *_ in group:
                        station.pop(field, None)
        if counts is not None:
            # Keep only the driver-verified physical links per VAP. These
            # counts do not identify or merge clients and remain valid when
            # an ambiguous identity forces the station rows to be omitted.
            for v in vaps:
                if v.get("name") in counts:
                    v["num_sta"] = counts[v["name"]]
        for t in ("radio_table", "radio_table_stats"):
            for r in report.get(t, ()):
                if r["radio"] in partial:
                    r.pop("num_sta", None)
                elif "num_sta" in r:
                    r["num_sta"] = len(clients[r["radio"]])
        if partial:
            report.pop("num_sta", None)
        elif "num_sta" in report:
            report["num_sta"] = len(set().union(*clients.values()))
        fingerprints = {}
        for key, group in keys.items():
            mlo = group[0][4] == 2
            ssid, _, domain, network = group[0][5]
            # Persist by verified owner and network, never by rotating affiliates.
            section = ("mld_" + _digest((key, ssid, domain, network)) if mlo
                       else "client_" + key.replace(":", ""))
            override = getattr(report, "mld_models", {}).get(section) if mlo else None
            if override is not None:
                # An explicit discovery choice masks old per-link settings.
                manual[key] = {override} if override else set()
            if not self.controller and all(r[0] not in bad and r[0] not in uncertain for r in group):
                setup = _setup_link(group, vaps, before, after) if mlo else group[0][0]
                if setup is not None:
                    # Reject an edit after reassociation, role or membership changes.
                    stamps = []
                    for i, _, link, *_ in group:
                        p = _port(vaps[i])
                        idx, _, cookie, records = after[p]
                        stamps.append((p, link, idx, cookie, records[link], i == setup, configured.get(link)))
                    revision = _digest((section, group[0][5], sorted(stamps), override))
                    previous = next(iter(manual[key])) if len(manual[key]) == 1 else ""
                    self.model_edits[key] = (section, revision, previous, len(manual[key]) > 1)
            names = manual[key] or models[key]
            name = next(iter(names)) if len(names) == 1 else None
            for i, station, link, *_ in group:
                if i in bad:
                    continue
                if (name and self.controller and not manual[key] and not mlo
                        and (vaps[i]["name"], vaps[i]["bssid"]) in self.local_ports):
                    self.local_models[vaps[i]["name"], link] = name
                if name and (manual[key] or not self.controller):
                    station["device_name"] = name
                    if not self.controller:
                        station["model_source"] = "manual" if manual[key] else "mdns"
                else:
                    station.pop("device_name", None)
                    station.pop("model_source", None)
                if name and manual[key]:
                    # Network looks up fingerprints by the affiliated MAC
                    # before it groups links into a single client.
                    fingerprints[link if self.controller else key] = name
        if fingerprints:
            report.setdefault("fingerprints", {"version": {"custom": "be14-1"}})["hosts"] = [
                {"mac": addr, "custom": {"device_name": name, "product_model": name}}
                for addr, name in sorted(fingerprints.items())]
        else:
            report.pop("fingerprints", None)
        return report
