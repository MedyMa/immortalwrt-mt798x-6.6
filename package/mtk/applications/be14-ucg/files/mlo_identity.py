"""Apply live per-BSS peer MLD identities to an outgoing UCG inform only."""
from collections import defaultdict
from pathlib import Path
import fcntl
import json
import re
import socket
import struct
import subprocess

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
        for row in rows if isinstance(rows, list) else ():
            if not isinstance(row, dict):
                continue
            iface, vlans = row.get("ifname"), row.get("vlans")
            if iface not in filtered or not isinstance(vlans, list) or len(vlans) != 1:
                continue
            v = vlans[0]
            if not isinstance(v, dict):
                continue
            vid = v.get("vlan")
            if type(vid) is int and 1 <= vid <= 4094 and v.get("vlanEnd", vid) == vid and "PVID" in (v.get("flags") or []):
                scope[iface] = (filtered[iface], vid)
    return scope


def normalize(report, query=live_links, scopes=network_scope):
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
