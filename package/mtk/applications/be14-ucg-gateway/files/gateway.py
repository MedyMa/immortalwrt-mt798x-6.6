#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Restricted UCG policy return for an existing PassWall TPROXY gateway."""

import base64
import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
import re
import signal
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEV = "r4ucgwg"
TABLE = "be14_ucg_gw"
TAG = "be14-ucg-gw-"
HOOK = ("passwall", "mangle_prerouting")
INPUT = ("fw4", "input")
FORWARD = ("fw4", "forward")
POLICY = ("passwall", "PSW_MANGLE")
POLICY6 = ("passwall", "PSW_MANGLE_V6")
OWNED = (INPUT, HOOK, FORWARD, POLICY, POLICY6)
DIRECT = "0x42453134"
NONPUBLIC = (
    "0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, "
    "172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, "
    "198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4"
)
MARK = "0x50005731"
WG = "10.222.254.1"
PEER = "10.222.254.2"
WG6 = "fd42:be14:222::1"
PEER6 = "fd42:be14:222::2"
DNS6 = "2400:3200::1"
PORT = 51821
UPLINK = "br-wan"
LOCAL = "192.168.1.6"
ROUTER = "192.168.1.1"
DNS = "192.168.2.1"
LABELS = {
    INPUT: ("handshake", "proxy", "dns", "probe", "proxy6", "dns6", "probe6"),
    HOOK: ("resolver", "resolver6"),
    POLICY6: ("direct6",),
    POLICY: ("direct",),
    FORWARD: ("out", "back", "out6", "back6"),
}
CONFIG = Path("/etc/be14-gateway")
RECHECK = Path("/var/run/be14-ucg-gateway.recheck")
LAST_ENDPOINT = Path("/var/run/be14-ucg-gateway.endpoint")


def run(*args, data=None, optional=False):
    result = subprocess.run(
        args, input=data, text=True, capture_output=True, check=False, timeout=10
    )
    if result.returncode and not optional:
        raise RuntimeError(args[0] + " failed: " + result.stderr[:240].strip())
    return result.stdout.strip() if not result.returncode else ""


def ip(*args):
    return run("ip", *args)


def nft(script):
    run("nft", "-f", "-", data=script + "\n")


def read_key(path, private=False):
    st = path.lstat()
    if (
        not stat.S_ISREG(st.st_mode)
        or st.st_uid
        or st.st_mode & (0o077 if private else 0o022)
        or st.st_size > 46
    ):
        raise ValueError("check key file ownership and permissions")
    key = path.read_text().strip()
    raw = base64.b64decode(key, validate=True)
    if len(raw) != 32 or not any(raw) or base64.b64encode(raw).decode() != key:
        raise ValueError("invalid WireGuard key")
    return key


def targets(text):
    values = [ipaddress.IPv4Address(s) for s in text.split()]
    if not 1 <= len(values) <= 32 or any(not a.is_global or a.is_multicast for a in values):
        raise ValueError("supply 1 to 32 exact public IPv4 destinations")
    return ", ".join(str(a) for a in sorted(set(values)))


def preflight():
    if ip("-4", "route", "show", "default").split()[:5] != [
        "default",
        "via",
        ROUTER,
        "dev",
        UPLINK,
    ]:
        raise RuntimeError("unexpected default gateway")
    for name, addr in [(UPLINK, LOCAL), ("br-lan", DNS)]:
        if not any(
            row["local"] == addr and row["prefixlen"] == 24
            for row in json.loads(ip("-j", "-4", "addr", "show", "dev", name))[0].get(
                "addr_info", []
            )
        ):
            raise RuntimeError("unexpected interface address: " + name)
    if not ip("-4", "route", "get", ROUTER).startswith(ROUTER + " dev " + UPLINK + " "):
        raise RuntimeError("unexpected gateway path")
    psw = run("nft", "-s", "list", "chain", "inet", *POLICY)
    hook = run("nft", "-s", "list", "chain", "inet", *HOOK)
    for proto in ("tcp", "udp"):
        listeners = {
            int(line.split()[1].split(":")[1], 16)
            for family in (proto, proto + "6")
            for line in proc_sockets(family)
            if line.split()[3] == ("0A" if proto == "tcp" else "07")
        }
        if not re.search(
            r"^\s*ip protocol " + proto + r" (?:counter )?jump PSW_MANGLE(?: comment .*)?$",
            hook,
            re.MULTILINE,
        ):
            raise RuntimeError("missing exact IPv4 PassWall prerouting jump")
        ports = re.findall(
            r"^\s*ip protocol "
            + proto
            + r" (?:counter )?meta mark (?:set )?"
            + MARK
            + r" tproxy ip to :(\d+)(?: accept)?(?: comment .*)?$",
            psw,
            re.MULTILINE,
        )
        if len(ports) != 1 or int(ports[0]) not in listeners:
            raise RuntimeError("PassWall IPv4 TPROXY not ready: " + proto)
    if not re.search("fwmark " + MARK + r"\s+lookup 999\b", ip("-4", "rule")) or not re.search(
        r"local (default|0.0.0.0/0) dev lo", ip("-4", "route", "show", "table", "999")
    ):
        raise RuntimeError("PassWall policy routing unavailable")
    if (
        run("uci", "-q", "get", "passwall.@global[0].enabled") != "1"
        or run("uci", "-q", "get", "passwall.@global[0].acl_enable") != "0"
    ):
        raise RuntimeError("require enabled PassWall with a shared policy and per-device ACL off")


def check_v6():
    """Validate the live IPv6 path. Never substitute IPv4 rules for an IPv6 policy."""
    rules6 = ip("-6", "rule")
    if DIRECT in rules6:
        raise RuntimeError("IPv6 direct mark already in use")
    if not re.search(r"fwmark " + MARK + r"\s+lookup 999\b", rules6) or not re.search(
        r"local (default|::/0) dev lo", ip("-6", "route", "show", "table", "999")
    ):
        raise RuntimeError("missing PassWall IPv6 policy route")
    hook = run("nft", "-s", "list", "chain", "inet", *HOOK)
    if not re.search(
        r"^\s*meta nfproto (?:ipv6|\{\s*ipv6\s*\}) (?:counter )?jump PSW_MANGLE_V6(?: comment .*)?$",
        hook,
        re.MULTILINE,
    ):
        raise RuntimeError("missing PassWall IPv6 prerouting jump")
    psw = run("nft", "-s", "list", "chain", "inet", *POLICY6)
    for proto in ("tcp", "udp"):
        ports = re.findall(
            r"^\s*meta l4proto "
            + proto
            + r" (?:counter )?meta mark (?:set )?"
            + MARK
            + r" tproxy ip6 to :(\d+)(?: accept)?(?: comment .*)?$",
            psw,
            re.MULTILINE,
        )
        listeners = {
            int(line.split()[1].split(":")[1], 16)
            for line in proc_sockets(proto + "6")
            if line.split()[3] == ("0A" if proto == "tcp" else "07")
        }
        if len(ports) != 1 or int(ports[0]) not in listeners:
            raise RuntimeError("PassWall IPv6 TPROXY not ready: " + proto)
    # This is a local kernel route lookup. Require the normal R4 uplink, not the tunnel.
    routes = json.loads(ip("-j", "-6", "route", "get", DNS6))
    if not routes:
        raise RuntimeError("IPv6 uplink unavailable")
    route = routes[0]
    source = ipaddress.IPv6Address(route.get("prefsrc", "::"))
    if route.get("dev") != UPLINK or source not in ipaddress.IPv6Network("2000::/3"):
        raise RuntimeError("IPv6 uplink unavailable")
    return str(source)


def check_v6_subnet():
    net = ipaddress.IPv6Network(WG6 + "/126", strict=False)
    for route in json.loads(ip("-j", "-6", "route", "show", "table", "all")):
        prefix = route.get("dst", "default")
        if prefix not in ("default", "::/0") and ipaddress.IPv6Network(
            prefix, strict=False
        ).overlaps(net):
            raise RuntimeError("IPv6 tunnel subnet already in use")


def rules_v6(source):
    # Use a separate guard chain. No broad forward permission, even for established flows.
    source = str(ipaddress.IPv6Address(source))
    traffic = "meta l4proto { tcp, udp } th dport != 53"
    outbound = f'iifname "{DEV}" oifname "{UPLINK}" ip6 saddr {PEER6} ct direction original ct status != dnat meta mark {DIRECT} {traffic}'
    inbound = f'iifname "{UPLINK}" oifname "{DEV}" ip6 daddr {PEER6} ct direction reply ct state established,related ct status snat'
    allow = exceptions(run("nft", "-s", "-a", "list", "chain", "inet", *POLICY6), ipv6=True)
    decisions = "\n".join(
        f'insert rule inet passwall PSW_MANGLE_V6 position {handle} iifname "{DEV}" ip6 saddr {PEER6} meta mark 0 {condition} counter meta mark set {DIRECT} return comment "{TAG}direct6"'
        for condition, handle in allow
    )
    return f"""add chain inet {TABLE} clients6
insert rule inet {TABLE} guard iifname "{DEV}" meta nfproto ipv6 goto clients6
add rule inet {TABLE} clients6 ip6 saddr != {PEER6} counter drop
add rule inet {TABLE} clients6 ip6 daddr {WG6} icmpv6 type echo-request limit rate 5/second counter accept
add rule inet {TABLE} clients6 ip6 daddr {DNS6} meta l4proto {{ udp, tcp }} th dport 53 counter accept
add rule inet {TABLE} clients6 ip6 daddr != 2000::/3 counter drop
add rule inet {TABLE} clients6 ip6 daddr {{ 2001:db8::/32, 2002::/16, 3fff::/20 }} counter drop
add rule inet {TABLE} clients6 fib daddr type local counter drop
add rule inet {TABLE} clients6 fib daddr oifname != "{UPLINK}" counter drop
add rule inet {TABLE} clients6 {traffic} counter accept
add rule inet {TABLE} clients6 counter drop
add rule inet {TABLE} dns iifname "{DEV}" ip6 saddr {PEER6} ip6 daddr {DNS6} meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip6 to [{WG6}]:53
insert rule inet {TABLE} forward {outbound} counter accept
insert rule inet {TABLE} forward {inbound} counter accept
add rule inet {TABLE} post iifname "{DEV}" oifname "{UPLINK}" ip6 saddr {PEER6} meta mark {DIRECT} counter snat ip6 to {source}
add rule inet {TABLE} reply oifname "{DEV}" ip6 daddr {PEER6} counter
add rule inet {TABLE} reply oifname "{DEV}" ip6 daddr {PEER6} ct direction reply ct state established ct status != dnat meta l4proto {{ tcp, udp }} th sport != 53 counter comment "{TAG}response6"
{decisions}
insert rule inet passwall mangle_prerouting iifname "{DEV}" ip6 saddr {PEER6} ip6 daddr {{ {DNS6}, {WG6} }} meta l4proto {{ tcp, udp }} th dport 53 counter return comment "{TAG}resolver6"
insert rule inet fw4 input iifname "{DEV}" ip6 saddr {PEER6} {traffic} meta mark {MARK} counter accept comment "{TAG}proxy6"
insert rule inet fw4 input iifname "{DEV}" ip6 saddr {PEER6} ip6 daddr {WG6} ct status dnat meta l4proto {{ tcp, udp }} th dport 53 counter accept comment "{TAG}dns6"
insert rule inet fw4 input iifname "{DEV}" ip6 saddr {PEER6} ip6 daddr {WG6} icmpv6 type echo-request counter accept comment "{TAG}probe6"
insert rule inet fw4 forward {outbound} counter accept comment "{TAG}out6"
insert rule inet fw4 forward {inbound} counter accept comment "{TAG}back6" """


def exceptions(text, ipv6=False):
    # Only mirror explicit bypass sets. A missing jump or an emptied chain
    # must never turn a proxy decision into an unrestricted WAN route.
    chosen = []
    family = r"(?:meta l4proto (?:tcp|udp) )?" if ipv6 else r"(?:ip protocol (?:tcp|udp) )?"
    sets = r"ip6 daddr @psw_(?:white|chn)6" if ipv6 else r"ip daddr @psw_(?:white|chn)"
    pattern = (
        r"\s*("
        + family
        + r"(?:(?:tcp|udp) dport [0-9]{1,5} )?"
        + sets
        + r'(?:_static)?(?: meta mark != 0x50005731)?) (?:counter )?return(?: comment "[^"]*")?\s+# handle (\d+)'
    )
    for row in text.splitlines():
        match = re.fullmatch(pattern, row)
        if match:
            chosen.append(match.groups())
    if not 1 <= len(chosen) <= 16:
        raise RuntimeError("shared mode requires explicit PassWall direct sets")
    return chosen


def rules(destinations, shared=False, source6=None):
    if source6 and not shared:
        raise ValueError("IPv6 requires shared policy mode")
    # Skip TPROXY for tunnel DNS even if kernel NAT dispatch follows mangle.
    # The separate guard only permits one DNS destination and one peer.
    # Only shared mode permits a PassWall decision to use the native uplink.
    # Grant the mark only next to a known PassWall bypass decision.
    web = f"ip daddr {{ {destinations} }} meta l4proto {{ tcp, udp }} th dport 443"
    if shared:
        web = "meta nfproto ipv4 meta l4proto { tcp, udp } th dport != 53"
    direct = ""
    if shared:
        allow = exceptions(run("nft", "-s", "-a", "list", "chain", "inet", *POLICY))
        direct = "\n".join(
            f'insert rule inet passwall PSW_MANGLE position {handle} iifname "{DEV}" ip saddr {PEER} meta mark 0 {condition} counter meta mark set {DIRECT} return comment "{TAG}direct"'
            for condition, handle in allow
        )
        direct += f"""
add rule inet {TABLE} forward iifname "{DEV}" ip daddr {{ {NONPUBLIC} }} counter drop
add rule inet {TABLE} forward iifname "{DEV}" oifname "{UPLINK}" ip saddr {PEER} ct direction original ct status != dnat meta mark {DIRECT} meta l4proto {{ tcp, udp }} th dport != 53 counter accept
add rule inet {TABLE} forward iifname "{UPLINK}" oifname "{DEV}" ip daddr {PEER} ct direction reply ct state established ct status snat counter accept
add chain inet {TABLE} post {{ type nat hook postrouting priority 90; policy accept; }}
add rule inet {TABLE} post iifname "{DEV}" oifname "{UPLINK}" ip saddr {PEER} meta mark {DIRECT} counter snat ip to {LOCAL}
insert rule inet fw4 forward iifname "{DEV}" oifname "{UPLINK}" ip saddr {PEER} ct direction original ct status != dnat meta mark {DIRECT} meta l4proto {{ tcp, udp }} th dport != 53 counter accept comment "{TAG}out"
insert rule inet fw4 forward iifname "{UPLINK}" oifname "{DEV}" ip daddr {PEER} ct direction reply ct state established ct status snat counter accept comment "{TAG}back" """
    return f"""create table inet {TABLE}
add chain inet {TABLE} guard {{ type filter hook prerouting priority -210; policy accept; }}
add chain inet {TABLE} listener {{ type filter hook input priority -10; policy accept; }}
add rule inet {TABLE} listener iifname "{UPLINK}" ip saddr {ROUTER} ip daddr {LOCAL} udp dport {PORT} accept
add rule inet {TABLE} listener udp dport {PORT} counter drop
add chain inet {TABLE} clients
add rule inet {TABLE} guard iifname "{DEV}" jump clients
add rule inet {TABLE} clients ip saddr != {PEER} counter drop
add rule inet {TABLE} clients ip daddr {WG} icmp type echo-request limit rate 5/second counter accept
add rule inet {TABLE} clients ip daddr 223.5.5.5 meta l4proto {{ udp, tcp }} th dport 53 counter accept
add rule inet {TABLE} clients ip daddr {{ {NONPUBLIC} }} counter drop
add rule inet {TABLE} clients fib daddr type local counter drop
add rule inet {TABLE} clients {web} counter accept
add rule inet {TABLE} clients counter drop
add chain inet {TABLE} dns {{ type nat hook prerouting priority -160; policy accept; }}
add rule inet {TABLE} dns iifname "{DEV}" ip saddr {PEER} ip daddr 223.5.5.5 meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip to {DNS}:53
add chain inet {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
{direct}
add rule inet {TABLE} forward iifname "{DEV}" counter drop
add rule inet {TABLE} forward oifname "{DEV}" counter drop
add chain inet {TABLE} reply {{ type filter hook output priority 0; policy accept; }}
add rule inet {TABLE} reply oifname "{DEV}" ip daddr {PEER} counter
add rule inet {TABLE} reply oifname "{DEV}" ip daddr {PEER} ct direction reply ct state established ct status != dnat meta l4proto {{ tcp, udp }} th sport != 53 counter comment "{TAG}response"
insert rule inet passwall mangle_prerouting iifname "{DEV}" ip saddr {PEER} ip daddr {{ 223.5.5.5, {DNS} }} meta l4proto {{ tcp, udp }} th dport 53 counter return comment "{TAG}resolver"
insert rule inet fw4 input iifname "{UPLINK}" ip saddr {ROUTER} ip daddr {LOCAL} udp dport {PORT} counter accept comment "{TAG}handshake"
insert rule inet fw4 input iifname "{DEV}" ip saddr {PEER} {web} meta mark {MARK} counter accept comment "{TAG}proxy"
insert rule inet fw4 input iifname "{DEV}" ip saddr {PEER} ip daddr {DNS} ct status dnat meta l4proto {{ tcp, udp }} th dport 53 counter accept comment "{TAG}dns"
insert rule inet fw4 input iifname "{DEV}" ip saddr {PEER} ip daddr {WG} icmp type echo-request counter accept comment "{TAG}probe" """ + (
        "\n" + rules_v6(source6) if source6 else ""
    )


def handles(chain=INPUT):
    out = run("nft", "-a", "list", "chain", "inet", *chain, optional=True)
    labels = LABELS[chain]
    return re.findall(
        'comment "' + TAG + "(" + "|".join(labels) + r')"\s+# handle (\d+)\s*$', out, re.MULTILINE
    )


def remove_rules():
    # A concurrent fw4 or PassWall reload can invalidate handles during the
    # scan. nft rejects the whole batch. Always rescan before retrying.
    for attempt in range(4):
        lines = [
            "delete rule inet " + " ".join(chain) + " handle " + h
            for chain in OWNED
            for _, h in handles(chain)
        ]
        if "table inet " + TABLE in run("nft", "list", "tables").splitlines():
            lines.append("delete table inet " + TABLE)
        if not lines:
            return
        try:
            nft("\n".join(lines))
            return
        except RuntimeError:
            if attempt == 3:
                raise
            time.sleep(0.1 * (attempt + 1))


def status():
    if DEV not in run("wg", "show", "interfaces").split():
        print("inactive")
        return
    for what in ("latest-handshakes", "transfer"):
        print(what, *run("wg", "show", DEV, what).split()[1:])
    chains = ["clients", "forward", "reply"]
    if setting("ipv6") == "1":
        chains.append("clients6")
    for chain in chains:
        # A managed IPv4 peer can stay online while IPv6 is waiting for a
        # usable uplink. Only that optional chain may be absent.
        optional = chain == "clients6" and setting("managed") == "1"
        rules = run("nft", "list", "chain", "inet", TABLE, chain, optional=optional)
        if optional and not rules:
            print(chain, "unavailable")
            continue
        print(
            chain,
            re.findall(
                r"counter packets (\d+) bytes (\d+)",
                rules,
            ),
        )
    for line in run("nft", "list", "chain", "inet", "fw4", "input").splitlines():
        if TAG in line:
            print(
                line.split(TAG)[-1].split('"')[0],
                *re.findall(r"counter packets (\d+) bytes (\d+)", line),
            )


def secure_folder(folder, repair=True):
    st = folder.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
        raise RuntimeError("unsafe configuration directory")
    # sysupgrade archives individual files. tar may recreate their parent as 0755.
    if repair and folder == CONFIG and st.st_mode & 0o077:
        folder.chmod(0o700)


def check(folder, force_shared=False, dual=None):
    secure_folder(folder)
    key = folder / "gw.key"
    server = run("wg", "pubkey", data=read_key(key, True) + chr(10))
    peer = read_key(folder / "peer")
    if peer == server:
        raise RuntimeError("server and peer must differ")
    mode = run("uci", "-q", "get", "be14_gateway.main.mode") if folder == CONFIG else "restricted"
    if mode not in ("restricted", "shared"):
        raise RuntimeError("invalid mode")
    shared = force_shared or mode == "shared"
    dest = ""
    if not shared:
        allow = folder / "targets"
        info = allow.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022 or info.st_size > 4096:
            raise ValueError("unsafe destination list")
        dest = targets(allow.read_text())
    if shared and DIRECT in ip("-4", "rule"):
        raise RuntimeError("direct mark conflicts with policy routing")
    preflight()
    if dual is None:
        configured = setting("ipv6") if folder == CONFIG else ""
        if configured not in ("", "0", "1"):
            raise RuntimeError("invalid IPv6 mode")
        dual = configured == "1"
    source6 = None
    if dual:
        if not shared:
            raise RuntimeError("IPv6 requires shared policy mode")
        check_v6_subnet()
        source6 = check_v6()
    if (
        DEV in [row["ifname"] for row in json.loads(ip("-j", "link", "show"))]
        or any(handles(c) for c in OWNED)
        or ("table inet " + TABLE in run("nft", "list", "tables").splitlines())
    ):
        raise RuntimeError("existing gateway objects; refusing to replace")
    net = ipaddress.ip_network(WG + "/30", strict=False)
    for row in json.loads(ip("-j", "-4", "route", "show", "table", "all")):
        prefix = row.get("dst", "default")
        if prefix not in ("default", "0.0.0.0/0") and ipaddress.ip_network(
            prefix, strict=False
        ).overlaps(net):
            raise RuntimeError("tunnel subnet already in use")
    if any(
        int(s.split()[1].split(":")[1], 16) == PORT
        for f in ("udp", "udp6")
        for s in proc_sockets(f)
    ):
        raise RuntimeError("port already in use")
    run("nft", "-c", "-f", "-", data=rules(dest, shared, source6) + chr(10))
    if (folder / "stop").exists():
        raise RuntimeError("stop marker is present")
    return key, peer, dest, shared, source6


def proc_sockets(name):
    path = Path("/proc/net", name)
    if name.endswith("6") and not path.exists():
        return []
    return path.read_text().splitlines()[1:]


def cleanup(index):
    current = Path("/sys/class/net", DEV, "ifindex")
    if current.exists() and int(current.read_text()) == index:
        ip("link", "del", DEV)


def fingerprint(shared, source6=None):
    # Ignore live counters. Compare the complete private table, not just its name.
    table = run("nft", "-s", "list", "table", "inet", TABLE)
    tagged = []
    for chain in OWNED:
        if chain == POLICY6 and not source6:
            continue
        tagged.extend(
            line.strip()
            for line in run("nft", "-s", "list", "chain", "inet", *chain).splitlines()
            if TAG in line
        )
    expected = ["handshake", "proxy", "dns", "probe", "resolver"]
    if shared:
        policy = run("nft", "-s", "-a", "list", "chain", "inet", *POLICY)
        expected.extend(["direct"] * len(exceptions(policy)) + ["out", "back"])
    if source6:
        policy6 = run("nft", "-s", "-a", "list", "chain", "inet", *POLICY6)
        expected.extend(
            ["direct6"] * len(exceptions(policy6, ipv6=True))
            + ["proxy6", "dns6", "probe6", "resolver6", "out6", "back6"]
        )
    if sorted(re.findall(TAG + r"([a-z0-9]+)", chr(10).join(tagged))) != sorted(expected):
        raise RuntimeError("firewall changed")
    baseline = [run("nft", "-s", "list", "chain", "inet", *c) for c in (HOOK, POLICY)]
    if source6:
        baseline.append(run("nft", "-s", "list", "chain", "inet", *POLICY6))
    return table, tagged, baseline


def managed_v6_source(installed=False):
    # Only the optional family can be deferred. Always validate IPv4,
    # the shared policy and the existing firewall independently.
    try:
        if not installed:
            check_v6_subnet()
        return check_v6()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return None


def peer_networks(ipv6):
    return PEER + "/32" + ("," + PEER6 + "/128" if ipv6 else "")


def enable_managed_v6(peer, source, initial):
    candidate = managed_v6_source(installed=bool(source))
    if not candidate:
        return source, initial, False
    if source and candidate != source:
        # The installed SNAT rule belongs to the old prefix. Rebuild via procd.
        raise RuntimeError("IPv6 uplink changed")
    if fingerprint(True, source) != initial:
        raise RuntimeError("firewall changed; stopping")
    if not source:
        try:
            extra = rules_v6(candidate)
            run("nft", "-c", "-f", "-", data=extra + chr(10))
        except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
            return source, initial, False
        # A failed live firewall update must still trigger normal cleanup.
        nft(extra)
        source = candidate
        initial = fingerprint(True, source)
    try:
        ip("-6", "address", "replace", WG6 + "/126", "dev", DEV, "nodad")
    except (RuntimeError, OSError, subprocess.SubprocessError):
        return source, initial, False
    if managed_v6_source(installed=True) != source:
        return source, initial, False
    run("wg", "set", DEV, "peer", peer, "allowed-ips", peer_networks(True))
    print("IPv6 return active", flush=True)
    return source, initial, True


def remember_endpoint(peer):
    # A firewall reload tears down the WireGuard device. Keep only the
    # authenticated UCG endpoint in RAM for the duration of a Wi-Fi trial.
    with contextlib.suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        owner, endpoint = run("wg", "show", DEV, "endpoints").split()
        host, port = endpoint.rsplit(":", 1)
        if owner != peer or host != ROUTER or not 0 < int(port) <= 65535:
            return
        state = pairing()
        if state.get("connected"):
            LAST_ENDPOINT.write_text(json.dumps([state["pair_id"], int(port), time.monotonic()]))


def restore_endpoint(peer):
    with contextlib.suppress(OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError):
        identity, port, saved = json.loads(LAST_ENDPOINT.read_text())
        LAST_ENDPOINT.unlink(missing_ok=True)
        server = run("wg", "show", DEV, "public-key")
        if (identity == hashlib.sha256((server + peer).encode()).hexdigest()
                and type(port) is int and 0 < port <= 65535 and 0 <= time.monotonic() - saved < 100):
            run("wg", "set", DEV, "peer", peer, "endpoint", f"{ROUTER}:{port}")


def serve(folder, ttl=0):
    # A managed dual-stack pairing can start with IPv4 alone. Add IPv6 to
    # the same peer only after its separate guard, TPROXY and SNAT are ready.
    managed = folder == CONFIG and setting("managed") == "1" and setting("mode") == "shared"
    managed_dual = managed and setting("ipv6") == "1"
    key, peer, dest, shared, source6 = check(folder, dual=False if managed_dual else None)
    if managed and not shared:
        raise RuntimeError("shared policy changed")
    stopping = False

    def finish(*_):
        nonlocal stopping
        stopping = True

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, finish)
    deadline = time.monotonic() + ttl if ttl else None
    with contextlib.ExitStack() as stack:
        ip("link", "add", DEV, "type", "wireguard")
        index = int(Path("/sys/class/net", DEV, "ifindex").read_text())
        try:
            nft(rules(dest, shared, source6))
        except Exception:
            cleanup(index)
            raise
        stack.callback(remove_rules)
        stack.callback(cleanup, index)
        initial = fingerprint(shared, source6)
        run(
            "wg",
            "set",
            DEV,
            "listen-port",
            str(PORT),
            "private-key",
            str(key),
            "peer",
            peer,
            "allowed-ips",
            peer_networks(source6),
            # Both families share the endpoint learned from the UCG. Keep an
            # idle pairing alive without counting it as a proxied connection.
            *(("persistent-keepalive", "25") if managed else ()),
        )
        if managed:
            restore_endpoint(peer)
            stack.callback(remember_endpoint, peer)
        ip("address", "add", WG + "/30", "dev", DEV)
        if source6:
            ip("-6", "address", "add", WG6 + "/126", "dev", DEV, "nodad")
        ip("link", "set", DEV, "mtu", "1420", "up")
        active6 = bool(source6)
        retry6 = 0
        print("active", DEV, "peer", PEER, "allowed", dest or "shared", flush=True)
        while not stopping and (not deadline or time.monotonic() < deadline):
            if managed and RECHECK.exists():
                RECHECK.unlink(missing_ok=True)
                managed_dual = setting("ipv6") == "1"
                retry6 = 0
            if managed_dual and not active6 and time.monotonic() >= retry6:
                retry6 = time.monotonic() + 15
                source6, initial, active6 = enable_managed_v6(peer, source6, initial)
            for _ in range(30):
                if stopping:
                    break
                time.sleep(0.1)
            if stopping or (folder / "stop").exists():
                break
            if int(Path("/sys/class/net", DEV, "ifindex").read_text()) != index:
                raise RuntimeError("interface replaced")
            preflight()
            if active6:
                current6 = managed_v6_source(installed=True) if managed_dual else check_v6()
                if not current6:
                    # Stop the IPv6 peer path, never open a direct forwarding
                    # exception. Preserve the interface and all IPv4 counters.
                    run("wg", "set", DEV, "peer", peer, "allowed-ips", peer_networks(False))
                    active6 = False
                    print("IPv6 return pending; IPv4 remains active", flush=True)
                elif current6 != source6:
                    raise RuntimeError("IPv6 uplink changed")
            if fingerprint(shared, source6) != initial:
                raise RuntimeError("firewall changed; stopping")
    print("stopped", flush=True)


INIT = "/etc/init.d/be14-gateway"


def install_key(path, write):
    # Do not leave an empty or partial pairing file on a failed write.
    # Link only a fully written key, without overwriting a restored one.
    with tempfile.TemporaryDirectory(dir=path.parent) as folder:
        staged = Path(folder) / path.name
        with staged.open("x") as out:
            os.fchmod(out.fileno(), 0o600)
            write(out)
            out.flush()
            os.fsync(out.fileno())
        read_key(staged, private=True)
        os.link(staged, path)


def server_key():
    CONFIG.mkdir(mode=0o700, exist_ok=True)
    secure_folder(CONFIG)
    key = CONFIG / "gw.key"
    if not key.exists():
        if setting("managed") == "1" or (CONFIG / "peer").exists():
            raise RuntimeError("restore the original server key or unpair first")
        install_key(key, lambda out: subprocess.run(["wg", "genkey"], stdout=out, check=True, timeout=5))
    return run("wg", "pubkey", data=read_key(key, True) + chr(10))


def setting(name):
    return run("uci", "-q", "get", "be14_gateway.main." + name, optional=True)


def pairing():
    paired = setting("managed") == "1"
    data = {
        "ipv6": paired and setting("ipv6") == "1",
        "paired": paired,
        "active": False,
        "connected": False,
    }
    if not paired:
        return data
    try:
        secure_folder(CONFIG, repair=False)
        private = read_key(CONFIG / "gw.key", True)
        peer = read_key(CONFIG / "peer")
    except (OSError, ValueError, RuntimeError):
        # Keep Disconnect available for an incomplete restore. Never generate keys here.
        return dict(data, incomplete=True)
    if DEV in run("wg", "show", "interfaces").split():
        server = run("wg", "show", DEV, "public-key")
        if server != run("wg", "pubkey", data=private + chr(10)):
            return dict(data, incomplete=True)
        hs = run("wg", "show", DEV, "latest-handshakes").split()
        if len(hs) != 2 or hs[0] != peer or not hs[1].isdecimal():
            return dict(data, incomplete=True)
        # A recent handshake can outlive an administratively down link.
        flags = int(Path("/sys/class/net", DEV, "flags").read_text(), 16)
        if flags & 1:
            stamp = int(hs[1])
            data["pair_id"] = hashlib.sha256((server + peer).encode()).hexdigest()
            data.update(active=True, connected=stamp > 0 and 0 <= time.time() - stamp < 180)
            if data["ipv6"]:
                # Optional telemetry must not discard a validated IPv4 handshake.
                data["ipv6_active"] = False
                with contextlib.suppress(OSError, RuntimeError, subprocess.SubprocessError):
                    allowed = run("wg", "show", DEV, "allowed-ips").replace(",", " ").split()
                    data["ipv6_active"] = allowed[:1] == [peer] and PEER6 + "/128" in allowed
    return data


def return_counters(ipv6):
    # Do not treat WireGuard keepalives, resolver requests, direct traffic or
    # traffic before the start of a test as proof of a working proxy.
    index = int(Path("/sys/class/net", DEV, "ifindex").read_text())
    rows = []
    for table, chain in [INPUT, (TABLE, "reply")]:
        rows.extend(run("nft", "list", "chain", "inet", table, chain).splitlines())
    result = {"index": index}
    for family, suffix in [("v4", ""), ("v6", "6")]:
        if suffix and not ipv6:
            continue
        for direction in ("proxy", "response"):
            ident = f'comment "{TAG}{direction}{suffix}"'
            found = [
                int(match[1])
                for line in rows
                if ident in line and (match := re.search(r"counter packets (\d+) bytes ", line))
            ]
            if len(found) != 1:
                if family == "v6":
                    # Publish an optional family only as a complete pair.
                    result.pop("v6_proxy", None)
                    break
                raise RuntimeError("missing proxy counters")
            result[family + "_" + direction] = found[0]
    if int(Path("/sys/class/net", DEV, "ifindex").read_text()) != index:
        raise RuntimeError("gateway changed during sample")
    return result


def resume_return(enable_dual=False):
    """Wake the managed return after a radio rejoin without replacing a live peer."""
    if (setting("enabled") != "1" or setting("mode") != "shared"
            or setting("backhaul") != "0" or (CONFIG / "stop").exists()
            or run("uci", "-q", "changes", "be14_gateway")):
        raise RuntimeError("managed return unavailable")
    state = pairing()
    if not state["paired"] or state.get("incomplete"):
        raise RuntimeError("missing managed pairing")
    if enable_dual:
        # Only upgrade the peer the user just confirmed. Leave all other
        # settings and the running IPv4 peer intact.
        expected = sys.stdin.read(65).strip()
        if not expected or state.get("pair_id") != expected:
            raise RuntimeError("pairing changed")
        if not state["ipv6"]:
            with tempfile.TemporaryDirectory() as delta:
                prefix = ("uci", "-q", "-t", delta)
                run(*prefix, "set", "be14_gateway.main.ipv6=1")
                run(*prefix, "commit", "be14_gateway")
            if setting("ipv6") != "1":
                raise RuntimeError("could not enable IPv6")
            state["ipv6"] = True
    if not state["active"] and DEV not in run("wg", "show", "interfaces").split():
        run(INIT, "start")
    if state["ipv6"] and not state.get("ipv6_active"):
        RECHECK.touch()


def verify_return():
    state = pairing()
    if not state["paired"] or not state["active"] or setting("mode") != "shared":
        return {"error": "inactive"}
    preflight()
    ipv6 = state.get("ipv6_active", state["ipv6"]) and managed_v6_source(installed=True) is not None
    # Bind a Wi-Fi trial to the same configured peer even if procd recreates
    # the interface during a firewall reload. Never export key material.
    return {"connected": state["connected"], "sample": return_counters(ipv6),
            "pair_id": state["pair_id"]}


def save_pair(enabled, dual=False):
    with tempfile.TemporaryDirectory() as delta:
        prefix = ("uci", "-t", delta)
        for name, value in (
            ("enabled", str(int(enabled))),
            ("managed", str(int(enabled))),
            ("ipv6", str(int(enabled and dual))),
            ("mode", "shared" if enabled else "restricted"),
        ):
            run(*prefix, "set", "be14_gateway.main." + name + "=" + value)
        run(*prefix, "commit", "be14_gateway")


def stop_gateway():
    # procd returns before the child releases its resources. Its flock
    # spans setup and cleanup, including the nft transaction.
    run(INIT, "stop")
    with Path("/var/run/be14-ucg-gateway.lock").open("a") as lock:
        for _ in range(50):
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                time.sleep(0.1)
        else:
            raise RuntimeError("still stopping")
        if (
            DEV in run("wg", "show", "interfaces").split()
            or any(handles(c) for c in OWNED)
            or ("table inet " + TABLE in run("nft", "list", "tables").splitlines())
        ):
            raise RuntimeError("waiting for resource cleanup")


def pair(action, value):
    if action == "pair-status":
        return pairing()
    if action == "server":
        return {
            "public": server_key(),
            "endpoint": LOCAL,
            "port": PORT,
            "address": PEER + "/32",
            "address6": PEER6 + "/128",
            "dns6": DNS6,
            "dns": "223.5.5.5",
        }
    if run("uci", "-q", "changes", "be14_gateway") or setting("backhaul") != "0":
        raise RuntimeError("another configuration is active")
    if CONFIG.exists() or CONFIG.is_symlink():
        secure_folder(CONFIG)
    peer = CONFIG / "peer"
    if action == "unpair":
        if setting("managed") != "1":
            raise RuntimeError("not a managed peer")
        stop_gateway()
        save_pair(False)
        peer.unlink(missing_ok=True)
        LAST_ENDPOINT.unlink(missing_ok=True)
        RECHECK.unlink(missing_ok=True)
        return {"saved": True}
    if (
        action not in ("pair", "pair-dual")
        or setting("enabled") != "0"
        or setting("mode") != "restricted"
        or setting("managed") == "1"
        or peer.exists()
        or not (CONFIG / "gw.key").exists()
        or not re.fullmatch(r"[a-zA-Z0-9+/]{43}=", value)
        or value == server_key()
    ):
        raise ValueError("expected new peer public key and unused gateway")
    # Do not persist a peer until it is accepted by the existing policy.
    install_key(peer, lambda out: out.write(value + "\n"))
    persisted = False
    try:
        dual = action == "pair-dual"
        # Persist the IPv6 preference even when the upstream is temporarily down.
        # The managed service validates that family before admitting its traffic.
        check(CONFIG, force_shared=True, dual=False)
        save_pair(True, dual)
        persisted = True
        run(INIT, "start")
        for _ in range(20):
            if pairing()["active"]:
                return {"saved": True}
            time.sleep(0.15)
        raise RuntimeError("service did not start")
    except Exception:
        if persisted:
            stop_gateway()
            save_pair(False)
        peer.unlink(missing_ok=True)
        raise


def main():
    os.umask(0o077)
    if sys.argv[1:] == ["status"]:
        status()
    elif sys.argv[1:] == ["verify-return"]:
        print(json.dumps(verify_return()))
    elif sys.argv[1:] in (["resume-return"], ["enable-dual"]):
        with Path("/var/run/be14-pair.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            resume_return(sys.argv[1] == "enable-dual")
    elif sys.argv[1:] == ["check"]:
        check(CONFIG)
        print("preflight OK")
    elif sys.argv[1:] == ["keygen"]:
        with Path("/var/run/be14-pair.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(server_key())
    elif len(sys.argv) == 2 and sys.argv[1] in (
        "pair-status",
        "server",
        "pair",
        "pair-dual",
        "unpair",
    ):
        with Path("/var/run/be14-pair.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            print(
                json.dumps(
                    pair(
                        sys.argv[1],
                        sys.stdin.read(81).strip() if sys.argv[1] in ("pair", "pair-dual") else "",
                    )
                )
            )
    elif sys.argv[1:] in (["serve"], ["pilot"]):
        with Path("/var/run/be14-ucg-gateway.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            serve(
                Path.cwd() if sys.argv[1] == "pilot" else CONFIG,
                2400 if sys.argv[1] == "pilot" else 0,
            )
    else:
        sys.exit("usage: be14-gateway keygen | check | serve | pilot | status")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("be14-gateway: " + str(exc))
