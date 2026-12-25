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
import select
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
from functools import lru_cache
from pathlib import Path

try:
    import resource
except ImportError:  # Minimal Python images may only offer clock ticks.
    resource = None

DEV = "r4ucgwg"
TABLE = "be14_ucg_gw"
TAG = "be14-ucg-gw-"
HOOK = ("passwall", "mangle_prerouting")
INPUT = ("fw4", "input")
FORWARD = ("fw4", "forward")
POLICY = ("passwall", "PSW_MANGLE")
POLICY6 = ("passwall", "PSW_MANGLE_V6")
RULE = ("passwall", "PSW_RULE")
DIVERT = ("passwall", "PSW_DIVERT")
OWNED = (INPUT, HOOK, FORWARD, POLICY, POLICY6)
DIRECT = "0x42453134"
WIFI_DNS6 = "0x42453644"
WIFI_OWNER = f'comment "{TAG}wifi-bridge6"'
MAIN_RADIOS = ("ra0", "rai0", "rax0")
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
TUNNEL_MTU = 1420
UPLINK = "br-wan"
LOCAL = "192.168.1.6"
ROUTER = "192.168.1.1"
DNS = "192.168.2.1"
LABELS = {
    INPUT: ("handshake", "proxy", "dns", "probe", "proxy6", "dns6", "probe6", "wifidns6"),
    HOOK: ("resolver", "resolver6", "wifiresolver6"),
    POLICY6: ("direct6", "deny6"),
    POLICY: ("direct", "deny"),
    FORWARD: ("out", "back", "out6", "back6"),
}
CONFIG = Path("/etc/be14-gateway")
RECHECK = Path("/var/run/be14-ucg-gateway.recheck")
LAST_ENDPOINT = Path("/var/run/be14-ucg-gateway.endpoint")
VERSION = "1.0-r24+source"
GUARD_STATS = Path("/var/run/be14-ucg-gateway.guard.json")
NFT_TABLES = tuple(name.encode("ascii") + b"\0" for name in (TABLE, INPUT[0], POLICY[0]))
REVALIDATE_ROUNDS = 20
_worker = None


def child_cpu():
    try:
        if resource is not None:
            usage = resource.getrusage(resource.RUSAGE_CHILDREN)
            return usage.ru_utime + usage.ru_stime
        times = os.times()
        return times.children_user + times.children_system
    except (OSError, ValueError, AttributeError):
        # Missing accounting must never prevent the command or mask its error.
        return None


def start_ticks(pid):
    # Field 22 follows the parenthesized process name, which can contain spaces.
    if not isinstance(pid, int) or pid <= 0:
        raise ValueError("invalid guard PID")
    return int(Path("/proc", str(pid), "stat").read_text().rsplit(")", 1)[1].split()[19])


class Guard:
    """Process-local counters and optional Linux probes, never a readiness cache."""

    def __init__(self):
        try:
            import be14_guard
            self.channels = be14_guard.Channels()
            self.kernel = be14_guard
        except (ImportError, AttributeError, OSError, SyntaxError):
            self.channels = None
            self.kernel = None
        self.rounds = 0
        self.wifi_dns = None
        self.wifi_status = "inactive"
        self.wifi_retry = 0
        self.retry = {}
        self.batch_firewall = True
        self.grouped = {}
        self.parsed = None
        self.validated = None
        self.passwall = None
        self.reset_window()

    def reset_window(self):
        self.since = self.rounds
        self.started = time.monotonic()
        try:
            self.cpu = time.process_time()
        except OSError:
            self.cpu = None
        self.calls = {}
        self.cost = {}
        self.probes = {}
        self.fallbacks = {}
        if self.channels is not None:
            # Reset the sequence only between rounds, with all sockets closed.
            self.channels.queries = self.channels.opened = 0
        self.nft_reused = 0
        self.nft_changed = 0
        self.nft_unstable = 0
        self.uci_reused = 0

    def probe(self, name, *args):
        # Back off the accelerator only. Each skipped or inconclusive probe
        # invokes the original live check during this very same round.
        if self.kernel and self.rounds >= self.retry.get(name, 0):
            self.probes[name] = self.probes.get(name, 0) + 1
            try:
                return getattr(self.kernel, name)(self.channels, *args)
            except (OSError, ValueError, KeyError, IndexError, AttributeError, TypeError, struct.error):
                self.retry[name] = self.rounds + 20
        return None

    def fallback(self, name):
        self.fallbacks[name] = self.fallbacks.get(name, 0) + 1

    def record(self, name, before, after):
        self.calls[name] = self.calls.get(name, 0) + 1
        if before is None or after is None or after < before:
            self.cost = None  # Don't publish an incomplete window as low CPU.
        elif self.cost is not None:
            self.cost[name] = self.cost.get(name, 0) + (after - before)

    def complete(self, active6):
        if self.channels is not None:
            self.channels.close()
        self.rounds += 1
        if self.rounds != 1 and self.rounds - self.since < 20:
            return
        # One small, atomic RAM snapshot per ~minute. Never log command
        # arguments, rules, addresses or keys. Telemetry cannot stop the VPN.
        temp = GUARD_STATS.with_suffix(".tmp")
        try:
            now = time.monotonic()
            cpu = time.process_time()
            duration = now - self.started
            worker = cpu - self.cpu if self.cpu is not None else None
            cores = os.cpu_count()
            data = dict(
                running=VERSION, pid=os.getpid(), start_ticks=start_ticks(os.getpid()),
                sampled=now, total_rounds=self.rounds, window_rounds=self.rounds - self.since,
                window_kind="startup" if self.rounds == 1 else "steady",
                window_s=round(duration, 3), cpu_count=cores,
                ipv6_active=active6, nft_batch=self.batch_firewall,
                wifi_dns6=self.wifi_status,
                nft_grouped=[name for name, keys in self.grouped.items() if keys],
                nft_reused=self.nft_reused, nft_full=self.rounds - self.since - self.nft_reused,
                nft_changed=self.nft_changed, nft_unstable=self.nft_unstable,
                uci_reused=self.uci_reused, uci_full=self.rounds - self.since - self.uci_reused,
                kernel_probes=self.kernel is not None, probes=self.probes, fallbacks=self.fallbacks,
                netlink_queries=self.channels.queries if self.channels else 0,
                netlink_sockets=self.channels.opened if self.channels else 0,
                worker_cpu_ms=round(worker * 1000) if worker is not None else None,
                child_clock="rusage" if resource is not None else "times",
                child_calls=self.calls, child_cpu_ms=None, gateway_cpu_pct=None,
            )
            if self.cost is not None:
                data["child_cpu_ms"] = {k: round(v * 1000) for k, v in self.cost.items()}
                if worker is not None and cores and duration > 0:
                    scale = 100 / (duration * cores)
                    data["gateway_cpu_pct"] = round((worker + sum(self.cost.values())) * scale, 3)
            temp.write_text(json.dumps(data))
            temp.replace(GUARD_STATS)
        except (OSError, ValueError, IndexError):
            pass
        self.reset_window()


def guard_stats():
    try:
        data = json.loads(GUARD_STATS.read_text())
        age = time.monotonic() - data["sampled"]
        if start_ticks(data["pid"]) == data["start_ticks"] and 0 <= age < 120:
            data["installed"] = VERSION
            data["age_s"] = round(age, 1)
            return data
    except (OSError, ValueError, KeyError, TypeError, IndexError):
        pass
    return {"installed": VERSION, "error": "no current worker sample"}


def invoke(args, data):
    # serve waits synchronously for each child. Account only completed child
    # CPU time, not elapsed time blocked on a command or a kernel dump.
    before = child_cpu() if _worker else None
    try:
        return subprocess.run(args, input=data, text=True, capture_output=True, timeout=10)
    finally:
        if _worker:
            _worker.record(args[0], before, child_cpu())


def run(*args, data=None, optional=False):
    result = invoke(args, data)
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


class LiveChecks:
    """One guard round. Always check live kernel state and policy inputs."""

    def __init__(self, guard=None, source6=None):
        self.guard = guard
        self.source6 = source6
        self.chains = {}
        self.ports = {}
        self.table = None
        self.revision = None
        self.reused = None

    def prepare_firewall(self, baseline, active6):
        # Only serve() can reuse listings. An ordinary preflight, install,
        # recovery, or verification always starts with fresh nft output.
        guard = self.guard
        stamp = guard.probe("firewall", NFT_TABLES) if shutil.which("nft") else None
        cached = guard.validated
        if stamp is None:
            guard.fallback("firewall")
        elif cached:
            original, stack, version, checked, chains = cached
            if stamp != version:
                guard.nft_changed += 1
            elif (original is baseline and stack == (self.source6, active6)
                  and guard.rounds - checked < REVALIDATE_ROUNDS):
                # The complete private table matched baseline[0] before
                # publication. Ports and all route lookups remain per-round.
                self.table = baseline[0]
                self.chains = chains.copy()
                self.reused = cached
                guard.nft_reused += 1
                return
        guard.validated = None
        self.revision = stamp
        if guard.batch_firewall and not self.read_firewall(self.source6):
            guard.batch_firewall = False
            print("nft batch unavailable; checking tables separately", flush=True)
        if not guard.batch_firewall:
            self.read_group(INPUT, FORWARD)
            self.read_group(HOOK, POLICY, RULE, DIVERT, *((POLICY6,) if self.source6 else ()))

    def verify_firewall(self, shared, baseline, active6):
        # Don't split every rule into lines again when the live generation
        # matched and preflight used exactly the previously verified inputs.
        # Never renew the full-read deadline on this path.
        if self.reused is not None:
            original, stack, _, _, chains = self.reused
            if (original is baseline and stack == (self.source6, active6)
                    and self.table == baseline[0] and self.chains == chains):
                return
        fingerprint(shared, self.source6, self, previous=baseline)
        # Publish only a fully verified listing bracketed by identical
        # kernel observations. A racing update invalidates reuse, not the
        # mandatory nft checks. Keep at most one bounded snapshot in RAM.
        if self.revision is None or sum(map(len, self.chains.values())) > 128 * 1024:
            return
        guard = self.guard
        if self.revision == guard.probe("firewall", NFT_TABLES):
            guard.validated = (baseline, (self.source6, active6), self.revision,
                               guard.rounds, self.chains.copy())
        else:
            guard.nft_unstable += 1

    def read_firewall(self, source6):
        # Only batch read-only queries in the steady-state guard. Keep the
        # private table and each chain separate for the original fingerprint.
        # Some nft builds reject mixed table/chain listings with ENOENT even
        # when the individual reads succeed. Only the batch is optional:
        # discard partial output and let preflight/fingerprint read each
        # required object again in this round. Those reads must still succeed.
        keys = [key for key in OWNED if key != POLICY6 or source6]
        # Read-only dependencies. Never include these in gateway cleanup.
        keys.extend((RULE, DIVERT))
        commands = ["list table inet " + TABLE]
        commands.extend(f"list chain inet {table} {chain}" for table, chain in keys)
        self.table = None
        self.chains.clear()
        try:
            text = run("nft", "-s", "-f", "-", data="\n".join(commands) + "\n", optional=True)
        except subprocess.TimeoutExpired:
            return False
        # Read the entire live listing every round. Reuse the split only on
        # exact equality, including all rules and their order, never by TTL.
        cached = self.guard.parsed if self.guard else None
        if cached and cached[0] == keys and cached[1] == text:
            self.table, self.chains = cached[2], cached[3].copy()
            return True
        if self.guard:
            self.guard.parsed = None
        blocks = text.split("\ntable inet ")
        if not text.startswith("table inet ") or len(blocks) != len(commands):
            return False
        table = blocks[0].strip()
        if not table.startswith("table inet " + TABLE + " {\n") or not table.endswith("\n}"):
            return False
        chains = self.chain_blocks(keys, blocks[1:])
        if chains is None:
            return False
        self.table = table
        self.chains = chains
        if self.guard and len(text) <= 65536:
            self.guard.parsed = keys, text, table, chains.copy()
        return True

    @staticmethod
    def chain_blocks(keys, blocks):
        if len(keys) != len(blocks):
            return None
        chains = {}
        for key, block in zip(keys, blocks):
            block = "table inet " + block.strip()
            if (
                not block.startswith("table inet " + key[0] + " {\n")
                or not block.endswith("\n}")
                or re.findall(r"^[ \t]+chain (\S+) \{", block, re.M) != [key[1]]
            ):
                return None
            chains[key] = block
        return chains

    def read_group(self, *keys):
        # Some nft builds reject mixed-table requests. Ask for named chains
        # of one table only, never dump the large PassWall address sets.
        # Compare the first grouped result to individual reads for each
        # layout. Store capability only, never reuse a prior round's rules.
        table = keys[0][0]
        previous = self.guard.grouped.get(table)
        if previous is False:
            return
        commands = "; ".join(f"list chain inet {name} {chain}" for name, chain in keys)
        try:
            text = run("nft", "-s", commands, optional=True)
        except subprocess.TimeoutExpired:
            text = ""
        parts = text.split("\ntable inet ")
        parts[0] = parts[0].removeprefix("table inet ")
        chains = self.chain_blocks(keys, parts) if text.startswith("table inet ") else None
        if chains is None:
            self.guard.grouped[table] = False
            return
        if previous != keys:
            individual = {key: self.chain(key) for key in keys}
            self.guard.grouped[table] = keys if individual == chains else False
            return
        self.chains.update(chains)

    def chain(self, key):
        if key not in self.chains:
            self.chains[key] = run("nft", "-s", "list", "chain", "inet", *key)
        return self.chains[key]

    def listening(self, port, *families):
        # A positive socket match is sufficient. Before reporting a missing
        # listener confirm a negative or unavailable dump via the r12 path.
        # Try both families first for IPv4 served by a dual-stack socket.
        if self.guard:
            for family in families:
                key = family, port
                if key not in self.ports and self.guard.probe("listening", family, port):
                    self.ports[key] = True
                if self.ports.get(key):
                    return True
        return any(self.proc_listening(family, port) for family in families)

    def proc_listening(self, family, port):
        # Stop at the requested listener instead of walking all established
        # connections. IPv4 and IPv6 may use different ports on tcp6/udp6.
        key = family, port
        if key not in self.ports:
            if self.guard:
                self.guard.fallback("listening")
            state = "0A" if family.startswith("tcp") else "07"
            with contextlib.closing(proc_sockets(family)) as rows:
                for line in rows:
                    fields = line.split(None, 4)
                    if fields[3] == state and int(fields[1].split(":")[1], 16) == port:
                        self.ports[key] = True
                        break
                else:
                    self.ports[key] = False
        return self.ports[key]


def check_policy_route(family):
    # ip-full uses a single netlink socket per batch. Rule lines start with
    # a priority, routes with a type. Do not match across output lines.
    commands = "rule show\nroute show table 999\n"
    # Also resolve a marked packet. A higher-priority policy can shadow
    # table 999 even while both its rule and its local route still exist.
    destination, peer = ("1.1.1.1", PEER) if family == "-4" else (DNS6, PEER6)
    ingress = Path("/sys/class/net", DEV).exists()
    if ingress:
        # Locally originated traffic can use different policy rules. Only
        # run the effective lookup with the actual tunnel input interface.
        commands += f"route get {destination} from {peer} iif {DEV} mark {MARK}\n"
    if family == "-4":
        commands = "route get " + ROUTER + "\n" + commands
    text = run("ip", family, "-batch", "-", data=commands)
    if family == "-4" and not text.startswith(ROUTER + " dev " + UPLINK + " "):
        raise RuntimeError("unexpected gateway path")
    if DIRECT in text:
        raise RuntimeError("direct mark already in use")
    prefix = r"0\.0\.0\.0/0" if family == "-4" else "::/0"
    rule = re.search(
        r"^\d+:[ \t]+from all fwmark " + MARK
        + r"[ \t]+lookup 999(?:[ \t]+proto(?:col)? \S+)?[ \t]*$", text, re.M
    )
    if not rule or not re.search(
        r"^local (?:default|" + prefix + r") dev lo(?:[ \t]|$)", text[rule.end():], re.M
    ) or (ingress and not re.search(
        r"^local " + re.escape(destination) + r"[ \t]+from " + re.escape(peer)
        + r"[ \t]+dev lo[ \t]+table 999\b", text, re.M
    )):
        if family == "-4":
            raise RuntimeError("PassWall policy routing unavailable")
        raise RuntimeError("missing PassWall IPv6 policy route")


def passwall_files():
    # Only optimize the stock /sbin/uci lookup with no runtime override or
    # pending edits. Never parse UCI here or retain the file's contents.
    if shutil.which("uci") != "/sbin/uci" or any(k.startswith("UCI_") for k in os.environ):
        return None
    result = []
    for path in ("/sbin/uci", "/etc/config/passwall", "/var/run/uci/passwall", "/tmp/.uci/passwall"):
        try:
            info = os.lstat(path)
        except FileNotFoundError:
            if path in ("/sbin/uci", "/etc/config/passwall"):
                return None
            result.append(None)
            continue
        if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o022
                or path == "/var/run/uci/passwall"
                or (path == "/tmp/.uci/passwall" and info.st_size)
                or (path == "/etc/config/passwall" and not 0 < info.st_size <= 512 * 1024)):
            return None
        result.append((info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))
    return result


def passwall_revision():
    try:
        files = passwall_files()
        if not files:
            return None
        fd = os.open("/etc/config/passwall", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            info = os.fstat(fd)
            if (info.st_dev, info.st_ino, info.st_size) != files[1][:3]:
                return None
            digest = hashlib.sha256()
            remaining = info.st_size
            while remaining:
                chunk = os.read(fd, min(remaining, 32768))
                if not chunk:
                    return None
                digest.update(chunk)
                remaining -= len(chunk)
            if not os.read(fd, 1) and files == passwall_files():
                return files, digest.digest()
        finally:
            os.close(fd)
    except (OSError, ValueError, AttributeError):
        pass
    return None


def check_passwall_config():
    # uci batch may exit successfully even when an individual get failed.
    # Require both answers in order, with no diagnostics or extra output.
    options = ("passwall.@global[0].enabled", "passwall.@global[0].acl_enable")
    result = invoke(["uci", "batch"], "".join("get " + name + "\n" for name in options))
    if result.returncode == 1 and not result.stdout and not result.stderr:
        # Minimal UCI wrappers may only support get.
        values = tuple(run("uci", "-q", "get", name) for name in options)
        if values == ("1", "0"):
            return
    elif not result.returncode and not result.stderr and result.stdout == "1\n0\n":
        return
    raise RuntimeError("require enabled PassWall with a shared policy and per-device ACL off")


def verify_passwall(guard):
    if not guard:
        return check_passwall_config()
    revision = passwall_revision()
    if revision is None:
        guard.fallback("uci")
    elif guard.passwall:
        checked, previous = guard.passwall
        if revision == previous and guard.rounds - checked < REVALIDATE_ROUNDS:
            guard.uci_reused += 1
            return
    guard.passwall = None
    check_passwall_config()
    if revision is not None and revision == passwall_revision():
        guard.passwall = guard.rounds, revision


def check_v4_routes():
    if ip("-4", "route", "show", "default").split()[:5] != [
        "default",
        "via",
        ROUTER,
        "dev",
        UPLINK,
    ]:
        raise RuntimeError("unexpected default gateway")
    addresses = {
        row["ifname"]: row.get("addr_info", [])
        for row in json.loads(ip("-j", "-4", "addr", "show"))
        if row["ifname"] in (UPLINK, "br-lan")
    }
    for name, addr in [(UPLINK, LOCAL), ("br-lan", DNS)]:
        if not any(
            row["local"] == addr and row["prefixlen"] == 24
            for row in addresses.get(name, ())
        ):
            raise RuntimeError("unexpected interface address: " + name)
    check_policy_route("-4")


# These pure parsers retain at most one policy per family. The listener
# sockets, addresses, configuration and routing decisions are always live.
@lru_cache(maxsize=1)
def targets_v4(hook, psw):
    targets = []
    for proto in ("tcp", "udp"):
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
        if len(ports) != 1:
            raise RuntimeError("PassWall IPv4 TPROXY not ready: " + proto)
        targets.append((proto, int(ports[0])))
    return tuple(targets)


@lru_cache(maxsize=1)
def targets_v6(hook, psw):
    if not re.search(
        r"^\s*meta nfproto (?:ipv6|\{\s*ipv6\s*\}) (?:counter )?jump PSW_MANGLE_V6(?: comment .*)?$",
        hook,
        re.MULTILINE,
    ):
        raise RuntimeError("missing PassWall IPv6 prerouting jump")
    targets = []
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
        if len(ports) != 1:
            raise RuntimeError("PassWall IPv6 TPROXY not ready: " + proto)
        targets.append((proto, int(ports[0])))
    return tuple(targets)


@lru_cache(maxsize=2)
def needs_marking(hook, policy, ipv6):
    # Inline mark + TPROXY policies have no external mark producer. Normal
    # PassWall tests an existing mark, so each protocol must reach PSW_RULE
    # before its TPROXY rule, and DIVERT must precede the policy jumps.
    family = "ip6" if ipv6 else "ip"
    prefix = "meta l4proto " if ipv6 else "ip protocol "
    rows = [line.strip().split(" comment ", 1)[0] for line in policy.splitlines()]
    needs = False
    for proto in ("tcp", "udp"):
        target = prefix + proto + r" (?:counter )?meta mark " + MARK + rf" tproxy {family} to :\d+(?: accept)?"
        for index, row in enumerate(rows):
            if not re.fullmatch(target, row):
                continue
            needs = True
            if not any(
                line.startswith((prefix + proto + " ", proto + " dport "))
                and line.endswith(" jump PSW_RULE")
                and not re.search(r"\b(?:iif|iifname|saddr)\b", line)
                for line in rows[:index]
            ):
                raise RuntimeError("missing PassWall mark jump: " + family + " " + proto)
    if needs:
        jumps = [line.strip().split(" comment ", 1)[0] for line in hook.splitlines()]
        divert = [i for i, row in enumerate(jumps) if re.fullmatch(r"(?:counter )?jump PSW_DIVERT", row)]
        if len(divert) != 1 or any("jump PSW_MANGLE" in row for row in jumps[:divert[0]]):
            raise RuntimeError("missing or misplaced PassWall DIVERT jump")
    return needs


def marking_body(text, chain):
    # nft -s omits counter values. Compare the complete ordered rule bodies,
    # ignoring only counters, comments and formatting of flags/sets.
    rows = [line.strip() for line in text.splitlines() if line.strip()]
    if rows[:2] != ["table inet passwall {", "chain " + chain + " {"] or rows[-2:] != ["}", "}"]:
        raise RuntimeError("unexpected PassWall chain: " + chain)
    result = []
    for row in rows[2:-2]:
        words = row.split(" comment ", 1)[0].split()
        plain = " ".join(word for word in words if word != "counter")
        result.append(re.sub(r"\s*([,|])\s*", r"\1", plain))
    return result


@lru_cache(maxsize=1)
def validate_marking(rule, divert):
    body = marking_body(rule, "PSW_RULE")
    if (len(body) != 5 or body[0] != "meta mark set ct mark"
            or body[1] != f"meta mark {MARK} return"
            or body[2] != f"tcp flags & (fin|syn|rst|ack) == syn meta mark set {MARK}"
            or body[3] not in (f"meta l4proto udp ct state {{ related,new }} meta mark set {MARK}",
                               f"meta l4proto udp ct state {{ new,related }} meta mark set {MARK}")
            or body[4] != "ct mark set meta mark"):
        raise RuntimeError("unexpected PassWall PSW_RULE marking policy")
    if marking_body(divert, "PSW_DIVERT") != [
        f"meta l4proto tcp socket transparent 1 meta mark set {MARK} accept"
    ]:
        raise RuntimeError("unexpected PassWall PSW_DIVERT socket policy")


def check_marking(checks, policy):
    if needs_marking(checks.chain(HOOK), checks.chain(policy), policy == POLICY6):
        validate_marking(checks.chain(RULE), checks.chain(DIVERT))


def preflight(checks=None):
    checks = checks or LiveChecks()
    if not checks.guard or not checks.guard.probe(
        "ipv4", UPLINK, ROUTER, LOCAL, DNS, int(MARK, 16), int(DIRECT, 16), DEV, PEER
    ):
        if checks.guard:
            checks.guard.fallback("ipv4")
        check_v4_routes()
    for proto, port in targets_v4(checks.chain(HOOK), checks.chain(POLICY)):
        if not checks.listening(port, proto, proto + "6"):
            raise RuntimeError("PassWall IPv4 TPROXY not ready: " + proto)
    check_marking(checks, POLICY)
    verify_passwall(checks.guard)


def check_v6(checks=None):
    """Validate the live IPv6 path. Never substitute IPv4 rules for an IPv6 policy."""
    checks = checks or LiveChecks()
    preferred = None
    if checks.guard and checks.source6:
        preferred = checks.guard.probe(
            "ipv6", UPLINK, DNS6, int(MARK, 16), int(DIRECT, 16), checks.source6, DEV, PEER6
        )
    if preferred is None:
        if checks.guard:
            checks.guard.fallback("ipv6")
        check_policy_route("-6")
        # Avoid spawning nft for a pending family with no usable WAN6.
        # Still require the ordinary uplink and all policy/listener checks
        # before the managed peer can gain its IPv6 allowed address.
        routes = json.loads(ip("-j", "-6", "route", "get", DNS6))
        if not routes or routes[0].get("dev") != UPLINK:
            raise RuntimeError("IPv6 uplink unavailable")
        preferred = routes[0].get("prefsrc", "::")
    source = ipaddress.IPv6Address(preferred)
    if source not in ipaddress.IPv6Network("2000::/3"):
        raise RuntimeError("IPv6 uplink unavailable")
    for proto, port in targets_v6(checks.chain(HOOK), checks.chain(POLICY6)):
        if not checks.listening(port, proto + "6"):
            raise RuntimeError("PassWall IPv6 TPROXY not ready: " + proto)
    check_marking(checks, POLICY6)
    return str(source)


def check_v6_subnet():
    net = ipaddress.IPv6Network(WG6 + "/126", strict=False)
    for route in json.loads(ip("-j", "-6", "route", "show", "table", "all")):
        prefix = route.get("dst", "default")
        if prefix not in ("default", "::/0") and ipaddress.IPv6Network(
            prefix, strict=False
        ).overlaps(net):
            raise RuntimeError("IPv6 tunnel subnet already in use")


def snat6(source):
    return (f'iifname "{DEV}" oifname "{UPLINK}" ip6 saddr {PEER6} meta mark {DIRECT} '
            f'counter snat ip6 to {ipaddress.IPv6Address(source)} comment "{TAG}snat6"')


def direct_path(ipv6):
    # Only direct traffic and related feedback enter this chain.
    # The client's SYN limits downloads and the server's SYN-ACK limits
    # uploads. Never increase a smaller MSS set by the peer or fw4.
    suffix = "6" if ipv6 else ""
    chain = "direct6" if ipv6 else "direct4"
    limit = TUNNEL_MTU - (40 if ipv6 else 20) - 20
    # Only SYN packets enter the option and handshake checks. Counts include
    # retransmissions and do not imply a completed client connection.
    return f"""add chain inet {TABLE} {chain}
add chain inet {TABLE} {chain}_syn
add rule inet {TABLE} {chain} tcp flags & (syn | rst) == syn jump {chain}_syn
add rule inet {TABLE} {chain} accept
add rule inet {TABLE} {chain}_syn ct direction original tcp flags & (syn | ack | fin) == syn counter comment "{TAG}syn{suffix}"
add rule inet {TABLE} {chain}_syn ct direction reply tcp flags & (ack | fin) == ack counter comment "{TAG}synack{suffix}"
add rule inet {TABLE} {chain}_syn tcp option maxseg size > {limit} counter tcp option maxseg size set {limit} comment "{TAG}mss{suffix}"
"""


def wifi_dns_rules():
    # Only a frame selected by our bridge hook carries this local mark.
    # NAT precedes PSW_MANGLE. Conntrack supplies the original resolver
    # address on replies. Do not include these packets in tunnel counters.
    query = (f'meta mark {WIFI_DNS6} iifname "{UPLINK}" ip6 saddr 2000::/3 '
             'meta l4proto { tcp, udp } th dport 53')
    return f"""add rule inet {TABLE} dns {query} ip6 daddr 2000::/3 counter dnat ip6 to [{WG6}]:53
insert rule inet {TABLE} forward {query} drop
insert rule inet passwall mangle_prerouting {query} ip6 daddr {WG6} counter return comment "{TAG}wifiresolver6"
insert rule inet fw4 input {query} ip6 daddr {WG6} ct status dnat counter accept comment "{TAG}wifidns6"
"""


def wifi_dns_bridge(source):
    # The Default network uses the first address of its delegated /64.
    # Do not assume the WAN address is on-link or hard-code the ISP prefix.
    if not any(Path("/sys/class/net", UPLINK, "brif", radio).exists() for radio in MAIN_RADIOS):
        return None
    addr = ipaddress.IPv6Address(source)
    with Path("/proc/net/if_inet6").open() as stream:
        if not any(row[0] == addr.packed.hex() and row[2] == "40" and row[5] == UPLINK
                   and not int(row[4], 16) & 0x68
                   for row in map(str.split, stream) if len(row) == 6):
            return None
    prefix = ipaddress.IPv6Network((addr, 64), strict=False)
    resolver = prefix[1]
    if addr == resolver:
        return None
    # Require the UCG's actual Ethernet destination as well as the IPv6
    # destination. Never redirect a packet from the upstream or guest ports.
    mac = Path("/sys/class/net", UPLINK, "address").read_text().strip()
    with Path("/proc/net/arp").open() as stream:
        peer = next((row[3] for row in map(str.split, stream)
                     if len(row) == 6 and row[0] == ROUTER and row[5] == UPLINK
                     and int(row[2], 16) & 2), "")
    if mac == peer or not all(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", value)
                              and value != "00:00:00:00:00:00" and not int(value[:2], 16) & 1
                              for value in (mac, peer)):
        return None
    # Match a wildcard or the tunnel resolver, not a loopback-only listener.
    packed = ipaddress.IPv6Address(WG6).packed
    native = struct.pack("=4I", *struct.unpack("!4I", packed))
    endpoints = {"0" * 32 + ":0035", native.hex().upper() + ":0035"}
    for family, state in (("udp6", "07"), ("tcp6", "0A")):
        with contextlib.closing(proc_sockets(family)) as rows:
            if not any(fields[3] == state and fields[1] in endpoints
                       for fields in (line.split(None, 4) for line in rows) if len(fields) >= 4):
                return None
    # Native bridge hook, independent of bridge-nf-call-ip6tables. Deliver
    # only DNS to the local bridge MAC and leave RA, NDP and data untouched.
    radios = ", ".join(f'"{name}"' for name in MAIN_RADIOS)
    return (
        f'add rule bridge {TABLE} wifi_dns meta ibrname "{UPLINK}" iifname {{ {radios} }} '
        f'ether daddr {peer} ether type ip6 ip6 saddr {prefix} ip6 daddr {resolver} '
        f'meta l4proto {{ tcp, udp }} th dport 53 meta mark 0 counter '
        f'meta pkttype set host ether daddr set {mac} meta mark set {WIFI_DNS6} {WIFI_OWNER}'
    )


def apply_wifi_dns(guard, rule):
    if guard.wifi_dns is not None:
        current = run("nft", "-s", "list", "table", "bridge", TABLE, optional=True)
        if not current:
            # A failed read alone does not prove deletion.
            if "table bridge " + TABLE in run("nft", "list", "tables").splitlines():
                raise RuntimeError("cannot verify bridge DNS table")
            guard.wifi_dns = None
        elif WIFI_OWNER not in current:
            guard.wifi_dns = None
            raise RuntimeError("bridge DNS ownership changed")
        elif guard.wifi_dns == (rule, current):
            return
    if not rule:
        if guard.wifi_dns is not None:
            nft("delete table bridge " + TABLE)
            guard.wifi_dns = None
        return

    # Never remove the working rule between prefix/MAC updates. Create
    # exclusively so a name collision cannot modify another user's table.
    if guard.wifi_dns is None:
        setup = (f"create table bridge {TABLE}\n"
                 f"add chain bridge {TABLE} wifi_dns "
                 "{ type filter hook prerouting priority -250; policy accept; }")
    else:
        setup = f"flush chain bridge {TABLE} wifi_dns"
    try:
        nft(setup + "\n" + rule)
    except subprocess.TimeoutExpired:
        # The kernel may already have committed. Reconcile on the next round.
        guard.wifi_dns = (rule, None)
        raise
    guard.wifi_dns = (rule, None)
    listing = run("nft", "-s", "list", "table", "bridge", TABLE)
    if WIFI_OWNER not in listing:
        raise RuntimeError("missing bridge DNS rule")
    guard.wifi_dns = (rule, listing)


def sync_wifi_dns(guard, source, full):
    # The optional bridge path must never prevent WireGuard from starting.
    if not source and guard.wifi_dns is None:
        guard.wifi_status = "inactive"
        guard.wifi_retry = 0
        return
    if source and not full and guard.rounds < guard.wifi_retry:
        return
    rule = None
    if source:
        with contextlib.suppress(OSError, ValueError):
            rule = wifi_dns_bridge(source)
    try:
        apply_wifi_dns(guard, rule)
        status = "installed" if rule else ("pending" if source else "inactive")
    except (RuntimeError, OSError, subprocess.SubprocessError):
        status = "unavailable"
    # The UCG neighbor and resolver often appear after the first round.
    guard.wifi_retry = guard.rounds + (5 if status == "pending" else REVALIDATE_ROUNDS)
    if status != guard.wifi_status:
        print("Default Wi-Fi IPv6 DNS", status, flush=True)
    guard.wifi_status = status


def rules_v6(source):
    # Use a separate guard chain. No broad forward permission, even for established flows.
    source = str(ipaddress.IPv6Address(source))
    traffic = "meta l4proto { tcp, udp } th dport != 53"
    # These are inserted ahead of IPv4. Test family/address before comparing
    # interface names, including on the much more common IPv4 download path.
    outbound = f'meta mark {DIRECT} ip6 saddr {PEER6} iifname "{DEV}" oifname "{UPLINK}" ct direction original ct status != dnat {traffic}'
    inbound = f'ip6 daddr {PEER6} iifname "{UPLINK}" oifname "{DEV}" ct direction reply ct state established,related ct status snat'
    decisions = policy_rules(True)
    # The guard already selected the tunnel. Dispatch IPv6 there, before
    # IPv4 validation, without a second interface match on all IPv6 traffic.
    return f"""add chain inet {TABLE} clients6
insert rule inet {TABLE} clients meta nfproto ipv6 counter goto clients6 comment "{TAG}ingress6"
add rule inet {TABLE} clients6 ip6 saddr != {PEER6} counter drop comment "{TAG}source6"
add rule inet {TABLE} clients6 ip6 daddr {WG6} icmpv6 type echo-request limit rate 5/second counter accept
add rule inet {TABLE} clients6 ip6 daddr {DNS6} meta l4proto {{ udp, tcp }} th dport 53 counter accept
add rule inet {TABLE} clients6 ip6 daddr != 2000::/3 counter drop comment "{TAG}destination6"
add rule inet {TABLE} clients6 ip6 daddr {{ 2001:db8::/32, 2002::/16, 3fff::/20 }} counter drop comment "{TAG}destination6"
add rule inet {TABLE} clients6 fib daddr type local counter drop comment "{TAG}destination6"
add rule inet {TABLE} clients6 fib daddr oifname != "{UPLINK}" counter drop comment "{TAG}uplink6"
add rule inet {TABLE} clients6 {traffic} counter accept comment "{TAG}data6"
add rule inet {TABLE} clients6 counter drop comment "{TAG}protocol6"
add rule inet {TABLE} dns iifname "{DEV}" ip6 saddr {PEER6} ip6 daddr {DNS6} meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip6 to [{WG6}]:53
{direct_path(True)}
insert rule inet {TABLE} direct6 icmpv6 type packet-too-big ct direction reply ct state related counter comment "{TAG}pmtu6"
insert rule inet {TABLE} forward {outbound} counter goto direct6
insert rule inet {TABLE} forward {inbound} counter goto direct6
add rule inet {TABLE} post {snat6(source)}
{reply_rules(True)}
{decisions}
insert rule inet passwall mangle_prerouting ip6 saddr {PEER6} iifname "{DEV}" meta l4proto {{ tcp, udp }} th dport 53 ip6 daddr {{ {DNS6}, {WG6} }} counter return comment "{TAG}resolver6"
insert rule inet fw4 input ip6 daddr {WG6} ip6 saddr {PEER6} iifname "{DEV}" icmpv6 type echo-request counter accept comment "{TAG}probe6"
insert rule inet fw4 input ip6 daddr {WG6} ip6 saddr {PEER6} iifname "{DEV}" ct status dnat meta l4proto {{ tcp, udp }} th dport 53 counter accept comment "{TAG}dns6"
insert rule inet fw4 input meta mark {MARK} ip6 saddr {PEER6} iifname "{DEV}" {traffic} counter accept comment "{TAG}proxy6"
insert rule inet fw4 forward {outbound} counter accept comment "{TAG}out6"
insert rule inet fw4 forward {inbound} counter accept comment "{TAG}back6" """


PORT_ITEM = r"[0-9]{1,5}(?:-[0-9]{1,5})?"
PORT_LIST = rf"(?:{PORT_ITEM}|\{{\s*{PORT_ITEM}(?:\s*,\s*{PORT_ITEM})*\s*\}})"


def intervals(ports):
    # Normalize UCI's colon syntax and nft's sorted/coalesced intervals
    # without expanding all 65535 ports. Never copy UCI text into nft.
    parts = ports.strip("{} ").replace(":", "-").split(",")
    if not 1 <= len(parts) <= 256:
        return ()
    ranges = []
    for part in parts:
        if not re.fullmatch(PORT_ITEM, part.strip()):
            return ()
        ends = part.split("-")
        low, high = int(ends[0]), int(ends[-1])
        if not 1 <= low <= high <= 65535:
            return ()
        ranges.append((low, high))
    merged = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(high, merged[-1][1]))
        else:
            merged.append((low, high))
    return tuple(merged)


def default_ports(rows, ipv6):
    # A generic end-of-chain return is not a direct decision. Only mirror
    # explicit exclusions, or the complement of a complete default sequence
    # (port jump, marked TPROXY, return) confirmed by the live UCI setting.
    prefix = "meta l4proto " if ipv6 else "ip protocol "
    family = "ip6" if ipv6 else "ip"
    tail = r' comment "默认"\s+# handle (\d+)'
    for proto in ("tcp", "udp"):
        selector = rf"(?:{prefix}{proto} )?{proto} dport ({PORT_LIST}) counter "
        jump = selector + r"jump PSW_RULE" + tail
        target = prefix + proto + rf" counter meta mark {MARK} tproxy {family} to :\d+" + tail
        end = prefix + proto + " counter return" + tail
        for i, row in enumerate(rows):
            match = re.fullmatch(selector + "return" + tail, row)
            if match:
                ports, handle = match.groups()
                option, op = "no_redir_ports", ""
            elif (i + 2 < len(rows) and (match := re.fullmatch(jump, row))
                  and re.fullmatch(target, rows[i + 1])
                  and (last := re.fullmatch(end, rows[i + 2]))):
                ports, handle = match[1], last[1]
                option, op = "redir_ports", "!= "
            else:
                continue
            ranges = intervals(ports)
            configured = run("uci", "-q", "get", f"passwall.@global_forwarding[0].{proto}_{option}",
                             optional=True)
            if ranges and ranges != ((1, 65535),) and ranges == intervals(configured):
                yield f"ct mark 0 {proto} dport {op}{ports}", handle


def exceptions(text, ipv6=False):
    # Keep the original address, protocol, port and mark predicates in
    # place. Never infer permission from a missing or unrecognized rule.
    chosen = []
    family = r"(?:meta l4proto (tcp|udp) )?" if ipv6 else r"(?:ip protocol (tcp|udp) )?"
    sets = r"ip6 daddr @psw_(?:white|chn)6" if ipv6 else r"ip daddr @psw_(?:white|chn)"
    dport = rf"(?:(tcp|udp) dport ({PORT_LIST}) )?"
    pattern = (
        r"\s*("
        + family
        + dport
        + sets
        + r"(?:_static)?(?: meta mark != 0x50005731)?) "
        + r'(?:counter(?: packets [0-9]+ bytes [0-9]+)? )?return(?: comment "[^"]*")?\s+# handle (\d+)'
    )
    rows = [row.strip() for row in text.splitlines() if f'comment "{TAG}' not in row]
    for row in rows:
        match = re.fullmatch(pattern, row)
        if match:
            condition, proto, transport, ports, handle = match.groups()
            if ports and (not intervals(ports) or (proto and proto != transport)):
                raise RuntimeError("invalid PassWall direct port predicate")
            chosen.append((condition, handle))
    if not 1 <= len(chosen) <= 16:
        raise RuntimeError("shared mode requires explicit PassWall direct sets")
    chosen.extend(default_ports(rows, ipv6))
    if len(chosen) > 20 or len({h for _, h in chosen}) != len(chosen):
        raise RuntimeError("ambiguous PassWall direct policy")
    return chosen


def deny_counters(text, ipv6):
    # Observe explicit default-policy rejects at their original position.
    # The next rule still owns the verdict. Never copy arbitrary nft text.
    prefix = "meta l4proto " if ipv6 else "ip protocol "
    destination = r"ip6 daddr @psw_(?:block|black|gfw)6" if ipv6 else r"ip daddr @psw_(?:block|black|gfw)"
    match = (rf"((?:{prefix}(tcp|udp) )?(?:(tcp|udp) dport ({PORT_LIST}) )?"
             rf"(?:{destination}(?:_static)? )?)counter (?:drop|reject(?: with (?:icmp|icmpv6|icmpx)(?: type)? [a-z-]+| with tcp reset)?)"
             r'(?: comment "[^"]*")?\s+# handle (\d+)')
    for row in text.splitlines():
        found = re.fullmatch(match, row.strip())
        if found:
            condition, proto, transport, ports, handle = found.groups()
            if ports and (not intervals(ports) or (proto and proto != transport)):
                continue
            yield condition, handle


def policy_rules(ipv6):
    policy, family, peer, suffix = (POLICY6, "ip6", PEER6, "6") if ipv6 else (POLICY, "ip", PEER, "")
    text = run("nft", "-s", "-a", "list", "chain", "inet", *policy)
    insert = f"insert rule inet passwall {policy[1]} position"
    # Check the packet mark and tunnel source before comparing interface
    # names or looking up port/address sets. Keep each original verdict in
    # place, including the PassWall UDP/443 reject and any explicit blocks.
    client = f'{family} saddr {peer} iifname "{DEV}"'

    def scoped(condition):
        # Reject a mismatched protocol before checking the interface. Only
        # move an explicit selector, never infer one from a port or a set.
        prefix = re.match(r"(?:ip protocol|meta l4proto) (?:tcp|udp) ", condition)
        offset = prefix.end() if prefix else 0
        return (condition[:offset] + client + " " + condition[offset:]).rstrip()

    lines = [
        f'{insert} {handle} meta mark 0 {scoped(condition)} counter meta mark set {DIRECT} return comment "{TAG}direct{suffix}"'
        for condition, handle in exceptions(text, ipv6)
    ]
    lines.extend(
        f'{insert} {handle} {scoped(condition)} counter comment "{TAG}deny{suffix}"'
        for condition, handle in deny_counters(text, ipv6)
    )
    return "\n".join(lines)


def reply_rules(ipv6):
    # The output hook already checked the tunnel. DNS and proxy responses
    # are disjoint. Count locally generated ICMP errors separately, without
    # assuming that they belong to a specific client, port or application.
    family, peer, suffix, error = (
        ("ip6", PEER6, "6", "icmpv6 type destination-unreachable icmpv6 code 4") if ipv6 else
        ("ip", PEER, "", "icmp type destination-unreachable icmp code 3")
    )
    rule = f"add rule inet {TABLE} reply {family} daddr {peer}"
    return f"""{rule} counter
{rule} ct status dnat ct direction reply meta l4proto {{ tcp, udp }} th sport 53 counter return comment "{TAG}dnsreply{suffix}"
{rule} ct direction reply ct state established ct status != dnat meta l4proto {{ tcp, udp }} th sport != 53 counter return comment "{TAG}response{suffix}"
{rule} {error} counter comment "{TAG}unreachable{suffix}"
"""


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
    # Keep successful direct traffic ahead of the fallback checks. Unrelated
    # packets return from this base chain only and still traverse fw4.
    direct = ""
    if shared:
        outbound = (f'meta mark {DIRECT} ip saddr {PEER} iifname "{DEV}" oifname "{UPLINK}" '
                    'ct direction original ct status != dnat meta l4proto { tcp, udp } th dport != 53')
        inbound = (f'ip daddr {PEER} iifname "{UPLINK}" oifname "{DEV}" '
                   'ct direction reply ct state established ct status snat')
        # Only the WAN's related SNAT replies may convey network, host or
        # port errors. Keep fragmentation feedback in its existing counter.
        feedback = (f'ip daddr {PEER} iifname "{UPLINK}" oifname "{DEV}" '
                    'ct direction reply ct state related ct status snat icmp type destination-unreachable')
        direct = policy_rules(False)
        direct += f"""
{direct_path(False)}
add rule inet {TABLE} forward {inbound} counter goto direct4
add rule inet {TABLE} forward iifname "{DEV}" ip daddr {{ {NONPUBLIC} }} counter drop comment "{TAG}destination"
add rule inet {TABLE} forward {outbound} counter goto direct4
add rule inet {TABLE} forward {feedback} icmp code 4 counter goto direct4 comment "{TAG}pmtu"
add rule inet {TABLE} forward {feedback} icmp code {{ 0, 1, 3 }} counter goto direct4 comment "{TAG}directerr"
add chain inet {TABLE} post {{ type nat hook postrouting priority 90; policy accept; }}
add rule inet {TABLE} post iifname "{DEV}" oifname "{UPLINK}" ip saddr {PEER} meta mark {DIRECT} counter snat ip to {LOCAL}
insert rule inet fw4 forward {outbound} counter accept comment "{TAG}out"
insert rule inet fw4 forward {inbound} counter accept comment "{TAG}back" """
    return f"""create table inet {TABLE}
add chain inet {TABLE} guard {{ type filter hook prerouting priority -210; policy accept; }}
add chain inet {TABLE} listener {{ type filter hook input priority -10; policy accept; }}
add rule inet {TABLE} listener udp dport {PORT} iifname "{UPLINK}" ip saddr {ROUTER} ip daddr {LOCAL} accept
add rule inet {TABLE} listener udp dport {PORT} counter drop
add chain inet {TABLE} clients
add rule inet {TABLE} guard iifname "{DEV}" jump clients
add rule inet {TABLE} clients ip saddr != {PEER} counter drop comment "{TAG}source"
add rule inet {TABLE} clients ip daddr {WG} icmp type echo-request limit rate 5/second counter accept
add rule inet {TABLE} clients ip daddr 223.5.5.5 meta l4proto {{ udp, tcp }} th dport 53 counter accept
add rule inet {TABLE} clients ip daddr {{ {NONPUBLIC} }} counter drop comment "{TAG}destination"
add rule inet {TABLE} clients fib daddr type local counter drop comment "{TAG}destination"
add rule inet {TABLE} clients {web} counter accept comment "{TAG}data"
add rule inet {TABLE} clients counter drop comment "{TAG}protocol"
add chain inet {TABLE} dns {{ type nat hook prerouting priority -160; policy accept; }}
add rule inet {TABLE} dns iifname "{DEV}" ip saddr {PEER} ip daddr 223.5.5.5 meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip to {DNS}:53
add chain inet {TABLE} forward {{ type filter hook forward priority -10; policy accept; }}
{direct}
add rule inet {TABLE} forward iifname != "{DEV}" oifname != "{DEV}" return
add rule inet {TABLE} forward iifname "{DEV}" meta nfproto ipv4 meta mark 0 tcp flags & (syn | ack | rst | fin) == syn counter comment "{TAG}synmiss"
add rule inet {TABLE} forward iifname "{DEV}" meta nfproto ipv6 meta mark 0 tcp flags & (syn | ack | rst | fin) == syn counter comment "{TAG}synmiss6"
add rule inet {TABLE} forward iifname "{DEV}" meta nfproto ipv4 meta mark 0 counter drop comment "{TAG}unclassified"
add rule inet {TABLE} forward iifname "{DEV}" meta nfproto ipv6 meta mark 0 counter drop comment "{TAG}unclassified6"
add rule inet {TABLE} forward iifname "{DEV}" counter drop comment "{TAG}forward"
add rule inet {TABLE} forward oifname "{DEV}" counter drop comment "{TAG}reverse"
add chain inet {TABLE} reply
add chain inet {TABLE} local_out {{ type filter hook output priority 0; policy accept; }}
add rule inet {TABLE} local_out oifname "{DEV}" jump reply
{reply_rules(False)}
insert rule inet passwall mangle_prerouting ip saddr {PEER} iifname "{DEV}" meta l4proto {{ tcp, udp }} th dport 53 ip daddr {{ 223.5.5.5, {DNS} }} counter return comment "{TAG}resolver"
insert rule inet fw4 input ip daddr {WG} ip saddr {PEER} iifname "{DEV}" icmp type echo-request counter accept comment "{TAG}probe"
insert rule inet fw4 input ip daddr {DNS} ip saddr {PEER} iifname "{DEV}" ct status dnat meta l4proto {{ tcp, udp }} th dport 53 counter accept comment "{TAG}dns"
insert rule inet fw4 input meta mark {MARK} ip saddr {PEER} iifname "{DEV}" {web} counter accept comment "{TAG}proxy"
insert rule inet fw4 input udp dport {PORT} iifname "{UPLINK}" ip saddr {ROUTER} ip daddr {LOCAL} counter accept comment "{TAG}handshake" """ + (
        "\n" + rules_v6(source6) if source6 else ""
    )


def handles(chain=INPUT):
    out = run("nft", "-a", "list", "chain", "inet", *chain, optional=True)
    labels = LABELS[chain]
    return re.findall(
        'comment "' + TAG + "(" + "|".join(labels) + r')"\s+# handle (\d+)\s*$', out, re.MULTILINE
    )


def gateway_tables():
    tables = run("nft", "list", "tables").splitlines()
    names = {"table inet " + TABLE}.intersection(tables)
    if "table bridge " + TABLE in tables:
        listing = run("nft", "-s", "list", "table", "bridge", TABLE, optional=True)
        if WIFI_OWNER in listing:
            names.add("table bridge " + TABLE)
    return names


def remove_rules():
    # A concurrent fw4 or PassWall reload can invalidate handles during the
    # scan. nft rejects the whole batch. Always rescan before retrying.
    for attempt in range(4):
        lines = [
            "delete rule inet " + " ".join(chain) + " handle " + h
            for chain in OWNED
            for _, h in handles(chain)
        ]
        lines.extend("delete " + name for name in sorted(gateway_tables()))
        if not lines:
            return
        try:
            nft("\n".join(lines))
            return
        except RuntimeError:
            if attempt == 3:
                raise
            time.sleep(0.1 * (attempt + 1))


def show_ipv6_chain():
    if setting("ipv6") != "1":
        return False
    if setting("managed") != "1" or setting("mode") != "shared":
        return True
    # Only the managed IPv4-only peer can legitimately defer clients6.
    # Once IPv6 is allowed, a missing guard is an error, not a pending path.
    allowed = run("wg", "show", DEV, "allowed-ips").replace(",", " ").split()
    if allowed[1:] != [PEER + "/32"]:
        return True
    table = run("nft", "-s", "list", "table", "inet", TABLE)
    installed = bool(re.search(r"^\s*chain clients6\s*\{", table, re.MULTILINE))
    if not installed:
        print("clients6 unavailable")
    # The guard can outlive the IPv6 uplink. Keep its counters visible.
    try:
        if not installed:
            check_v6_subnet()
        check_v6()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        print("IPv6 return pending:", exc)
    else:
        print("IPv6 return pending: waiting for gateway activation")
    return installed


def status():
    if DEV not in run("wg", "show", "interfaces").split():
        print("inactive")
        return
    for what in ("latest-handshakes", "transfer"):
        print(what, *run("wg", "show", DEV, what).split()[1:])
    for chain in ("clients", "forward", "reply", "clients6"):
        if chain == "clients6" and not show_ipv6_chain():
            continue
        # Keep positional counters in their r19 order. New diagnostics
        # are available by name in return-stats.
        listing = run("nft", "list", "chain", "inet", TABLE, chain)
        extra = {"forward": "directerr", "clients": "ingress6"}.get(chain)
        if extra:
            listing = "\n".join(line for line in listing.splitlines()
                                if f'comment "{TAG}{extra}"' not in line)
        print(chain, re.findall(r"counter packets (\d+) bytes (\d+)", listing))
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
    # Preflight uses the tunnel as a route lookup input when it is live.
    # Never probe a stale or unrelated interface during startup. Retain
    # the later pre-install check in case the device appeared meanwhile.
    if Path("/sys/class/net", DEV).exists():
        raise RuntimeError("existing gateway objects; refusing to replace")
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
        or gateway_tables()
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
        return
    with path.open() as stream:
        next(stream, None)
        yield from stream


def cleanup(index):
    current = Path("/sys/class/net", DEV, "ifindex")
    if current.exists() and int(current.read_text()) == index:
        ip("link", "del", DEV)


def fingerprint(shared, source6=None, checks=None, previous=None, wifi_dns=False):
    # Ignore live counters. Compare the complete private table, not just its name.
    checks = checks or LiveChecks()
    table = checks.table
    if table is None:
        table = run("nft", "-s", "list", "table", "inet", TABLE)
    tagged = []
    for chain in OWNED:
        if chain == POLICY6 and not source6:
            continue
        tagged.extend(
            line.strip()
            for line in checks.chain(chain).splitlines()
            if TAG in line
        )
    baseline = [checks.chain(c) for c in (HOOK, POLICY)]
    if source6:
        baseline.append(checks.chain(POLICY6))
    current = table, tagged, baseline
    # The full baseline already passed the handle and tag checks on install.
    # A change must stop the service, even if the new rule counts still match.
    if previous is not None:
        if current != previous:
            raise RuntimeError("firewall changed; stopping")
        return current
    expected = ["handshake", "proxy", "dns", "probe", "resolver"]
    if shared:
        policy = run("nft", "-s", "-a", "list", "chain", "inet", *POLICY)
        expected.extend(["direct"] * len(exceptions(policy)) + ["out", "back"])
        expected.extend("deny" for _ in deny_counters(policy, False))
    if source6:
        policy6 = run("nft", "-s", "-a", "list", "chain", "inet", *POLICY6)
        expected.extend(
            ["direct6"] * len(exceptions(policy6, ipv6=True))
            + ["proxy6", "dns6", "probe6", "resolver6", "out6", "back6"]
        )
        expected.extend("deny6" for _ in deny_counters(policy6, True))
        if wifi_dns:
            expected.extend(("wifidns6", "wifiresolver6"))
    if sorted(re.findall(TAG + r"([a-z0-9]+)", chr(10).join(tagged))) != sorted(expected):
        raise RuntimeError("firewall changed")
    return current


def managed_v6_source(installed=False, checks=None):
    # Only the optional family can be deferred. Always validate IPv4,
    # the shared policy and the existing firewall independently.
    try:
        if not installed:
            check_v6_subnet()
        return check_v6(checks)
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return None


def peer_networks(ipv6):
    return PEER + "/32" + ("," + PEER6 + "/128" if ipv6 else "")


def refresh_snat6(source, candidate, initial):
    # The peer is IPv4-only here. Replace just the owned SNAT rule as one
    # transaction. Never adopt a concurrent firewall change as our baseline.
    table, tagged, baseline = initial
    tag = f'comment "{TAG}snat6"'
    old = f"to {source} {tag}"
    if table.count(old) != 1:
        # Unsupported listing format. The caller already checked the full
        # live fingerprint. Leave IPv6 suspended and do not guess a handle.
        return source, initial
    expected = table.replace(old, f"to {candidate} {tag}"), tagged, baseline
    try:
        post = run("nft", "-s", "-a", "list", "chain", "inet", TABLE, "post")
        handles6 = re.findall(re.escape(old) + r"\s+# handle (\d+)\s*$", post, re.M)
        if len(handles6) != 1:
            raise RuntimeError("unexpected IPv6 SNAT handle")
        nft(f"replace rule inet {TABLE} post handle {handles6[0]} {snat6(candidate)}")
    except (RuntimeError, OSError, subprocess.SubprocessError):
        # Even a timeout may have committed. Continue on the old baseline
        # only if it is still intact, otherwise require the exact new one.
        current = fingerprint(True, source, wifi_dns=has_wifi_dns(initial))
        if current == initial:
            return source, initial
        if current != expected:
            raise RuntimeError("firewall changed during IPv6 recovery")
    return candidate, fingerprint(True, candidate, previous=expected)


def has_wifi_dns(baseline):
    # Only the validated baseline is authoritative, never a cached link flag.
    return any(f'comment "{TAG}wifidns6"' in line for line in baseline[1])


def install_managed_v6(candidate, initial):
    # Optional DNS support must not become a prerequisite for the original
    # dual-stack path. Retry the exact same IPv6 policy without the DNS hooks
    # only after proving that a failed transaction left IPv4 unchanged.
    try:
        base = rules_v6(candidate)
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError):
        return None
    for with_dns in (True, False):
        extra = (wifi_dns_rules() if with_dns else "") + base
        try:
            run("nft", "-c", "-f", "-", data=extra + chr(10))
            nft(extra)
        except RuntimeError:
            fingerprint(True, previous=initial)
            continue
        except (OSError, subprocess.SubprocessError):
            fingerprint(True, previous=initial)
            return None
        return fingerprint(True, candidate, wifi_dns=with_dns)
    return None


def enable_managed_v6(peer, source, initial):
    candidate = managed_v6_source(installed=bool(source))
    if not candidate:
        return source, initial, False
    fingerprint(True, source, previous=initial)
    if source and candidate != source:
        source, initial = refresh_snat6(source, candidate, initial)
        if source != candidate:
            return source, initial, False
    elif not source:
        installed = install_managed_v6(candidate, initial)
        if installed is None:
            return source, initial, False
        source, initial = candidate, installed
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
    # Package upgrades can temporarily remove the UCI config. Use the live
    # authenticated peer and bind this short-lived hint to both public keys.
    with contextlib.suppress(OSError, RuntimeError, ValueError, subprocess.SubprocessError):
        owner, endpoint = run("wg", "show", DEV, "endpoints").split()
        host, port = endpoint.rsplit(":", 1)
        if owner != peer or host != ROUTER or not 0 < int(port) <= 65535:
            return
        owner, stamp = run("wg", "show", DEV, "latest-handshakes").split()
        if owner != peer or int(stamp) <= 0 or not 0 <= time.time() - int(stamp) < 180:
            return
        server = run("wg", "show", DEV, "public-key")
        identity = hashlib.sha256((server + peer).encode()).hexdigest()
        temp = LAST_ENDPOINT.with_suffix(".tmp")
        temp.write_text(json.dumps([identity, int(port), time.monotonic()]))
        temp.replace(LAST_ENDPOINT)


def restore_endpoint(peer):
    with contextlib.suppress(OSError, RuntimeError, TypeError, ValueError, subprocess.SubprocessError):
        identity, port, saved = json.loads(LAST_ENDPOINT.read_text())
        server = run("wg", "show", DEV, "public-key")
        if (identity == hashlib.sha256((server + peer).encode()).hexdigest()
                and type(port) is int and 0 < port <= 65535 and 0 <= time.monotonic() - saved < 100):
            # A second reload may interrupt this handshake. Keep the original
            # deadline across retries, never refresh it without a live peer.
            run("wg", "set", DEV, "peer", peer, "endpoint", f"{ROUTER}:{port}")
        else:
            LAST_ENDPOINT.unlink(missing_ok=True)


def serve(folder, ttl=0):
    global _worker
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
        # Sleep once per guard interval. A termination signal still wakes the
        # main thread immediately, including just before it enters poll().
        reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
        stack.callback(os.close, reader)
        stack.callback(os.close, writer)
        previous_fd = signal.set_wakeup_fd(writer)
        stack.callback(signal.set_wakeup_fd, previous_fd)
        wait = select.poll()
        wait.register(reader, select.POLLIN)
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
        ip("link", "set", DEV, "mtu", str(TUNNEL_MTU), "up")
        check_policy_route("-4")
        if source6:
            check_policy_route("-6")
        active6 = bool(source6)
        retry6 = 0
        guard = Guard()
        if guard.channels is not None:
            stack.callback(guard.channels.close)
        _worker = guard
        stack.callback(setattr, sys.modules[__name__], "_worker", None)
        print("active", DEV, "peer", PEER, "allowed", dest or "shared", VERSION, flush=True)
        while not stopping and (not deadline or time.monotonic() < deadline):
            if (folder / "stop").exists():
                break
            if managed and RECHECK.exists():
                RECHECK.unlink(missing_ok=True)
                guard.validated = None
                guard.passwall = None
                managed_dual = setting("ipv6") == "1"
                retry6 = 0
            if managed_dual and not active6 and time.monotonic() >= retry6:
                retry6 = time.monotonic() + 15
                source6, initial, active6 = enable_managed_v6(peer, source6, initial)
            if not stopping and wait.poll(3000):
                os.read(reader, 4096)
            if stopping or (folder / "stop").exists():
                break
            if int(Path("/sys/class/net", DEV, "ifindex").read_text()) != index:
                raise RuntimeError("interface replaced")
            checks = LiveChecks(guard, source6)
            checks.prepare_firewall(initial, active6)
            preflight(checks)
            if active6:
                current6 = managed_v6_source(installed=True, checks=checks) if managed else check_v6(checks)
                if managed and (not managed_dual or current6 != source6):
                    # Stop the IPv6 peer path, never open a direct forwarding
                    # exception. Preserve the interface and all IPv4 counters.
                    run("wg", "set", DEV, "peer", peer, "allowed-ips", peer_networks(False))
                    active6 = False
                    retry6 = 0
                    print("IPv6 return pending; IPv4 remains active", flush=True)
                elif current6 != source6:
                    raise RuntimeError("IPv6 uplink changed")
            checks.verify_firewall(shared, initial, active6)
            if managed:
                if active6 and not has_wifi_dns(initial):
                    guard.wifi_status = "unavailable"
                else:
                    sync_wifi_dns(guard, source6 if active6 else None, checks.reused is None)
            guard.complete(active6)
            del checks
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


def deny_bucket(predicate):
    # Only attribute dedicated UDP/443 counters. A port range or a mixed
    # set cannot tell us which port was hit, even if it includes 443.
    match = re.search(
        rf"\budp dport ({PORT_LIST})( ip6? daddr @psw_(?:block|black|gfw)6?(?:_static)?)?$",
        predicate,
    )
    if match and intervals(match[1]) == ((443, 443),):
        return "denylist" if match[2] else "denydefault"
    return "denyother"


LINK_COUNTERS = ("rx_dropped", "rx_errors", "tx_dropped", "tx_errors")
WG_COUNTERS = ("rx_src_reject4", "rx_src_reject6")
HOST_ICMP4_COUNTERS = ("OutRateLimitHost", "OutRateLimitGlobal")
PPE6_COUNTERS = (
    "learning_events", "threshold_events", "bridge_learning_events", "bridge_threshold_events",
    "bridge_egress_miss", "bridge_path", "bridge_reject", "prefills", "binds", "confirms",
    "bridge_ingress_miss", "bridge_eip_skip", "bridge_xfrm_skip", "bridge_ct_skip",
    "bridge_policy_skip", "wdma_reject",
    "ct_mib_bytes", "bridge_mib_bytes", "bridge_mib_packets",
)
BRIDGE6_RX = ("bridge_rx_hashed", "bridge_rx_unhashed")
BRIDGE_POST = ("bridge_post_learn4", "bridge_post_learn6", "bridge_post_rate4",
               "bridge_post_rate6", "bridge_post_cloned", "bridge_post_copied",
               "bridge_post_copy_failed", "bridge_egress_miss4", "bridge_rx_rate4", "bridge_rx_rate6")
BRIDGE_TOTALS = ("mib_read_bytes", "bridge_bytes", "bridge_packets")
PPE6_SETTINGS = ("5t_enabled", "bind_rate")
PPE_HEALTH = ("paused", "quarantine", "read_error")


def ppe6_snapshot():
    """Read the driver's summary only on request. No flow-table scan or MIB drain."""
    started = time.monotonic()
    engines = {}
    ingress = {}
    epoch = None
    expected = None
    interval_ms = None
    polling = None
    try:
        with Path("/sys/kernel/debug/hnat/accounting").open() as stream:
            node = os.fstat(stream.fileno())
            if stream.readline().strip() != "experimental_enabled=1":
                return None
            for line in stream:
                if line.startswith("ipv6_account_epoch="):
                    if epoch is not None:
                        return None
                    epoch = int(line.partition("=")[2])
                    if epoch <= 0:
                        return None
                    continue
                if line.startswith("ipv6_account_engines="):
                    if expected is not None:
                        return None
                    expected = int(line.partition("=")[2])
                    continue
                if line.startswith("ipv6_account_polling="):
                    value = line.partition("=")[2].strip()
                    if polling is not None or value not in ("0", "1"):
                        return None
                    polling = value == "1"
                    continue
                if line.startswith("poll_interval_ms="):
                    interval_ms = int(line.split()[0].partition("=")[2])
                    continue
                if line.startswith("poll_active_owned_slots_total="):
                    match = re.search(r"\bpoll_enabled=([01])\b", line)
                    if not match:
                        return None
                    polling = polling is not False and match[1] == "1"
                    continue
                if line.startswith("ipv6_bridge_rx_"):
                    values, fields = ingress, line.split()
                    keys = BRIDGE6_RX
                elif line.startswith("bridge_post_"):
                    values, fields = ingress, line.split()
                    keys = BRIDGE_POST
                elif line.startswith("ppe="):
                    engine, *fields = line.split()
                    values = engines.setdefault(int(engine[4:]), {})
                    keys = PPE6_COUNTERS + PPE6_SETTINGS + PPE_HEALTH + BRIDGE_TOTALS
                else:
                    continue
                for item in fields:
                    name, _, value = item.partition("=")
                    if name == "bind_rate" or name in PPE_HEALTH + BRIDGE_POST + BRIDGE_TOTALS:
                        key = name
                    elif name.startswith("ipv6_"):
                        key = name[5:]
                    else:
                        continue
                    if key in keys:
                        if key in values or not value.isdecimal():
                            return None
                        values[key] = int(value)
    except (OSError, ValueError):
        return None
    if not engines or not all("binds" in v for v in engines.values()):
        return None
    # Both kernels print the interval. Older 6.6 builds lack a poll summary.
    if expected is not None and (polling is None or len(engines) != expected
                                 or engines.keys() != set(range(expected))):
        return None
    if epoch is not None and (interval_ms is None or not all(
            all(key in row for key in PPE_HEALTH + PPE6_COUNTERS) for row in engines.values())):
        return None
    if interval_ms == 0:
        polling = False
    generation = node.st_dev, node.st_ino, epoch, expected, interval_ms
    return (started + time.monotonic()) / 2, engines, ingress, generation, polling


def ppe6_window(first, last):
    # These system-wide events may include unrelated devices and both
    # bridge hooks. Never add them to the WireGuard counters or rates.
    if not first or not last:
        return None
    start, before, old_rx, generation, old_polling = first
    end, after, new_rx, current, polling = last
    if end <= start or generation != current or before.keys() != after.keys():
        return None
    # Reject the entire PPE window on a partial reset or a change in the
    # per-engine schema/settings. Do not mix old and new accounting epochs.
    for old, new in [(old_rx, new_rx)] + [(before[i], after[i]) for i in before]:
        if old.keys() != new.keys() or any(
                new[k] != old[k] if k in PPE6_SETTINGS else new[k] < old[k]
                for k in old if k not in ("paused", "quarantine")):
            return None
    delta = {"scope": "system", "window_s": round(end - start, 3)}
    delta["epoch_verified"] = current[2] is not None
    # A PPE read failure is not specific to any one protocol. Keep the
    # independent learning/binding observations but do not infer zero bytes.
    degraded = (old_polling is False or polling is False or any(
        before[i].get("paused") or row.get("paused") or
        before[i].get("quarantine") or row.get("quarantine") or
        before[i].get("read_error") != row.get("read_error")
        for i, row in after.items()))
    delta["mib_degraded"] = degraded
    # Settings describe the final snapshot, never a sum across engines.
    delta["settings"] = {i: {k: row.get(k) for k in PPE6_SETTINGS} for i, row in after.items()}
    # This is the global sysctl only. A bridge can opt in independently.
    delta["global_bridge_nf_call_ip6tables"] = None
    with contextlib.suppress(OSError, ValueError):
        setting = Path("/proc/sys/net/bridge/bridge-nf-call-ip6tables").read_text().strip()
        if setting in ("0", "1"):
            delta["global_bridge_nf_call_ip6tables"] = int(setting)
    # The bridge hook observes TCP/UDP even without a valid PPE index.
    # These counters are host-wide.
    for key in BRIDGE6_RX:
        delta[key] = new_rx[key] - old_rx[key] if key in new_rx else None
    for key in PPE6_COUNTERS:
        # Check each engine before summing. Older kernels lack bridge fields.
        if degraded and "_mib_" in key:
            delta[key] = None
        elif all(key in row for row in after.values()):
            delta[key] = sum(row[key] - before[i][key] for i, row in after.items())
        else:
            delta[key] = None
    return delta


def ppe6_report(first, last):
    delta = ppe6_window(first, last)
    if delta is None:
        status = "unavailable" if not first or not last else "changed"
    elif delta["mib_degraded"]:
        status = "degraded"
    else:
        status = "stable" if delta["epoch_verified"] else "legacy"
    result = {"ppe_ipv6": delta, "ppe_ipv6_status": status}
    if delta is not None:
        # Same checked interval, but these counters cover both families.
        # Never present whole-system MIB bytes as tunnel or per-client usage.
        before, old_rx = first[1:3]
        after, new_rx = last[1:3]
        bridge = {"scope": "system", "window_s": delta["window_s"]}
        for key in BRIDGE_POST:
            bridge[key] = new_rx[key] - old_rx[key] if key in new_rx else None
        for key in BRIDGE_TOTALS:
            bridge[key] = None
            if not delta["mib_degraded"] and all(key in row for row in after.values()):
                bridge[key] = sum(row[key] - before[i][key] for i, row in after.items())
        result["ppe_bridge"] = bridge
    return result


def host_icmp4():
    # These Linux counters cover the entire network namespace. They cannot
    # be attributed to the tunnel, an individual reject or a particular app.
    try:
        with Path("/proc/net/snmp").open() as stream:
            for line in stream:
                if line.startswith("Icmp:"):
                    names, values = line.split(), next(stream, "").split()
                    if len(names) == len(values) and values[0] == "Icmp:":
                        return {k: int(v) for k, v in zip(names, values) if k in HOST_ICMP4_COUNTERS}
                    break
    except (OSError, ValueError):
        pass
    return {}


def link_stats():
    counters = {}
    for name in LINK_COUNTERS:
        with contextlib.suppress(OSError, ValueError):
            counters[name] = int(Path("/sys/class/net", DEV, "statistics", name).read_text())
    return counters


def wg_generation():
    with contextlib.suppress(OSError, ValueError):
        return int(Path("/sys/class/net", DEV, "wg_config_generation").read_text())
    return None


def wireguard_snapshot():
    # Authenticated source rejects occur before nft. Older kernels have no
    # family-specific counter. Never substitute generic rx_errors for it.
    root = Path("/sys/class/net", DEV)
    counters = {}
    for key in WG_COUNTERS:
        with contextlib.suppress(OSError, ValueError):
            counters[key] = int((root / ("wg_" + key)).read_text())
    try:
        up = bool(int((root / "flags").read_text(), 16) & 1)
        rows = run("wg", "show", DEV, "allowed-ips").splitlines()
        if len(rows) == 1:
            peer, *prefixes = rows[0].replace(",", " ").split()
            networks = frozenset(prefixes)
            if networks in ({PEER + "/32"}, {PEER + "/32", PEER6 + "/128"}):
                # Compare the live peer privately between samples. Never
                # emit its identity or conflate activation with connectivity.
                return counters, (peer, up, PEER6 + "/128" in networks)
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    return counters, None


def return_snapshot(index, interval=False):
    before = int(index.read_text())
    generation = wg_generation() if interval else None
    observed = {}

    def listing(chain):
        started = time.monotonic()
        text = (run("nft", "-a", "list", "chain", "inet", *chain) if chain else
                run("nft", "-a", "list", "table", "inet", TABLE))
        observed[chain] = (started + time.monotonic()) / 2
        return text

    table = listing(None)
    chains = [INPUT, FORWARD, POLICY]
    guard6 = bool(re.search(r"^\s*chain clients6\s*\{", table, re.M))
    if guard6:
        chains.append(POLICY6)
    entries = []
    pattern = re.compile(rf'counter packets (\d+) bytes (\d+).* comment "{TAG}([a-z0-9]+)"')
    for chain in [None] + chains:
        text = table if chain is None else listing(chain)
        for row in text.splitlines():
            if TAG not in row or not (match := pattern.search(row)):
                continue
            packets, size, name = match.groups()
            # Retain the predicate and handle only in memory, never in the output.
            key = name, row[:match.start()].strip(), row[match.end():].strip()
            entries.append((key, int(packets), int(size)))
    extra = ({"link": link_stats(), "host_icmp4": host_icmp4(), "ppe6": ppe6_snapshot()}
             if interval else {})
    extra["wireguard"], extra["peer"] = wireguard_snapshot()
    extra["guard6"] = guard6
    extra["proxy6"] = any(key[0] == "proxy6" for key, _, _ in entries)
    if interval:
        extra["generation"] = (generation, wg_generation())
    if int(index.read_text()) != before:
        raise RuntimeError("gateway changed during sample")
    return before, time.monotonic(), entries, observed, extra


def return_deltas(previous, current, ipv6):
    # IPv6 tags end in '6'. The shared forward/reverse drop counters
    # stay with the base rules, which exist before IPv6 is enabled.
    def family_rows(rows):
        return [row for row in rows if row[0][0].endswith("6") == ipv6]

    previous, current = family_rows(previous), family_rows(current)
    # Check every predicate and handle before summing. An increase on
    # another rule with the same tag can otherwise conceal a reset.
    if len(previous) != len(current):
        return None
    deltas = []
    for (old_key, old_packets, old_size), (key, packets, size) in zip(previous, current):
        if key != old_key or packets < old_packets or size < old_size:
            return None
        deltas.append((key, packets - old_packets, size - old_size))
    return deltas


def return_stats(seconds=0):
    """On-demand packet counts. A shared WG source has no client identity."""
    index = Path("/sys/class/net", DEV, "ifindex")
    if not index.exists():
        result = {"error": "inactive", "ipv6_active": False}
        # A Default WLAN can be bridged without a WireGuard peer.
        if seconds:
            first = ppe6_snapshot()
            if first:
                time.sleep(seconds)
            result.update(ppe6_report(first, ppe6_snapshot() if first else None))
        return result
    before, sampled, entries, observed, extra = return_snapshot(index, seconds)
    if seconds:
        start, previous, first, initial = sampled, entries, observed, extra
        time.sleep(seconds)
        after, sampled, entries, observed, extra = return_snapshot(index, seconds)
        if after != before or not entries:
            raise RuntimeError("gateway or counters changed during interval")
        if initial["peer"] and extra["peer"] and initial["peer"][0] != extra["peer"][0]:
            raise RuntimeError("gateway peer changed during interval")
        # Managed IPv6 may be added to the live IPv4 peer. New IPv6 rules
        # have no baseline. Preserve only independently comparable deltas.
        base = return_deltas(previous, entries, False)
        if not base:
            raise RuntimeError("counter replaced or reset during interval")
        v6_deltas = return_deltas(previous, entries, True)
        entries = base + (v6_deltas or [])
    counts = {}
    octets = {}
    for key, packets, size in entries:
        name, predicate, _ = key
        labels = [name]
        if name in ("deny", "deny6"):
            labels.append(deny_bucket(predicate) + name[4:])
        for label in labels:
            counts[label] = counts.get(label, 0) + packets
            octets[label] = octets.get(label, 0) + size
    # out/back count packets at fw4. Direct markers are decisions upstream
    # of fw4, not additional packets. SYN misses are a subset of unclassified
    # drops and include retries. Missing counters are not zero samples.
    fields = {
        "data": "data_input", "proxy": "proxy_input", "response": "proxy_reply",
        "dns": "dns", "dnsreply": "dns_reply",
        "out": "direct_forward", "back": "direct_reply", "deny": "policy_deny",
        "denydefault": "udp443_default_deny", "denylist": "udp443_list_deny",
        "denyother": "policy_deny_other",
        "syn": "direct_syn", "synack": "direct_synack", "unreachable": "port_unreachable_out",
        "source": "source_drop", "destination": "destination_drop",
        "protocol": "protocol_drop", "uplink": "uplink_drop",
        "unclassified": "unclassified_drop", "synmiss": "unclassified_syn",
        "mss": "mss_clamped",
    }
    result = {"index": before, "scope": "tunnel", "unit": "packets", "bytes": {},
              "sampled": sampled,
              "forward_drop": counts.get("forward"), "reverse_drop": counts.get("reverse")}
    peer = extra["peer"]
    result["ipv6_guard_installed"] = extra["guard6"]
    result["ipv6_active"] = (peer[1] and peer[2] and extra["guard6"] and extra["proxy6"]
                             if peer is not None else None)
    result["wireguard"] = {key: extra["wireguard"].get(key) for key in WG_COUNTERS}
    if seconds:
        result["window_s"] = round(sampled - start, 3)
        result["mbps"] = {}
        result.update(ppe6_report(initial["ppe6"], extra["ppe6"]))
        # A withdraw/re-enable cycle can preserve both endpoint snapshots,
        # the nft handles and the interface index. Keep raw counters visible
        # but suppress mixed IPv6 rates. Old kernels cannot prove continuity.
        versions = initial["generation"] + extra["generation"]
        known = peer is not None and initial["peer"] is not None
        if extra["generation"][0] != extra["generation"][1]:
            result["ipv6_active"] = None
        if (v6_deltas is None or (known and peer != initial["peer"]) or initial["guard6"] != extra["guard6"]
                or len(set(versions) - {None}) > 1):
            result["ipv6_window_consistent"] = False
        else:
            result["ipv6_window_consistent"] = True if known and None not in versions else None
        # Keep unavailable/reset counters distinct from an observed zero.
        for scope, keys in (("link", LINK_COUNTERS), ("host_icmp4", HOST_ICMP4_COUNTERS),
                            ("wireguard", WG_COUNTERS)):
            counters = extra[scope]
            result[scope] = {
                k: counters[k] - initial[scope][k]
                if k in counters and k in initial[scope] and counters[k] >= initial[scope][k] else None
                for k in keys
            }
    for family, suffix in (("v4", ""), ("v6", "6")):
        if "proxy" + suffix in counts or (suffix and extra["proxy6"]):
            result[family] = {label: counts.get(key + suffix) for key, label in fields.items()}
            result["bytes"][family] = {
                fields[k]: octets.get(k + suffix)
                for k in ("data", "proxy", "response", "out", "back", "deny", "denydefault", "denylist", "denyother")
            }
            if seconds:
                # Each nft listing is a separate read. Use its own measured
                # interval, not the requested sleep time or another chain's.
                rates = result["mbps"][family] = {}
                for name, chain in (("data", None), ("proxy", INPUT), ("response", None),
                                    ("out", FORWARD), ("back", FORWARD)):
                    elapsed = observed[chain] - first[chain]
                    size = octets.get(name + suffix)
                    if suffix and result["ipv6_window_consistent"] is False:
                        size = None
                    rates[fields[name]] = (round(size * 8 / (elapsed * 1_000_000), 6)
                                           if size is not None and elapsed > 0 else None)
    if "v4" in result and "pmtu" in counts:
        result["v4"]["frag_needed"] = counts["pmtu"]
    if "v4" in result and "directerr" in counts:
        result["v4"]["direct_unreachable"] = counts["directerr"]
    if "v6" in result:
        result["v6"]["tunnel_input"] = counts.get("ingress6")
        result["v6"]["packet_too_big"] = counts.get("pmtu6")
    return result


def verify_return():
    index = Path("/sys/class/net", DEV, "ifindex")
    before = int(index.read_text()) if index.exists() else None
    state = pairing()
    if not state["paired"] or not state["active"] or setting("mode") != "shared":
        return {"error": "inactive"}
    checks = LiveChecks()
    preflight(checks)
    ipv6 = (state.get("ipv6_active", state["ipv6"]) and
            managed_v6_source(installed=True, checks=checks) is not None)
    # Bind a Wi-Fi trial to the same configured peer even if procd recreates
    # the interface during a firewall reload. Never export key material.
    sample = return_counters(ipv6)
    if sample["index"] != before:
        raise RuntimeError("gateway changed during verification")
    # UCG SNAT merges the selected devices into one peer. Only the UCG
    # knows which client sent each flow. Never infer client success from
    # simultaneous increments, including increments in opposite directions.
    return {"connected": state["connected"], "sample": sample,
            "pair_id": state["pair_id"], "scope": "tunnel", "client_verified": None}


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
            or gateway_tables()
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
    elif sys.argv[1:] == ["guard-stats"]:
        print(json.dumps(guard_stats()))
    elif sys.argv[1:] == ["verify-return"]:
        print(json.dumps(verify_return()))
    elif sys.argv[1:] == ["return-stats"]:
        print(json.dumps(return_stats()))
    elif len(sys.argv) == 3 and sys.argv[1] == "return-stats":
        if not re.fullmatch(r"[1-9][0-9]?", sys.argv[2]) or int(sys.argv[2]) > 60:
            sys.exit("return-stats: specify an interval of 1 to 60 seconds")
        print(json.dumps(return_stats(int(sys.argv[2]))))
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
            # opkg can start the replacement while the old procd instance is
            # still deleting the link and rules. Do not consume respawns or
            # remove objects belonging to another instance.
            wait = sys.argv[1] == "serve" and setting("managed") == "1"
            deadline = time.monotonic() + 30
            while True:
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if not wait or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.2)
            if wait and (setting("enabled") != "1" or (CONFIG / "stop").exists()):
                return
            serve(
                Path.cwd() if sys.argv[1] == "pilot" else CONFIG,
                2400 if sys.argv[1] == "pilot" else 0,
            )
    else:
        sys.exit("usage: be14-gateway keygen | check | serve | pilot | status | guard-stats | verify-return | return-stats [seconds]")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError, subprocess.SubprocessError) as exc:
        sys.exit("be14-gateway: " + str(exc))
