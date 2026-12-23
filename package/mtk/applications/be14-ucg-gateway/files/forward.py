#!/usr/bin/python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""MT7988 native forwarding, optional isolated TOPS backhaul and hardware evidence."""

import contextlib
import errno
import fcntl
import ipaddress
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

HNAT = Path("/sys/kernel/debug/hnat")
NET = Path("/sys/class/net")
WAN = "br-wan"
BR, VLAN, VX, LINK = "br-r4ucg", "r4tag222", "r4vx222", "r4backhaul"
LOCAL, REMOTE = "192.168.253.1", "192.168.253.2"


def ip(*args):
    return subprocess.check_output(["ip", *args], text=True, timeout=6).strip()


def read(file):
    try:
        return file.read_text().strip()
    except OSError:
        return ""


def index(name):
    return int(read(NET / name / "ifindex") or 0)


def engine():
    mark = read(HNAT / "passwall")
    return {
        "ppe": read(HNAT / "hook_toggle") == "enabled",
        "policy": mark == str(0x50005731),
        "mcu": any(
            ready(json.loads(read(f) or "{}"))
            for f in Path("/sys/bus/platform/drivers/mediatek,npu").glob("*/npu/mcu/state")
        ),
    }


def ready(state):
    return (
        state.get("schema") == 1
        and state.get("firmware_ready") is True
        and state.get("mcu_alive") is True
        and type(state.get("registered_tunnel_types")) is int
        and 0 < state["registered_tunnel_types"] <= 32
    )


def proof(s, device):
    """Join by live ifindex and tunnel generation. Never count setup events."""
    d, t = s.get("flow_diagnostics", {}), s.get("tunnels", {})
    npu = s.get("npu", {})
    if not (
        device > 0
        and s.get("schema") == 4
        and npu.get("coverage") == "complete"
        and npu.get("firmware_ready") is True
        and npu.get("mcu_alive") is True
        and t.get("coverage") == "complete"
        and d.get("schema") == 1
        and d.get("source") == "hnat_owner_ledger"
        and d.get("available") is True
        and d.get("collection_enabled") is True
        and d.get("read_coverage") == "complete"
    ):
        return "unavailable"
    synced = {
        (v["index"], v["generation"])
        for v in t["entries"]
        if v["ifindex"] == device and v["protocol"] == "vxlan" and v["synchronized"] is True
    }
    if not synced:
        return "no_sync"
    verified = [
        f
        for f in d["entries"]
        if f.get("binding_verified") is True
        and f.get("npu_path") is True
        and (f.get("tunnel"), f.get("tunnel_generation")) in synced
    ]
    for f in verified:
        if f.get("hardware_count_available") is True and all(
            re.fullmatch(r"[1-9][0-9]*", str(f.get(k))) for k in ("hardware_packets", "hardware_bytes")
        ):
            return "hardware_traffic"
    return "bound" if verified else "no_binding"


def status():
    result = dict(**engine(), wireguard="software", backhaul="inactive")
    dev = index(VX)
    if dev:
        result["backhaul"] = "unavailable"
        with contextlib.suppress(OSError, subprocess.SubprocessError, KeyError, TypeError, ValueError):
            doc = json.loads(subprocess.check_output(["/usr/bin/mtk-tops-status"], timeout=6))
            if index(VX) == dev:
                result["backhaul"] = proof(doc, dev)
    return result


def counts(text, addr):
    # ABI v1 original CT tuple plus direction, v2 can also carry wire-order bridge rows.
    header, *rows = text.splitlines()
    kind, ms, total, packets, skipped, missed, reads, skips = header.split()
    if kind not in ("ppe-delta-v1", "ppe-delta-v2") or not all(
        v.isdecimal() for v in (ms, total, packets, skipped, missed, reads, skips)
    ):
        raise ValueError("unsupported sample")
    result = {
        "up": 0,
        "down": 0,
        "bridge": 0,
        "packets": 0,
        "ms": int(ms),
        "unassigned": int(skipped),
        "missed": int(missed),
    }
    b, p = int(skipped), int(skips)
    for row in rows:
        src, dst, sp, dp, proto, di, size, n = row.split()
        if (
            proto not in ("6", "17")
            or di not in ("0", "1", "2")
            or (di == "2" and kind != "ppe-delta-v2")
            or not all(v.isdecimal() for v in (size, n, sp, dp))
        ):
            raise ValueError("malformed sample")
        b += int(size)
        p += int(n)
        if addr not in (src, dst) or src == dst:
            continue
        result["up" if (src == addr) != (di == "1") else "down"] += int(size)
        if di == "2":
            result["bridge"] += int(size)
        result["packets"] += int(n)
    if (int(total), int(packets)) != (b, p) or not int(reads):
        raise ValueError("incomplete sample")
    return result


def sample(addr):
    addr = str(ipaddress.IPv4Address(addr))
    if not re.fullmatch(r"192\.168\.(1|2|222)\.\d+", addr) or addr.split(".")[-1] in ("0", "255"):
        raise ValueError("require a local client")
    # One short-lived non-preempting reader. No counter reset or packet sampling.
    with (HNAT / "flow_deltas").open("r") as fd:
        fcntl.ioctl(fd, 0x5277)  # _IO('R', 0x77), include verified bridge tuples
        time.sleep(2)
        return counts(fd.read(262144), addr)


def prerequisites():
    if (
        not (NET / WAN / "brif/eth2").exists()
        or read(NET / WAN / "bridge/vlan_filtering") != "0"
        or "192.168.1.6/24" not in ip("-4", "addr", "show", "dev", WAN).split()
        or any(index(d) for d in (BR, VLAN, VX))
        or ip("-4", "route", "show", "192.168.222.0/24")
        or any(
            v["linkinfo"]["info_data"]["id"] == 222
            for v in json.loads(ip("-j", "-d", "link", "show", "type", "vlan"))
        )
    ):
        raise RuntimeError("uplink mismatch or VLAN 222 already in use")
    check_link()
    if json.loads(ip("-j", "link", "show", "type", "vxlan")):
        raise RuntimeError("another VXLAN interface exists")


def check_link():
    # Dedicated point-to-point link only. No tunnel socket on the WAN.
    info = json.loads(ip("-j", "-4", "addr", "show", "dev", LINK))[0]
    if (
        "UP" not in info["flags"]
        or info.get("master")
        or info["mtu"] < 1550
        or [(i["local"], i["prefixlen"]) for i in info["addr_info"]] != [(LOCAL, 30)]
        or ip("-4", "route", "get", REMOTE).split()[:3] != [REMOTE, "dev", LINK]
        or ip("route", "show", "default", "dev", LINK)
    ):
        raise RuntimeError("require a dedicated isolated /30 link, MTU >= 1550")


def remove(name, original):
    if original and index(name) == original:
        ip("link", "del", "dev", name)


def backhaul():
    # The in-kernel nf_hnat hooks perform admission and learning. The bridge
    # stays on the same L2 path if a flow is ineligible or the NPU goes away.
    stop = False

    def finish(*_):
        nonlocal stop
        stop = True

    for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(sig, finish)
    prerequisites()
    owned = {LINK: index(LINK), WAN: index(WAN)}
    with contextlib.ExitStack() as stack:

        def create(name, kind, *args, parent=None):
            ip("link", "add", *(["link", parent] if parent else []), "name", name, "type", kind, *args)
            owned[name] = index(name)
            stack.callback(remove, name, owned[name])
            flag = Path("/proc/sys/net/ipv6/conf", name, "disable_ipv6")
            if flag.exists():
                flag.write_text("1")

        create(BR, "bridge")
        create(VLAN, "vlan", "id", "222", parent=WAN)
        create(
            VX,
            "vxlan",
            "id",
            "222",
            "dev",
            LINK,
            "local",
            LOCAL,
            "remote",
            REMOTE,
            "dstport",
            "4789",
            "nolearning",
            "ttl",
            "1",
        )
        for port in (VLAN, VX):
            ip("link", "set", port, "master", BR, "up")
        ip("link", "set", BR, "up")
        print("active", BR, "VXLAN 222 -> VLAN 222", flush=True)
        while not stop:
            time.sleep(2)
            if stop:
                break
            if any(index(d) != i or not i for d, i in owned.items()) or {
                v.name for v in (NET / BR / "brif").iterdir()
            } != {VLAN, VX}:
                raise RuntimeError("bridge changed")
            check_link()


def main(args):
    os.umask(0o077)
    if args == ["status"]:
        print(json.dumps(status()))
    elif len(args) == 2 and args[0] == "sample":
        print(json.dumps(sample(args[1])))
    elif args == ["backhaul"]:
        with Path("/var/run/be14-forward.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            backhaul()
    else:
        sys.exit("usage: be14-forward status | sample CLIENT_IP | backhaul")


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except OSError as exc:
        sys.exit(
            "sample unavailable" if exc.errno in (errno.EBUSY, errno.ENODATA, errno.ESTALE) else str(exc)
        )
    except (ValueError, RuntimeError, subprocess.SubprocessError, KeyError, IndexError) as exc:
        sys.exit("be14-forward: " + str(exc))
