#!/usr/bin/python3
"""Single DHCP client behind a temporary VLAN. No persistent network changes."""

import ipaddress
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEV = "r4pilot222"
HOST = "downloads.openwrt.org"
FILE = "/releases/24.10.5/targets/mediatek/filogic/openwrt-24.10.5-mediatek-filogic-bananapi_bpi-r4-squashfs-sysupgrade.itb"
GW = "192.168.222.1"
NET = ipaddress.ip_network("192.168.222.0/24")


def cmd(*args, data=None):
    return subprocess.check_output(args, text=True, input=data, timeout=10).strip()


def ip(s):
    return cmd("ip", *s.split())


def execute(task, dst):
    if task == "dns":
        import socket
        import struct

        header = os.urandom(2)
        q = (
            header
            + bytes.fromhex("01000001000000000000")
            + b"\x09downloads\x07openwrt\x03org\x00\x00\x01\x00\x01"
        )
        for tcp in (False, True):
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
                sock.settimeout(6)
                sock.connect(("223.5.5.5", 53))
                sock.sendall((struct.pack("!H", len(q)) if tcp else b"") + q)
                if tcp:
                    (length,) = struct.unpack("!H", sock.recv(2, socket.MSG_WAITALL))
                    r = sock.recv(length, socket.MSG_WAITALL)
                else:
                    r = sock.recv(4096)
                if (
                    len(r) < 12
                    or r[:2] != header
                    or not r[2] & 128
                    or r[3] & 15
                    or not int.from_bytes(r[6:8], "big")
                ):
                    raise RuntimeError("DNS response")
                print("DNS", "TCP" if tcp else "UDP", "OK", len(r), flush=True)
        return
    if task not in ("head", "bulk", "direct"):
        raise ValueError("request")
    args = [
        "curl",
        "-q",
        "-4",
        "--noproxy",
        "*",
        "--resolve",
        f"{HOST}:443:{dst}",
        "--connect-timeout",
        "12",
        "--max-time",
        "100",
        "--limit-rate",
        "2m" if len(sys.argv) > 3 else "256k",
        "-sS",
        "-o",
        "/dev/null",
        "-w",
        "%{response_code} %{size_download} %{time_total}",
    ]
    if task != "bulk":
        args.append("-I")
    result = subprocess.run(
        args + ["https://" + HOST + FILE], text=True, timeout=105, capture_output=True, check=False
    )
    print(time.strftime("%T"), task, "curl", result.returncode, result.stdout[:55], flush=True)
    if result.returncode or result.stdout.split()[:2] != ["200", "17301812" if task == "bulk" else "0"]:
        raise RuntimeError("download")


def child(parent, dst, mode):
    os.unshare(os.CLONE_NEWNET)
    if any(
        os.stat(f"/proc/{pid}/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino
        for pid in (1, parent)
    ):
        raise RuntimeError("namespace")
    for name in ("default", "all"):
        Path("/proc/sys/net/ipv6/conf/" + name + "/disable_ipv6").write_text("1")
    Path("/proc/sys/net/ipv4/ip_forward").write_text("0")
    cmd(
        "nft",
        "-f",
        "-",
        data="""table inet pilot {
 chain input {
  type filter hook input priority 0; policy drop;
  iifname "lo" accept
  ct state established,related accept
  udp sport 67 udp dport 68 accept
  iifname "peer" ip saddr 192.168.253.1 ip daddr 192.168.253.2 udp dport 4789 accept
 }
}""",
    )
    ip("link set lo up")
    print("ready", flush=True)
    if sys.stdin.readline().strip() != "start":
        return
    if mode == "tops":
        ip("link set peer mtu 1550 up")
        ip("address add 192.168.253.2/30 dev peer")
        ip(
            "link add "
            + DEV
            + " type vxlan id 222 dev peer local 192.168.253.2 remote 192.168.253.1 dstport 4789 nolearning ttl 1"
        )
    entry = json.loads(ip("-j -d link show dev " + DEV))[0]
    if (mode == "tagged" and entry["linkinfo"]["info_data"]["id"] != 222) or ip("-4 route show default"):
        raise RuntimeError("wrong VLAN")
    ip("link add br-pilot address " + entry["address"] + " type bridge")
    ip("link set " + DEV + " master br-pilot")
    ip("link set " + DEV + " up")
    ip("link set br-pilot up")
    with tempfile.TemporaryDirectory(dir="/tmp") as d:
        hook = Path(d, "hook")
        hook.write_text(
            '#!/bin/sh\ncase "$1" in bound|renew) printf "%s %s %s" "$ip" "$subnet" "$router" > "$gw_lease_file.new" && mv "$gw_lease_file.new" "$gw_lease_file";; esac\n'
        )
        hook.chmod(0o700)
        lease = Path(d, "lease")
        proc = subprocess.Popen(
            [
                "udhcpc",
                "-p",
                d + "/pid",
                "-n",
                "-f",
                "-R",
                "-t",
                "4",
                "-T",
                "2",
                "-i",
                "br-pilot",
                "-s",
                str(hook),
                "-x",
                "hostname:R4-GW-" + mode,
            ],
            stdout=subprocess.DEVNULL,
            env=dict(os.environ, gw_lease_file=str(lease)),
        )
        try:
            for _ in range(100):
                if lease.exists() or proc.poll() is not None:
                    break
                time.sleep(0.1)
            addr, mask, gateway = lease.read_text().split()
            network, router = (
                (ipaddress.ip_network("192.168.1.0/24"), "192.168.1.1")
                if mode == "native"
                else (NET, GW)
            )
            if (
                ipaddress.ip_address(addr) not in network
                or mask != "255.255.255.0"
                or gateway != router
                or addr in ("192.168.1.6", router)
            ):
                raise RuntimeError("unexpected lease")
            ip("addr add " + addr + "/24 dev br-pilot")
            ip("route add default via " + router)
            print("CLIENT", addr, entry["address"], "TARGET", dst, flush=True)
            while proc.poll() is None and lease.read_text().split()[0] == addr:
                line = sys.stdin.readline().strip()
                if not line or line == "stop":
                    break
                try:
                    execute(line, dst)
                except (ValueError, RuntimeError, OSError, subprocess.SubprocessError) as exc:
                    print("ERROR", type(exc).__name__, flush=True)
                print("DONE", line, flush=True)
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=4)
            if mode == "tops":
                print("released", flush=True)
                sys.stdin.readline()


def main(dst):
    if not ipaddress.IPv4Address(dst).is_global:
        raise ValueError("public test destination required")
    if (
        "192.168.1.6/24" not in ip("-4 addr show br-wan")
        or not Path("/sys/class/net/br-wan/brif/eth2").exists()
    ):
        raise RuntimeError("unexpected uplink")
    if any(i["linkinfo"]["info_data"]["id"] == 222 for i in json.loads(ip("-j -d link show type vlan"))):
        raise RuntimeError("VLAN already in use")
    if ip("-4 route show 192.168.222.0/24"):
        raise RuntimeError("route exists")
    with subprocess.Popen(
        [sys.executable, "-Bu", __file__, "child", dst],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    ) as p:
        try:
            if p.stdout.readline() != "ready\n":
                raise RuntimeError("isolation failed")
            mac = "02:" + os.urandom(5).hex(":")
            ip(f"link add link br-wan name {DEV} netns {p.pid} address {mac} type vlan id 222")
            print("start", file=p.stdin, flush=True)
            end = time.monotonic() + 2400
            for line in p.stdout:
                print(line.strip(), flush=True)
                if not line.startswith(("CLIENT", "DONE")):
                    continue
                job = Path("request")
                while not job.exists() and time.monotonic() < end and p.poll() is None:
                    time.sleep(0.5)
                if not job.exists():
                    break
                task = job.read_text().strip()
                job.unlink()
                print(task, file=p.stdin, flush=True)
        finally:
            p.stdin.close()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.terminate()
                p.wait(timeout=4)


def automatic(mode, dst):
    import contextlib

    if mode not in ("native", "tops") or not ipaddress.IPv4Address(dst).is_global:
        raise ValueError("mode or destination")
    if not Path("/sys/class/net/br-wan/brif/eth2").exists() or "192.168.1.6/24" not in ip(
        "-4 addr show br-wan"
    ):
        raise RuntimeError("wrong uplink")
    tops = mode == "tops"
    side = "r4backhaul" if tops else "r4clienttest"
    if Path("/sys/class/net", side).exists() or (tops and ip("-4 route show 192.168.253.0/30")):
        raise RuntimeError("lab objects exist")
    if tops and "table inet r4labvx" in cmd("nft", "list", "tables"):
        raise RuntimeError("lab table exists")
    with contextlib.ExitStack() as stack:
        p = stack.enter_context(
            subprocess.Popen(
                [sys.executable, "-Bu", __file__, "child", dst, mode],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            )
        )

        def finish(proc):
            if proc.poll() is None:
                proc.terminate()
                proc.wait(timeout=15)

        stack.callback(finish, p)
        if p.stdout.readline() != "ready\n":
            raise RuntimeError("no child")
        name = "peer" if tops else DEV
        mac = "02:" + os.urandom(5).hex(":")
        ip(f"link add {side} type veth peer name {name} address {mac} netns {p.pid}")
        Path("/proc/sys/net/ipv6/conf", side, "disable_ipv6").write_text("1")
        if tops:
            ip(f"link set {side} mtu 1550 up")
            ip(f"address add 192.168.253.1/30 dev {side}")
            cmd(
                "nft",
                "-f",
                "-",
                data="""create table inet r4labvx
add chain inet r4labvx allow { type filter hook input priority -5; policy accept; }
add rule inet r4labvx allow iifname "r4backhaul" ip saddr 192.168.253.2 ip daddr 192.168.253.1 udp dport 4789 accept
add rule inet r4labvx allow iifname "r4backhaul" drop
insert rule inet fw4 input iifname "r4backhaul" ip saddr 192.168.253.2 ip daddr 192.168.253.1 udp dport 4789 counter accept comment "r4lab-vx-222"
""",
            )

            def undo():
                for line in cmd("nft", "-a", "list", "chain", "inet", "fw4", "input").splitlines():
                    if 'comment "r4lab-vx-222"' in line and 'iifname "r4backhaul"' in line:
                        cmd("nft", "delete", "rule", "inet", "fw4", "input", "handle", line.split()[-1])
                cmd("nft", "delete", "table", "inet", "r4labvx")

            stack.callback(undo)
            worker = stack.enter_context(subprocess.Popen(["/usr/sbin/be14-forward", "backhaul"]))
            stack.callback(finish, worker)
            time.sleep(1)
            if worker.poll() is not None or not Path("/sys/class/net/br-r4ucg/brif/r4vx222").exists():
                raise RuntimeError("backhaul failed")
        else:
            ip("link set " + side + " master br-wan up")
        print("start", file=p.stdin, flush=True)
        answer = p.stdout.readline().strip()
        print(mode, answer, flush=True)
        if not answer.startswith("CLIENT"):
            raise RuntimeError("lease failed")
        for task in ("dns", "head", "bulk"):
            print(task, file=p.stdin, flush=True)
            while True:
                line = p.stdout.readline().strip()
                if not line or line.startswith("ERROR"):
                    raise RuntimeError("failed " + task)
                print(line, flush=True)
                if line.startswith("DONE"):
                    break
            if tops:
                print(cmd("/usr/sbin/be14-forward", "status"), flush=True)
        print("stop", file=p.stdin, flush=True)
        if tops:
            if p.stdout.readline().strip() != "released":
                raise RuntimeError("DHCP release failed")
            finish(worker)
            if worker.returncode:
                raise RuntimeError("unexpected backhaul exit")
            print("exit", file=p.stdin, flush=True)
        p.wait(timeout=6)
        if p.returncode:
            raise RuntimeError("child failed")
    print("PASS", mode, flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "child":
        child(os.getppid(), sys.argv[2], sys.argv[3] if len(sys.argv) > 3 else "tagged")
    elif sys.argv[1] in ("native", "tops"):
        automatic(sys.argv[1], sys.argv[2])
    else:
        main(sys.argv[1])
