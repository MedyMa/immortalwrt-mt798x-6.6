import json
import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import gateway as g


@contextmanager
def ns(net):
    with open("/proc/self/ns/net", "rb") as orig, open("/run/netns/" + net, "rb") as new:
        os.setns(new.fileno(), os.CLONE_NEWNET)
        try:
            yield
        finally:
            os.setns(orig.fileno(), os.CLONE_NEWNET)


def service():
    proc = subprocess.Popen([sys.executable, "-Bu", g.__file__, "serve"])
    for _ in range(150):
        if proc.poll() is not None:
            raise RuntimeError("worker unexpectedly exited")
        if "UP" in g.run("ip", "link", "show", g.DEV, optional=True):
            return proc
        time.sleep(0.1)
    raise RuntimeError("service startup timeout")


def request(udp=False, port=443, ipv6=False):
    with socket.socket(
        socket.AF_INET6 if ipv6 else socket.AF_INET,
        socket.SOCK_DGRAM if udp else socket.SOCK_STREAM,
    ) as s:
        s.settimeout(4)
        s.connect(("2606:4700:4700::1111" if ipv6 else "151.101.194.132", port))
        s.sendall(b"check")
        return s.recv(100)


def check_dns(address):
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    query = (
        os.urandom(2)
        + bytes.fromhex("01000001000000000000")
        + b"\x09downloads\x07openwrt\x03org\0\0\1\0\1"
    )
    for tcp in (False, True):
        with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as resolver:
            resolver.settimeout(6)
            resolver.connect((address, 53))
            if tcp:
                resolver.sendall(len(query).to_bytes(2, "big") + query)
                prefix = resolver.recv(2, socket.MSG_WAITALL)
                assert len(prefix) == 2
                size = int.from_bytes(prefix, "big")
                response = resolver.recv(size, socket.MSG_WAITALL)
                assert len(response) == size
            else:
                resolver.send(query)
                response = resolver.recv(4096)
            assert len(response) >= 12 and response[:2] == query[:2]
            assert response[2] & 0x80 and (response[3] & 0x0F) == 0
            assert int.from_bytes(response[6:8], "big") > 0
            assert socket.inet_aton("151.101.194.132") in response
            print("DNS", "TCP" if tcp else "UDP", "OK", len(response), flush=True)


if not Path("/work/.be14-lab").exists():
    sys.exit("VM only")
p = service()
try:
    assert g.PEER6 not in g.run("wg", "show", g.DEV, "allowed-ips")
    with ns("station"):
        for udp in (False, True):
            result = request(udp)
            print("Echo", udp, result)
            assert result == b"192.168.1.6:check"
        check_dns("223.5.5.5")
finally:
    g.status()
    p.terminate()
    assert p.wait(timeout=20) == 0
assert not g.handles()
assert g.DEV not in g.run("wg", "show", "interfaces").split()
print("PASS: cleanup")


def check_clear():
    assert not any(g.handles(c) for c in g.OWNED)
    assert g.DEV not in g.run("wg", "show", "interfaces").split()
    assert "table inet " + g.TABLE not in g.run("nft", "list", "tables").splitlines()


def refused(reason):
    try:
        g.check(Path.cwd())
    except RuntimeError as e:
        assert reason in str(e), str(e)
        print("PASS: refused", reason)
    else:
        raise AssertionError(reason)


check_clear()
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as occupied:
    occupied.bind(("0.0.0.0", g.PORT))
    refused("port already in use")
g.ip("route", "add", "blackhole", "10.222.254.0/24")
refused("tunnel subnet already in use")
g.ip("route", "del", "blackhole", "10.222.254.0/24")
Path("/tmp/acl").write_text("1")
refused("per-device ACL off")
Path("/tmp/acl").write_text("0")
g.ip("link", "add", g.DEV, "type", "bridge")
refused("existing gateway objects")
assert Path("/sys/class/net", g.DEV).exists()
g.ip("link", "del", g.DEV)
check_clear()
p = service()
with ns("ucg"):
    # The old remote key is unchanged but the router lost its ephemeral state.
    g.ip("link", "set", "wc", "down")
    g.ip("link", "set", "wc", "up")
    for dst in ("151.101.194.132", "223.5.5.5"):
        g.ip("route", "replace", dst + "/32", "dev", "wc", "table", "222")
with ns("station"):
    assert request() == b"192.168.1.6:check"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"wrong port", ("151.101.194.132", 444))
time.sleep(1)
assert "counter packets 1 bytes 38 drop" in g.run(
    "nft", "list", "chain", "inet", g.TABLE, "clients"
)
print("PASS: blocked unexpected destination port")
g.nft("flush chain inet fw4 input")
assert p.wait(timeout=18) != 0
check_clear()
print("PASS: removed after firewall change")
g.nft("add rule inet fw4 input ct state established,related accept")
g.nft("add rule inet fw4 input icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept")
Path("/tmp/mode").write_text("shared")
Path("/tmp/ipv6").write_text("1")
g.ip("-6", "route", "add", "blackhole", "fd42:be14:222::/64")
refused("IPv6 tunnel subnet already in use")
g.ip("-6", "route", "del", "blackhole", "fd42:be14:222::/64")
g.ip("-6", "rule", "del", "priority", "999")
refused("missing PassWall IPv6 policy route")
g.ip("-6", "rule", "add", "priority", "999", "fwmark", g.MARK, "table", "999")
g.check(Path.cwd())
p = service()
with ns("ucg"):
    g.ip("link", "set", "wc", "down")
    g.ip("link", "set", "wc", "up")
    g.ip("-6", "route", "replace", "default", "dev", "wc", "table", "222")
    g.ip("route", "replace", "151.101.194.132/32", "dev", "wc", "table", "222")
before = g.return_counters(True)
with ns("station"):
    assert request(port=8443) == b"192.168.1.6:check"
assert g.return_counters(True) == before
with ns("station"):
    assert request() == b"192.168.1.6:check"
after = g.return_counters(True)
assert after["v4_proxy"] > before["v4_proxy"] and after["v4_response"] > before["v4_response"], (
    after
)
assert after["v6_proxy"] == before["v6_proxy"]
print("PASS: only forwarded proxy requests and replies count, no direct or idle sessions")
g.status()
assert "counter packets 0 bytes 0 accept" not in next(
    line
    for line in g.run("nft", "list", "chain", "inet", *g.INPUT).splitlines()
    if g.TAG + 'proxy"' in line
)
print("PASS: shared direct + proxy")
assert g.PEER6 + "/128" in g.run("wg", "show", g.DEV, "allowed-ips")
with ns("station"):
    for udp, dest_port in [(False, 443), (True, 443), (False, 8443)]:
        echo = request(udp, dest_port, ipv6=True)
        print("IPv6 echo", udp, dest_port, echo)
        assert echo == b"2001:db8:1::6:check"
before_dns = g.return_counters(True)
assert before_dns["v6_proxy"] > 0 and before_dns["v6_response"] > 0, before_dns
with ns("station"):
    check_dns(g.DNS6)
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as denied:
        denied.sendto(b"not allowed", ("fd88::9", 443))
time.sleep(0.3)
assert g.return_counters(True) == before_dns
print("PASS: DNS excluded from IPv6 proxy observations")
assert "counter packets 1 bytes 59 drop" in g.run(
    "nft", "list", "chain", "inet", g.TABLE, "clients6"
)
for chain, label in [(g.INPUT, "proxy6"), (g.FORWARD, "out6"), (g.INPUT, "dns6")]:
    line = next(
        r for r in g.run("nft", "list", "chain", "inet", *chain).splitlines() if g.TAG + label in r
    )
    assert "counter packets 0 " not in line, line
assert "counter packets 0 bytes 0 accept" not in g.run(
    "nft", "list", "chain", "inet", g.TABLE, "forward"
)
print("PASS: IPv6 WireGuard SNAT, TCP/UDP TPROXY, direct, DNS and private destination drop")
# Native Default without a test VLAN. Match one client, never the R4 uplink.
# Local mock services are the only destinations, even for DNS.
g.ip("netns", "add", "native")
g.ip("link", "add", "ap0", "type", "veth", "peer", "name", "eth0", "netns", "native")
g.ip("link", "set", "ap0", "master", "br-wan")
g.ip("link", "set", "ap0", "up")
with ns("native"):
    g.ip("link", "set", "lo", "up")
    g.ip("link", "set", "eth0", "address", "02:11:00:00:bb:55")
    g.ip("link", "set", "eth0", "up")
    g.ip("addr", "add", "192.168.1.163/24", "dev", "eth0")
    g.ip("route", "add", "default", "via", g.ROUTER)
    g.ip("-6", "addr", "add", "2001:db8:1::163/64", "dev", "eth0", "nodad")
    g.ip("-6", "route", "add", "default", "via", "2001:db8:1::1")
with ns("ucg"):
    g.ip("rule", "add", "priority", "99", "iif", "port6", "from", "192.168.1.163", "lookup", "222")
    g.ip(
        "-6",
        "rule",
        "add",
        "priority",
        "99",
        "iif",
        "port6",
        "from",
        "2001:db8:1::163",
        "lookup",
        "222",
    )
    g.ip("route", "replace", "223.5.5.5/32", "dev", "wc", "table", "222")
    g.nft('add rule ip ucg nat oifname "wc" ip saddr 192.168.1.163 counter snat to 10.222.254.2')
    g.nft(
        'add rule ip6 ucg nat oifname "wc" ip6 saddr 2001:db8:1::163 counter snat to fd42:be14:222::2'
    )
baseline = g.verify_return()
assert baseline["connected"]
with ns("native"):
    check_dns("223.5.5.5")
assert g.verify_return() == baseline
with ns("native"):
    for udp in (False, True):
        assert request(udp) == b"192.168.1.6:check"
        assert request(udp, ipv6=True) == b"2001:db8:1::6:check"
    for family in (False, True):
        assert request(port=8443, ipv6=family).endswith(b":check")
with ns("ucg"):
    assert "02:11:00:00:bb:55" in g.ip("neigh", "show", "192.168.1.163", "dev", "port6")
verified = json.loads(g.run(sys.executable, "-B", g.__file__, "verify-return"))
assert verified["connected"]
for item in ("v4_proxy", "v4_response", "v6_proxy", "v6_response"):
    assert verified["sample"][item] > baseline["sample"][item], item
print(
    "PASS: native Default, original client MAC, one-device UCG policy, dual-stack proxy and direct, verify-return CLI"
)
subprocess.run(["/bin/sh", "/work/lan-model.sh"], check=True)
with ns("phone"):
    assert request() == b"192.168.1.6:check"
    assert request(port=8443) == b"192.168.1.6:check"
with ns("ucg"):
    assert "02:11:00:00:aa:55" in g.ip("neigh", "show", "192.168.2.104", "dev", "vlan223")
print("PASS: original LAN MAC at simulated UCG, TPROXY and direct")
g.nft("flush chain inet passwall PSW_MANGLE_V6")
with ns("station"), socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
    s.settimeout(0.5)
    assert s.connect_ex(("2606:4700:4700::1111", 8443)) != 0
print("PASS: no direct IPv6 connection through an empty PassWall chain")
g.nft("flush chain inet passwall PSW_MANGLE")
with ns("station"), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.7)
    assert s.connect_ex(("151.101.194.132", 8443)) != 0
print("PASS: no direct connection through an empty PassWall chain")
g.nft("delete table inet passwall")
assert p.wait(timeout=18) != 0
check_clear()
print("PASS: removed after PassWall shutdown")
