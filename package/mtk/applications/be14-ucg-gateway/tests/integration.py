import os
import socket
import subprocess
import sys
import time
from contextlib import contextmanager
from pathlib import Path

import gateway as g
import pilot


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


def request(udp=False, port=443):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if udp else socket.SOCK_STREAM) as s:
        s.settimeout(4)
        s.connect(("151.101.194.132", port))
        s.sendall(b"check")
        return s.recv(100)


if not Path("/work/.be14-lab").exists():
    sys.exit("VM only")
p = service()
try:
    with ns("station"):
        for udp in (False, True):
            result = request(udp)
            print("Echo", udp, result)
            assert result == b"192.168.1.6:check"
        pilot.execute("dns", None)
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
assert "counter packets 1 bytes 38 drop" in g.run("nft", "list", "chain", "inet", g.TABLE, "clients")
print("PASS: blocked unexpected destination port")
g.nft("flush chain inet fw4 input")
assert p.wait(timeout=18) != 0
check_clear()
print("PASS: removed after firewall change")
g.nft("add rule inet fw4 input ct state established,related accept")
Path("/tmp/mode").write_text("shared")
p = service()
with ns("ucg"):
    g.ip("link", "set", "wc", "down")
    g.ip("link", "set", "wc", "up")
    g.ip("route", "replace", "151.101.194.132/32", "dev", "wc", "table", "222")
with ns("station"):
    assert request(port=8443) == b"192.168.1.6:check"
    assert request() == b"192.168.1.6:check"
g.status()
assert "counter packets 0 bytes 0 accept" not in g.run(
    "nft", "list", "chain", "inet", g.TABLE, "forward"
)
assert "counter packets 0 bytes 0 accept" not in next(
    line
    for line in g.run("nft", "list", "chain", "inet", *g.INPUT).splitlines()
    if g.TAG + "proxy" in line
)
print("PASS: shared direct + proxy")
subprocess.run(["/bin/sh", "/work/lan-model.sh"], check=True)
with ns("phone"):
    assert request() == b"192.168.1.6:check"
    assert request(port=8443) == b"192.168.1.6:check"
with ns("ucg"):
    assert "02:11:00:00:aa:55" in g.ip("neigh", "show", "192.168.2.104", "dev", "vlan223")
print("PASS: original LAN MAC at simulated UCG, TPROXY and direct")
g.nft("flush chain inet passwall PSW_MANGLE")
with ns("station"), socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    s.settimeout(0.7)
    assert s.connect_ex(("151.101.194.132", 8443)) != 0
print("PASS: no direct connection through an empty PassWall chain")
g.nft("delete table inet passwall")
assert p.wait(timeout=18) != 0
check_clear()
print("PASS: removed after PassWall shutdown")
