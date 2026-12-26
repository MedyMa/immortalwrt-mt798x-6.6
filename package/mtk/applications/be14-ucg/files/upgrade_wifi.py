"""One protected Default trial, only after S16 parked a restored group on LAN."""
import http.client
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time


WAIT = 240
INTERVAL = 8
TRIAL_WAIT = 70  # rpcd owns the independent 100 s rollback timer
STOP = Path("/etc/be14-gateway/stop")
TRANSIENT = (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError)


def generation():
    # Never move the radios after the owner has edited the restored setup.
    paths = ("wireless", "be14_ucg", "be14_gateway", "network", "dhcp")
    stats = (Path("/etc/config", name).stat() for name in paths)
    return tuple((s.st_ino, s.st_ctime_ns, s.st_mtime_ns) for s in stats)


def internet():
    # Check actual DNS and certificate-verified HTTPS. No credentials, redirects
    # or downloads. An unavailable IPv6 uplink must not veto working IPv4.
    context = ssl.create_default_context()
    for host in ("www.baidu.com", "www.qq.com"):
        try:
            address = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)[0][4]
            with socket.create_connection(address, timeout=3) as raw:
                with context.wrap_socket(raw, server_hostname=host) as tls:
                    tls.sendall(f"HEAD / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                    with http.client.HTTPResponse(tls) as reply:
                        reply.begin()
                        if 200 <= reply.status < 400:
                            return True
        except (OSError, http.client.HTTPException, IndexError):
            continue
    return False


def dhcp_ready(address):
    local = socket.inet_aton(address)[::-1].hex().upper() + ":0043"
    with Path("/proc/net/udp").open() as rows:
        for row in rows:
            fields = row.split(None, 2)
            if len(fields) >= 2 and fields[1] in ("00000000:0043", local):
                return True
    return False


def ready(g, switched, sample):
    cfg = g.wifi.ubus("uci", "get", {"config": "be14_ucg", "section": "main"})["values"]
    if cfg.get("enabled") not in ("1", "true", "on", "yes", "enabled") or STOP.exists():
        return False
    settings = g.wifi.ubus("uci", "get", {"config": "be14_gateway", "section": "main"})["values"]
    if (settings.get("enabled"), settings.get("managed"), settings.get("mode"),
            settings.get("backhaul")) != ("1", "1", "shared", "0"):
        return False
    # A silent IPv6 tunnel is valid. Losing the configured family is not.
    if settings.get("ipv6") == "1" and "v6_proxy" not in sample:
        return False
    # verify-return also checks live routing, TPROXY listeners, rules and peer.
    # Require a current worker, not just a surviving WireGuard interface.
    stats = json.loads(g.run([g.GATEWAY, "guard-stats"]))
    if (not stats.get("running") or stats["running"] != stats.get("installed")
            or stats.get("total_rounds", 0) < 1):
        return False
    if switched:
        # r24 installs this DNS rule only after the APs join br-wan. Read it
        # live because guard-stats may still describe the previous minute.
        if "v6_proxy" in sample:
            rules = g.run(["nft", "list", "chain", "bridge", "be14_ucg_gw", "wifi_dns"])
            if rules.count(b'comment "be14-ucg-gw-wifi-bridge6"') != 1:
                return False
        return True
    lan = g.wifi.ubus("network.interface.lan", "status")
    if not (lan.get("up") and lan.get("l3_device") == "br-lan" and lan.get("ipv4-address")):
        return False
    if any(g.wifi.read(g.wifi.NET / dev / "brport/state") != "3" for dev in g.DEVICES):
        return False
    # Require local DHCP and the LAN resolver before giving up the fallback.
    address = lan["ipv4-address"][0]["address"]
    if not dhcp_ready(address):
        return False
    with socket.create_connection((address, 53), timeout=2):
        return True


def manual_switch(g):
    return g.PENDING.exists() or g.PENDING.with_suffix(".check").exists()


def change(g, action, value, expected=None, deadline=None):
    # An inform can briefly hold the same lock. Only retry failure to
    # acquire it, never replay an apply/confirm with an uncertain result.
    from agent import AgentBusy
    for attempt in range(6):
        if deadline is not None and time.monotonic() >= deadline:
            break
        if expected is not None and (STOP.exists() or generation() != expected):
            break
        if action == "prepare" and manual_switch(g):
            break
        try:
            return g.change(action, value)
        except AgentBusy:
            if attempt < 5:
                time.sleep(0.5)
    return {"error": "busy"}


def joined(g):
    # The shared WireGuard peer also carries other APs' traffic. Require
    # local learning on a main radio as separate evidence of a rejoin.
    from mlo_identity import _learned_ports
    return any(bridge == "br-wan" and len(ports) == 1 and ports[0]
               and ports[0][0] in g.DEVICES and ports[0][2] <= 20
               for (bridge, _), ports in _learned_ports().items())


def stable(g, sections, deadline, original, token=None, peer=None):
    previous = None
    stage = "initialization"
    while time.monotonic() < deadline:
        if STOP.exists() or generation() != original:
            return None
        if token is None and manual_switch(g):
            return None
        try:
            stage = "wireless bridge"
            if token is None:
                enabled, names, revision = g.snapshot()
                if enabled or names != sections:
                    return None
            else:
                result = change(g, "reconnected", token, original, deadline)
                if result.get("error") in ("expired", "return_reset", "conflict"):
                    return None
                if not result.get("ready"):
                    raise ValueError("waiting for bridge")
                baseline = result.get("baseline", {})
                if baseline.get("pair_id") != peer:
                    return None
                revision = (token, baseline)
            stage = "PassWall return"
            state = g.probe()
            sample = state.get("sample", {})
            if not state.get("connected") or not sample.get("pair_id"):
                raise ValueError("waiting for peer")
            if peer and sample["pair_id"] != peer:
                return None
            if token is not None and g.return_error(baseline, state):
                raise ValueError("peer restarted")
            stage = "Gateway or DNS" if token else "LAN or Gateway"
            if not ready(g, token is not None, sample):
                raise ValueError("waiting for services")
            if token is not None:
                stage = "local Wi-Fi rejoin"
                if not joined(g):
                    raise ValueError("no client on main radios")
            if previous and (previous[0] != revision or g.return_error(previous[1], state)):
                previous = None
            # Start a fresh evidence window only after the bridge and its
            # DNS path are ready. Keep the same baseline while idle. Neither
            # router-local HTTPS nor DNS or keepalives prove proxy traffic.
            if token and previous and any(sample[k] <= previous[1][k]
                                          for k in ("v4_proxy", "v4_response")):
                stage = "bidirectional IPv4 proxy traffic"
            else:
                stage = "DNS or HTTPS"
                if not internet():
                    raise ValueError("waiting for connectivity")
                if previous:
                    if time.monotonic() >= deadline or STOP.exists() or generation() != original:
                        return None
                    return revision, sample["pair_id"]
                previous = revision, sample
                stage = "stable repeat"
        except TRANSIENT:
            previous = None
        time.sleep(max(0, min(INTERVAL, deadline - time.monotonic())))
    print(f"be14-upgrade: timed out waiting for {stage}", file=sys.stderr)
    return None


def recover_confirmed_trial(g, token, sections, applied):
    # rpcd already cancelled its timer but the marker commit failed. Restrict
    # S17 recovery to our own unchanged group, never a subsequent manual trial.
    with g.locked():
        record = g.pending(include_result=True)
        if record and record.get("token") != token:
            return
        if generation() != applied or g.run(["/sbin/uci", "-q", "changes", "wireless"]).strip():
            return
        rows = g.wifi.config_rows()
        if any(rows[s].get("network") != "wan" or rows[s].get(g.MARKER) != "lan"
               for s in sections):
            return
        g.check_trial(rows, {"target": True, "sections": sections})
        g.run(["/etc/init.d/unifi-gateway-recover", "boot"])
        rows = g.wifi.config_rows()
        if any(rows[s].get("network") != "lan" or g.MARKER in rows[s] or g.TRIAL in rows[s]
               for s in sections):
            return
        g.wifi.ubus("network", "reload")


def restore(g, sections):
    original = generation()
    time.sleep(20)  # Do not race S20. Gateway and PassWall may start much later.
    before = stable(g, sections, time.monotonic() + WAIT, original=original)
    if not before or generation() != original or manual_switch(g):
        return False
    revision, peer = before
    ticket = change(g, "prepare", revision, original).get("ticket")
    if not ticket or STOP.exists() or generation() != original:
        return False
    job = change(g, "on-protected", ticket, original)
    token = job.get("token")
    if not token:
        return False
    confirmed = False
    try:
        print("be14-upgrade: checking Default under rpcd rollback protection", file=sys.stderr)
        duration = min(TRIAL_WAIT, job["remaining"] - 15)
        applied = generation()
        # Only wireless may have changed during the rpcd transaction.
        if not job["target"] or original[1:] != applied[1:]:
            return False
        deadline = time.monotonic() + duration
        if not stable(g, sections, deadline, applied, token=token, peer=peer):
            return False
        result = change(g, "confirm", token, applied, deadline)
        if result.get("error") == "trial_pending":
            confirmed = True
            recover_confirmed_trial(g, token, sections, applied)
            return False
        confirmed = result.get("saved") is True
        return confirmed
    finally:
        if not confirmed:
            # Never roll back another session. If rpcd is temporarily unavailable,
            # its timer and S17 trial recovery remain independent of this process.
            change(g, "revert", token)


def main():
    if len(sys.argv) != 4 or len(set(sys.argv[1:])) != 3:
        return
    try:
        # LuCI owns the existing topology checks and the rpcd rollback session.
        # A minimal image without that helper must stay on the safe LAN.
        import luci_gateway as gateway
    except ImportError:
        print("be14-upgrade: protected switch unavailable, keeping LAN", file=sys.stderr)
        return
    try:
        if restore(gateway, sorted(sys.argv[1:])):
            print("be14-upgrade: Default confirmed after connectivity checks", file=sys.stderr)
            return
    except TRANSIENT:
        pass
    print("be14-upgrade: Default not confirmed, keeping LAN or awaiting rollback", file=sys.stderr)


if __name__ == "__main__":
    main()
