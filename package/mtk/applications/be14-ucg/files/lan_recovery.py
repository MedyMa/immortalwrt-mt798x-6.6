"""Bounded client DHCP recovery following a confirmed Default to LAN move."""
import ipaddress
import json
from pathlib import Path
import socket
import subprocess
import sys
import time

from mlo_identity import _census, _json_rows, _learned_ports, _port, _unicast


RESTORED = Path("/var/run/be14-ucg-restored-lan")
TRIAL = Path("/var/run/be14-native-pending.json")


def ready(port, mac, identity, old):
    # An old RX alone is not a reason to reconnect anyone. Require a
    # working local DHCP server, no current lease and no new LAN address.
    from upgrade_wifi import dhcp_ready

    lan = _json_rows(["ubus", "-t", "1", "call", "network.interface.lan", "status"], dict)
    config = _json_rows(["ubus", "-t", "1", "call", "uci", "get",
                         '{"config":"dhcp","section":"lan"}'], dict).get("values", {})
    if (not lan.get("up") or lan.get("pending") or lan.get("l3_device") != "br-lan"
            or lan.get("proto") != "static" or len(lan.get("ipv4-address", ())) != 1
            or config.get("interface") != "lan" or config.get("dhcpv4") not in (None, "server")
            or config.get("ignore") not in (None, "0", "off", "false", "no", "disabled")):
        return False
    addr = lan["ipv4-address"][0]
    network = ipaddress.IPv4Network((addr["address"], addr["mask"]), strict=False)
    if ipaddress.IPv4Address(old) in network or not dhcp_ready(addr["address"]):
        return False
    leases = _json_rows(["ubus", "-t", "1", "call", "luci-rpc", "getDHCPLeases",
                         '{"family":4}'], dict).get("dhcp_leases")
    if not isinstance(leases, list) or any(not isinstance(r, dict)
            or not _unicast(str(r.get("macaddr", "")).lower())
            or str(r["macaddr"]).lower() == mac for r in leases):
        return False
    neighbors = _json_rows(["ip", "-j", "-4", "neigh", "show"], list, required=True)
    if neighbors is None or any(not isinstance(r, dict) or
            (str(r.get("lladdr", "")).lower() == mac and r.get("dev") == "br-lan"
             and r.get("dst") != old)
            for r in neighbors):
        return False

    # Recheck bridge, driver generation, single-link role and ingress after
    # the controller round trip. Never fall back to kicking a whole BSS.
    iface = port[0]
    learned = _learned_ports().get(("br-lan", mac), ())
    if len(learned) != 1 or not learned[0] or learned[0][:2] != (iface, None) or learned[0][2] > 5:
        return False
    current = _census([port]).get(port)
    if not current or current[1] != ("br-lan", None):
        return False
    index, _, cookie, peers = current
    sample = peers.uplink.get(mac)
    return (sample and sample[3] <= 3 and sample[:3] == (old, index, socket.if_nametoindex("br-lan"))
            and identity == (index, cookie, peers.get(mac)) and peers[mac][:2] == (1, mac))


class LanRecovery:
    """In-memory only. Ordinary restarts or status reads cannot arm a move."""
    def __init__(self):
        self.reset(None)

    def reset(self, scope):
        self.scope = scope
        self.native = {}
        self.old_peers = {}
        self.restored = False
        self.until = 0
        self.next_check = 0
        self.watch = {}
        self.attempted = set()

    def observe(self, scope, snapshot, payload, native, misplaced):
        now = time.monotonic()
        if scope != self.scope:
            self.reset(scope)
        if (snapshot.get("recover_lan_dhcp") is not True or snapshot.get("management_network") != "wan"
                or snapshot.get("management_device") != "br-wan"
                or snapshot.get("automatic") or snapshot.get("wlan_id")):
            self.reset(scope)
            return
        if snapshot.get("missing_selection") or snapshot.get("vap_inventory_incomplete"):
            # The inventory can be unavailable while the three BSSes move.
            # Preserve the bounded WAN history but start the LAN proof over.
            self.watch.clear()
            return
        standalone = {_port(ap) for ap in snapshot["aps"] if ap.get("standalone") is True}
        if native:
            if self.until or self.restored:
                self.reset(scope)
            self.native = {p: now for p in standalone if p and p[:2] in native}
            self.old_peers = {k: stamp for k, stamp in self.old_peers.items() if now - stamp < 240}
            for p in self.native:
                before = snapshot.get("_be14_before", {}).get(p)
                if not before or before[1][1] != ("br-wan", None):
                    continue
                index, _, _, peers = before[1]
                for mac, sample in peers.uplink.items():
                    if (sample and peers[mac][:2] == (1, mac) and sample[1] == index
                            and sample[2] == socket.if_nametoindex("br-wan")):
                        self.old_peers[p, mac, sample[0]] = now - sample[3]
            return
        if not snapshot.get("_be14_lan_complete"):
            self.watch.clear()
            return
        ports = {p for p in standalone if p and p[:2] in snapshot["_be14_lan"]}
        if RESTORED.exists():
            stamp = float(RESTORED.read_text().strip())
            RESTORED.unlink()
            if ports and 0 <= now - stamp < 240:
                self.native = dict.fromkeys(ports, stamp)
                # Only S16 can attest to a pre-boot move. There is no
                # pre-reboot station inventory persisted on the router.
                self.restored = True
        if not self.until:
            self.native = {p: seen for p, seen in self.native.items() if p in ports and 0 <= now - seen < 240}
            if not self.native:
                return
            self.until = now + 180
        if now >= self.until:
            self.reset(scope)
            return
        previous, self.watch = self.watch, {}
        if not misplaced or now - snapshot["_be14_sampled"] > 4:
            return
        for v in payload.get("vap_table", ()):
            port = _port(v)
            if port not in self.native or port not in ports:
                continue
            index, _, cookie, records = snapshot["_be14_before"][port][1]
            for station in v.get("sta_table", ()):
                mac = station.get("mac")
                if (not _unicast(mac) or mac not in misplaced or station.get("ip") or station.get("is_mlo")
                        or mac in self.attempted or station.get("active") is not True
                        or type(station.get("uptime")) is not int or station["uptime"] < 15):
                    continue
                iface, old, ingress, bridge = misplaced[mac]
                prior = self.old_peers.get((port, mac, old))
                if not self.restored and (prior is None or not 0 <= now - prior < 240):
                    continue
                if (iface != port[0] or ingress != index or bridge != socket.if_nametoindex("br-lan")
                        or records[mac][:2] != (1, mac)):
                    continue
                identity = index, cookie, records[mac]
                key = port, mac, old, identity
                started = self.watch[key] = previous.get(key, now)
                if now < self.next_check or not 10 <= now - started <= 120:
                    continue
                self.next_check = now + 10
                # This runs under the same lock as the LuCI switch. Do not
                # interrupt a pending trial, including its confirmation.
                if TRIAL.exists() and json.loads(TRIAL.read_text()).get("result", {}).get("saved") is not True:
                    return
                if not ready(port, mac, identity, old):
                    self.watch.pop(key, None)
                    continue
                if time.monotonic() - snapshot["_be14_sampled"] > 5:
                    return
                self.attempted.add(mac)
                print("BE14 requesting one DHCP reconnect after a LAN move on " + iface,
                      file=sys.stderr, flush=True)
                subprocess.run(["iwpriv", iface, "set", "DisConnectSta=" + mac], timeout=2,
                               check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return
