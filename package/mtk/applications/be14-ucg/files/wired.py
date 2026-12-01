"""Resolve the physical Ethernet port on the configured inform route."""
import ipaddress
import json
from pathlib import Path
import re
import subprocess
from urllib.parse import urlsplit

from radio_stats import command_output
from telemetry import interface_counters

NET = Path("/sys/class/net")


def read(path):
    try:
        return path.read_text().strip()
    except (OSError, UnicodeError):
        return ""


def net_json(*command):
    try:
        result = subprocess.run(command, check=True, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, timeout=2)
        rows = json.loads(result.stdout)
        return rows if isinstance(rows, list) else []
    except (OSError, subprocess.SubprocessError, ValueError):
        return []


def interface(name):
    return isinstance(name, str) and re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}", name)


def controller_bridge_error(snapshot):
    dev = snapshot.get("provision_device") if "provision_network" in snapshot else snapshot.get("management_device")
    if not interface(dev):
        return "upstream_device"
    if not snapshot.get("upstream_bridge"):
        return snapshot.get("upstream_error") or "upstream_bridge"
    host = urlsplit(snapshot.get("url") or "").hostname
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        return "upstream_ipv4"
    route = net_json("ip", "-j", "-4", "route", "get", host)
    if (len(route) != 1 or route[0].get("dev") != dev or route[0].get("gateway") not in (None, host)
            or route[0].get("via") or route[0].get("type", "unicast") != "unicast"):
        return "upstream_route"
    # A client lease on this bridge observes the gateway offered to a new BSS,
    # even when the router itself sends its default traffic through a VPN.
    if "leased_gateway" in snapshot:
        return None if snapshot["leased_gateway"] == host else "upstream_gateway"
    if host in (snapshot.get("upstream_gateways") or []):
        return None
    defaults = net_json("ip", "-j", "-4", "route", "show", "table", "all", "default", "dev", dev)
    if any(r.get("dst") == "default" and r.get("gateway") == host for r in defaults):
        return None
    return "upstream_gateway"


def controller_bridge(snapshot):
    return controller_bridge_error(snapshot) is None


def unicast(mac):
    return (isinstance(mac, str) and re.fullmatch(r"(?:[\da-f]{2}:){5}[\da-f]{2}", mac, re.ASCII)
            and mac != "00:00:00:00:00:00" and not int(mac[:2], 16) & 1)


def bridge_port(bridge, next_hop, logical, vlan):
    try:
        members = {port.name for port in (NET / bridge / "brif").iterdir() if interface(port.name)}
    except OSError:
        return None
    # A bridge with both SFP and copper connected needs the learned egress port.
    # The next hop is used for lookup only; it need not be the adjacent switch.
    if len(members) > 1:
        reachable = set()
        for n in net_json("ip", "-j", "neigh", "show", "to", next_hop, "dev", logical):
            state = n.get("state", [])
            states = state.split() if isinstance(state, str) else state
            mac = n.get("lladdr", "").lower()
            if n.get("dst") == next_hop and unicast(mac) and not {"FAILED", "INCOMPLETE"}.intersection(states):
                reachable.add(mac)
        if reachable:
            ports = {row.get("ifname") or row.get("dev") for row in net_json("bridge", "-j", "fdb", "show", "br", bridge)
                     if row.get("mac", "").lower() in reachable and row.get("state") != "permanent"
                     and not {"self", "local"}.intersection(row.get("flags", []))
                     and (vlan is None or str(row.get("vlan", "")) == str(vlan))}
            proven = ports & members
            if len(proven) == 1:
                return proven.pop()
            if proven:
                return None
        # Count all members, including wireless: never choose Ethernet merely
        # because it is the only Ethernet port in a mixed bridge.
        carriers = {m: read(NET / m / "carrier") for m in members}
        if any(v not in ("0", "1") for v in carriers.values()):
            return None
        members = {m for m, carrier in carriers.items() if carrier == "1"}
    return members.pop() if len(members) == 1 else None


def controller_route(url):
    try:
        host = str(ipaddress.ip_address(urlsplit(url or "").hostname))
    except ValueError:
        return {}
    routes = net_json("ip", "-j", "route", "get", host)
    if len(routes) != 1:
        return {}
    route = routes[0]
    if not interface(route.get("dev")) or route.get("type", "unicast") != "unicast" or route.get("via"):
        return {}
    return route


def wired_uplink(snapshot, route=None):
    route = controller_route(snapshot.get("url")) if route is None else route
    if not route:
        return {}
    # The configured E7 identity can be on LAN while the controller is reached on WAN.
    logical = route["dev"]
    next_hop = route.get("gateway") or urlsplit(snapshot["url"]).hostname
    name, vlan = logical, None
    # Resolve VLANs and bridges, preserving DSA user ports rather than following
    # their CPU-facing lower link. Unsupported tunnels and bonds remain unknown.
    for _ in range(5):
        root = NET / name
        if (root / "bridge").is_dir():
            name = bridge_port(name, next_hop, logical, vlan)
            if not name:
                return {}
            continue
        links = net_json("ip", "-j", "-d", "link", "show", "dev", name)
        info = links[0] if len(links) == 1 else {}
        details = info.get("linkinfo", {})
        kind = details.get("info_kind")
        if kind == "vlan" and interface(info.get("link")):
            vlan = details.get("info_data", {}).get("id")
            name = info["link"]
            continue
        if (kind not in (None, "dsa") or not (root / "device").exists() or read(root / "type") != "1"
                or (root / "wireless").exists() or (root / "phy80211").exists()
                or name in {ap["name"] for ap in snapshot.get("aps", [])}
                or re.fullmatch(r"(?:ra[i-x]?|apcli\w*|wds\w*|mesh\w*|wlan)\d+", name)):
            return {}
        carrier = read(root / "carrier")
        if carrier not in ("0", "1"):
            return {}
        row = {"name": name, "up": carrier == "1"}
        mac = read(root / "address").lower()
        if unicast(mac):
            row["mac"] = mac
        if row["up"]:
            speed = read(root / "speed")
            if speed.isdecimal() and 0 < int(speed) < 1_000_000:
                row["speed"] = int(speed)
            duplex = read(root / "duplex").lower()
            if duplex in ("full", "half"):
                row["full_duplex"] = duplex == "full"
        return row
    return {}


def management_addresses(snapshot):
    dev = snapshot.get("management_device")
    if not interface(dev):
        return {}
    result, ipv6 = {}, []
    for link in net_json("ip", "-j", "address", "show", "dev", dev):
        if link.get("ifname") != dev:
            continue
        for addr in link.get("addr_info", []):
            if addr.get("scope") != "global" or any(addr.get(k) for k in ("tentative", "dadfailed", "deprecated")):
                continue
            try:
                ip = ipaddress.ip_interface(f"{addr['local']}/{addr['prefixlen']}")
            except (KeyError, ValueError):
                continue
            if ip.version == 6 and not (ip.ip.is_multicast or ip.ip.is_link_local or ip.ip.is_unspecified):
                ipv6.append(str(ip.ip))
            elif ip.version == 4 and str(ip.ip) == snapshot.get("ip"):
                result["netmask"] = str(ip.netmask)
    if ipv6:
        result["ipv6"] = ipv6
    return result


def ethernet_packet_types(ifname):
    # NETSYS v3 and DSA expose port MIB packet counters through ethtool.
    stats = command_output("ethtool", "-S", ifname)
    return {key: int(value) for key, value in re.findall(
        r"^\s*((?:rx|tx)_(?:unicast|multicast|broadcast))_packets:\s*(\d+)[ \t]*$", stats, re.MULTILINE)}


def lldp_neighbors(ifname):
    output = command_output("lldpcli", "-f", "json0", "show", "neighbors", "ports", ifname, "details")
    try:
        doc = json.loads(output)
    except (ValueError, RecursionError):
        return None

    def first(obj, key):
        rows = obj.get(key) if isinstance(obj, dict) else None
        return rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else {}

    def label(obj, key):
        value = first(obj, key).get("value")
        return value if isinstance(value, str) and value.isprintable() and 0 < len(value) <= 255 else None

    if not isinstance(doc, dict) or not isinstance(doc.get("lldp"), list):
        return None
    interfaces = first(doc, "lldp").get("interface", [])
    if not isinstance(interfaces, list):
        return None
    neighbors = []
    for port in interfaces:
        if not isinstance(port, dict) or port.get("name") != ifname or port.get("via") != "LLDP":
            continue
        chassis, remote = first(port, "chassis"), first(port, "port")
        mac = (label(chassis, "id") or "").lower()
        port_id = label(remote, "id")
        if first(chassis, "id").get("type") != "mac" or not unicast(mac) or not port_id:
            continue
        neighbor = dict(local_port_name=ifname, local_port_idx=1, is_wired=True, chassis_id=mac, port_id=port_id)
        for key, value in (("chassis_descr", label(chassis, "descr")), ("port_descr", label(remote, "descr"))):
            if value:
                neighbor[key] = value
        neighbors.append(neighbor)
    return neighbors


def uplink_report(snapshot):
    link = wired_uplink(snapshot)
    # Network substitutes the E7 catalog's maximum rate if speed is missing.
    # Send an operating Ethernet interface only when its rate is measured.
    if not link.get("up") or not link.get("speed"):
        return {}
    name = link["name"]
    row = dict(link, num_port=1)
    row.update(interface_counters({name}).get(name, {}))
    row.update(ethernet_packet_types(name))
    report = {"uplink": name, "if_table": [row]}
    neighbors = lldp_neighbors(name)
    if neighbors is not None:
        report["lldp_table"] = neighbors
    return report
