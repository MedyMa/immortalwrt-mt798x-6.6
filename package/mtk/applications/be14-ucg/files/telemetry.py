"""Operating radio modes and per-BSS counters for the BE14 WEXT driver."""
from array import array
from collections import Counter
import fcntl
from pathlib import Path
import re
import socket
import struct

import native_collect
from mlo_identity import inform_binding, vlan_profile
from radio_stats import add_radio_measurements

# The BE14 WEXT stack supports SAE and OWE on its AP interfaces. Network
# checks these per-radio flags before assigning WPA3 WLANs to a device.
RADIO_CAPS2_SAE = 1 << 0
RADIO_CAPS2_OWE = 1 << 3
RADIO_CAPS2_MLO = 1 << 10


def wext_radio(ifname, band, layouts=None):
    # Use the same read-only MTK ioctls as libiwinfo's mtk_get_htmode.
    # The cfg80211 compatibility interface can return HT20 for an EHT radio.
    if not isinstance(ifname, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,15}", ifname):
        return None, None

    def query(sock, oid, value):
        fmt = struct.Struct("@16sPHH")
        request = bytearray(fmt.pack(ifname.encode(), value.buffer_info()[0],
                                     value.itemsize, oid).ljust(32, b"\0"))
        try:
            if fcntl.ioctl(sock, 0x8BE1, request) != 0 or fmt.unpack_from(request)[2] != value.itemsize:
                return None
        except OSError:
            return None
        return value[0]

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            if native_collect.library:
                sample = native_collect.counters(sock, ifname, 0x050C, ("mode", "bw"))
                mask, bw = sample.get("mode"), sample.get("bw")
            else:
                mask = query(sock, 0x050C, array("L", [0]))  # RT_OID_802_11_PHY_MODE
                bw = query(sock, 0x1903, array("B", [255]))  # OID_802_11_BW
    except OSError:
        return None, None
    # BAND_WIDTH_8080 occupies two 80 MHz segments.
    width = {0: 20, 1: 40, 2: 80, 3: 160, 4: 10, 5: 5, 6: 160, 7: 320}.get(bw)
    if layouts is not None and width is not None:
        layouts[band] = "80+80" if bw == 6 else str(width)
    if not mask:
        return None, width
    # WMODE_* bits from the driver's per-band PhyMode.
    be, ax = {"ng": (9, 6), "na": (10, 7), "6e": (11, 8)}[band]
    if mask & (1 << be):
        return "EHT", width
    if mask & (1 << ax):
        return "HE", width
    if band == "na" and mask & (1 << 5):
        return "VHT", width
    if band != "6e":
        return ("HT" if mask & 0x18 else "NOHT"), width
    return None, width


def parse_htmode(value):
    if not isinstance(value, str):
        return None, None
    if value == "NOHT":
        return "NOHT", 20
    match = re.fullmatch(r"(EHT|HE|VHT|HT)(20|40|80|160|320)(\+80|_80|[+-]|-[12])?", value)
    if not match:
        return None, None
    family, width, suffix = match.groups()
    if suffix:
        if width == "80" and suffix in ("+80", "_80") and family != "HT":
            return family, 160
        if not ((width == "40" and suffix in ("+", "-")) or
                (family == "EHT" and width == "320" and suffix in ("-1", "-2"))):
            return None, None
    if (family == "HT" and width not in ("20", "40")) or (width == "320" and family != "EHT"):
        return None, None
    return family, int(width)


def radio_mode(row, layouts=None):
    applied, configured_width = parse_htmode(row.get("applied_htmode"))
    live, live_width = parse_htmode(row.get("live_htmode"))
    if row.get("radio") == "6e":
        if applied not in ("HE", "EHT"):
            applied, configured_width = None, None
        if live not in ("HE", "EHT"):
            live, live_width = None, None
    if not row.get("up"):
        return applied, configured_width, None
    band = row["radio"]
    def remember_live():
        if live and live != "NOHT" and layouts is not None:
            layouts[band] = "80+80" if row["live_htmode"].endswith(("+80", "_80")) else str(live_width)

    if live and live == applied and live != "NOHT":
        remember_live()
        return live, configured_width, live_width
    mode, width = wext_radio(row.get("ifname"), band, layouts)
    # Some WEXT builds expose the cfg80211 HT20 placeholder on every band.
    if (live, live_width) == ("HT", 20) and applied in ("VHT", "HE", "EHT"):
        live, live_width = None, None
    family = mode or live or applied
    if width is None and live == family and live != "NOHT":
        width = live_width
        remember_live()
    return family, configured_width, width


def _proc_counters(ifnames):
    counters = {}
    try:
        lines = Path("/proc/net/dev").read_text().splitlines()
    except OSError:
        lines = []
    for line in lines:
        name, _, values = line.rpartition(":")
        name = name.strip()
        if not name or (ifnames is not None and name not in ifnames):
            continue
        values = values.split()
        if len(values) < 16 or not all(value.isdecimal() for value in values):
            continue
        counters[name] = {f"{direction}_{field}": int(values[offset + i])
                          for direction, offset in (("rx", 0), ("tx", 8))
                          for i, field in enumerate(("bytes", "packets", "errors", "dropped"))}
        counters[name].update(rx_multicast=int(values[7]), tx_collisions=int(values[13]))
    return counters


def interface_snapshot(ifnames=None):
    table = native_collect.devices()
    return _proc_counters(ifnames) if table is None else table


def interface_counters(ifnames, netdev=None):
    # Keep /proc/net/dev semantics on both read paths (RX drop includes missed).
    # The pre-collected table belongs to this inform only.
    if netdev is None:
        netdev = interface_snapshot(ifnames)
    if isinstance(netdev, dict):
        counters = {name: netdev[name] for name in ifnames if name in netdev}
    else:
        counters = native_collect.select_devices(netdev, ifnames)
    for name in ifnames - counters.keys():
        if not re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,14}", name):
            continue
        stats = Path("/sys/class/net") / name / "statistics"
        fields = {f"{direction}_{field}": f"{direction}_{field}" for direction in ("rx", "tx")
                  for field in ("bytes", "packets", "errors", "dropped")}
        fields.update(rx_multicast="multicast", tx_collisions="collisions")
        sample = {}
        fields["rx_missed_errors"] = "rx_missed_errors"
        for key, filename in fields.items():
            try:
                value = (stats / filename).read_text().strip()
            except OSError:
                continue
            if value.isdecimal():
                sample[key] = int(value)
        missed = sample.pop("rx_missed_errors", None)
        if missed is None:
            sample.pop("rx_dropped", None)
        elif "rx_dropped" in sample:
            sample["rx_dropped"] += missed
        if sample:
            counters[name] = sample
    return counters


class WirelessReport(dict):
    # Collection details are local attributes, never keys in an inform.
    pass


def wireless_report(snapshot, learned, surveys=None, netdev=None):
    aps = sorted(snapshot["aps"], key=lambda ap: ap["name"])
    counters = interface_counters({ap["name"] for ap in aps}, netdev)
    names = Counter((ap["radio"], ap["essid"]) for ap in aps)
    clients = {band: set() for band in snapshot["radios"]}
    incomplete = {band for band, row in snapshot["radios"].items() if row.get("incomplete_associations")}
    for ap in aps:
        if "sta_table" in ap:
            clients[ap["radio"]].update(sta["mac"] for sta in ap["sta_table"])
        else:
            incomplete.add(ap["radio"])

    radios, stats, vaps = [], [], []
    manual_models = {}
    widths, layouts, model_addresses = {}, {}, {}
    for band in ("ng", "na", "6e"):
        row = snapshot["radios"][band]
        mode, configured_width, widths[band] = radio_mode(row, layouts)
        radio = {k: row[k] for k in ("name", "radio", "channel", "tx_power", "up") if k in row}
        if mode is not None:
            # This is a complete bitmap; missing mode is not a negative MLO observation.
            radio["radio_caps2"] = RADIO_CAPS2_SAE | RADIO_CAPS2_OWE
            if mode == "EHT":
                radio["radio_caps2"] |= RADIO_CAPS2_MLO
        if configured_width:
            radio["ht"] = str(configured_width)
        if mode:
            radio.update(is_11be=mode == "EHT", is_11ax=mode in ("HE", "EHT"),
                         is_11ac=band == "na" and mode in ("VHT", "HE", "EHT"))
        current = {k: radio[k] for k in ("name", "radio", "channel", "tx_power", "up") if k in radio}
        if widths[band] is not None and row.get("up"):
            current["bw"] = widths[band]
        if band not in incomplete:
            current["num_sta"] = radio["num_sta"] = len(clients[band])
        radios.append(radio)
        stats.append(current)

    for ap in aps:
        band, ssid = ap["radio"], ap["essid"]
        entry = {k: ap[k] for k in ("name", "radio", "radio_name", "essid", "bssid",
                                    "channel", "up", "tx_power") if k in ap}
        entry["usage"] = "user"
        # A provisioned WLAN ID is a requested configuration, not proof of
        # which WLAN this interface is broadcasting during a transition.
        if names[band, ssid] == 1:
            ident = learned.get(band, {}).get(ssid)
            if ident and (snapshot.get("_be14_overview") or ap.get("inform_binding") == ident):
                entry["id"] = ident
        # Network derives operating channel, width and AP traffic from active VAPs,
        # including local BSSes for which it has no WLAN record.
        if widths[band] is not None:
            entry["bw"] = widths[band]
        if "sta_table" in ap:
            entry["sta_table"] = []
            for station in ap["sta_table"] or []:  # lua-cjson represents an empty array as {}.
                station = station.copy()
                source = station.pop("model_source", None)
                proof, iface = station.pop("model_address", None), station.pop("model_interface", None)
                if source == "manual" and station.get("device_name"):
                    manual_models[station["mac"]] = station["device_name"]
                elif source == "mdns":
                    model = station.pop("device_name", None)
                    if model and isinstance(proof, str) and isinstance(iface, str):
                        model_addresses[ap["name"], station["mac"]] = (model, proof, iface)
                # Keep each real sample on its own VAP. An absent direction
                # must neither erase the other measurement nor supply a zero.
                for field in ("rx_rate", "tx_rate"):
                    value = station.get(field)
                    if type(value) is not int or not 0 < value <= 0x7fffffff:
                        station.pop(field, None)
                if "rx_rate" not in station or "tx_rate" not in station:
                    station.pop("nss", None)
                # getHostHints is global. Models can still use it internally;
                # neither the raw LuCI fallback nor an inform may publish its L3.
                for field in ("ip", "ipv6", "hostname", "ip_hint", "uplink_ip", "rx_rate_issue", "tx_rate_issue",
                              "rx_width_layout", "tx_width_layout",
                              "rx_width_mhz", "tx_width_mhz"):
                    station.pop(field, None)
                entry["sta_table"].append(station)
            entry["num_sta"] = len(entry["sta_table"])
        entry.update((k, v) for k, v in counters.get(ap["name"], {}).items() if k != "tx_collisions")
        vaps.append(entry)
    report = WirelessReport(radio_table=radios, radio_table_stats=stats, vap_table=vaps)
    report.radio_width_layouts = layouts
    # Private evidence for InformIdentity, never a WLAN ID or a wire field.
    report.bindings = {(a["name"], a.get("bssid")): inform_binding(a)
                       for a in aps if a.get("inform_binding")}
    report.bridge_domains = {(a["name"], a.get("bssid")): (a["identity_network"], a["bridge_device"])
                             for a in aps if a.get("identity_network") and a.get("bridge_device")
                             and "address_network" not in a and "address_device" not in a}
    if snapshot.get("_be14_overview"):
        profile = report.vlan_profile = vlan_profile(snapshot)
        if profile:
            report.tagged_candidates = {
                (a["name"], a.get("bssid")) for a in aps
                if a.get("vlan_primary") is True and a["name"] in ("ra0", "rai0", "rax0")
                and a.get("address_network") == profile.network and a.get("address_device") == profile.bridge}
    report.model_addresses = model_addresses
    report.mld_models = snapshot.get("mld_models") or {}
    report.address_domains = {(a["name"], a.get("bssid")): (a["address_network"], a["address_device"])
                              for a in aps if a.get("address_network") and a.get("address_device")}
    # Network treats a custom fingerprint as an administrator override.
    # DNS-SD models are display hints in LuCI. A model is never a hostname.
    if manual_models:
        report["fingerprints"] = {"hosts": [
            {"mac": mac, "custom": {"device_name": model, "product_model": model}}
            for mac, model in sorted(manual_models.items())], "version": {"custom": "be14-1"}}
    if not incomplete:
        report["num_sta"] = len(set().union(*clients.values()))
    if surveys is not None:
        add_radio_measurements(report, snapshot, surveys)
    return report
