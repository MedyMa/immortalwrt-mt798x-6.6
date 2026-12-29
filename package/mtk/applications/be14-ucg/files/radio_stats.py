"""Current-channel measurements and station counters on the BE14."""

from array import array
from collections import Counter
from contextlib import ExitStack
from pathlib import Path
import fcntl
import hashlib
import json
import os
import stat
import time
import re
import socket
import struct
import subprocess

import native_collect
from mlo_identity import has_link_stats


def command_output(*command):
    try:
        return subprocess.run(command, check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                              timeout=1, encoding="utf-8", errors="replace").stdout
    except (OSError, subprocess.SubprocessError):
        return ""


# ISO 3166-1 numeric codes for the regulatory domains supported by iwinfo_mtk.
COUNTRY_CODES = {
    "AE": 784, "AL": 8, "AM": 51, "AR": 32, "AT": 40, "AU": 36, "AZ": 31, "BE": 56,
    "BG": 100, "BH": 48, "BN": 96, "BO": 68, "BR": 76, "BY": 112, "BZ": 84, "CA": 124,
    "CH": 756, "CL": 152, "CN": 156, "CO": 170, "CR": 188, "CY": 196, "CZ": 203, "DE": 276,
    "DK": 208, "DO": 214, "DZ": 12, "EC": 218, "EE": 233, "EG": 818, "ES": 724, "FI": 246,
    "FR": 250, "GB": 826, "GE": 268, "GR": 300, "GT": 320, "HK": 344, "HN": 340, "HR": 191,
    "HU": 348, "ID": 360, "IE": 372, "IL": 376, "IN": 356, "IR": 364, "IS": 352, "IT": 380,
    "JO": 400, "JP": 392, "KP": 408, "KR": 410, "KW": 414, "KZ": 398, "LB": 422, "LI": 438,
    "LT": 440, "LU": 442, "LV": 428, "MA": 504, "MC": 492, "MK": 807, "MO": 446, "MX": 484,
    "MY": 458, "NL": 528, "NO": 578, "NZ": 554, "OM": 512, "PA": 591, "PE": 604, "PH": 608,
    "PK": 586, "PL": 616, "PR": 630, "PT": 620, "QA": 634, "RO": 642, "RU": 643, "SA": 682,
    "SE": 752, "SG": 702, "SI": 705, "SK": 703, "SV": 222, "SY": 760, "TH": 764, "TN": 788,
    "TR": 792, "TT": 780, "TW": 158, "UA": 804, "US": 840, "UY": 858, "UZ": 860, "VE": 862,
    "VN": 704, "YE": 887, "ZA": 710, "ZW": 716,
}


def channel_sample(ifname, frequency):
    text = command_output("iw", "dev", ifname, "survey", "dump")
    current = None
    for line in text.splitlines():
        name, _, value = line.strip().partition(":")
        value = value.strip()
        if name == "frequency":
            if current is not None:
                break
            if value.split() == [str(frequency), "MHz", "[in", "use]"]:
                current = {}
        elif current is not None:
            if name == "noise" and re.fullmatch(r"-\d+ dBm", value):
                noise = int(value.split()[0])
                if -127 <= noise < 0:
                    current["noise"] = noise
            elif name in ("channel active time", "channel busy time", "channel transmit time", "channel BSS receive time"):
                if re.fullmatch(r"\d+ ms", value):
                    current[name] = int(value.split()[0])
    return current or {}


class RadioSurveys:
    def __init__(self):
        self.previous = {}
        self.retry_oid_at = {}
        self.tuned = {}
        self.rejected = None

    def limited(self, scope):
        return bool(self.rejected and self.rejected[0] == scope and time.monotonic() < self.rejected[1])

    @staticmethod
    def optional_fields(payload, held, native_ports):
        """An older Network version may reject spectrum, interval or radio score fields."""
        # A single scored station may be the only new Default field if
        # another station lacks evidence for a radio-wide aggregate.
        present = bool(native_ports) and any(
            (v["name"], v["bssid"]) in native_ports and (
                "avg_client_signal" in v or "satisfaction" in v or
                any("tx_retries_mov" in s or "satisfaction" in s for s in v.get("sta_table", ())))
            for v in payload.get("vap_table", ()))
        for radio in payload.get("radio_table", ()):
            if "spectrum_table" in radio:
                present = True
                if held:
                    radio.pop("spectrum_table")
                    radio.pop("spectrum_table_time", None)
        for stats in payload.get("radio_table_stats", ()):
            if "satisfaction" in stats:
                present = True
                if held:
                    stats.pop("satisfaction")
            # TR-181 supplies cumulative packets together with bytes. Never
            # suppress those alongside the per-interval radio fields.
            if "tx_bytes" not in stats and ("tx_packets" in stats or "tx_retries_pct" in stats):
                present = True
                if held:
                    for field in ("tx_packets", "tx_retries", "tx_retries_pct"):
                        stats.pop(field, None)
        return present and not held

    def passive(self, sock, row, current, main, radio, workspace=None):
        """Only associate completed buckets with a stable AP and channel."""
        band = current["radio"]
        self.previous.pop(band, None)
        prior = self.tuned.pop(band, None)
        if not main or not main.get("up") or not current.get("up") or sock is None:
            return {}
        channel, freq = current.get("channel"), row.get("frequency")
        values = passive_sample(sock, main, band, channel, freq, workspace)
        if values is None:
            return {}
        age, busy, tx, rx, primary = values
        key = (main["name"], main["bssid"], channel, freq, current.get("bw"), row.get("live_htmode"))
        now = time.monotonic()
        since = prior[1] if prior and prior[0] == key else now
        self.tuned[band] = key, since
        if not passive_ready(now, since, age):
            return {}
        # Primary CCA covers just the current 20 MHz channel. Never turn
        # this into a wide-channel sweep or invent an interference level.
        if primary >= 0 and current.get("bw") in (20, 40, 80, 160, 240, 320):
            radio.update(spectrum_table=[dict(channel=channel, width=20, center_freq=freq,
                                              utilization=primary)],
                         spectrum_table_time=age // 1000)
        if busy < 0:
            return {}
        result = dict(cu_total=busy)
        if tx >= 0 and rx >= 0:
            result.update(cu_self_tx=tx, cu_self_rx=rx)
        return result

    def sample(self, band, row, width=None):
        self.tuned.pop(band, None)
        ifname, freq = row.get("ifname"), row.get("frequency")
        prev = self.previous.pop(band, None)
        if (not row.get("up") or not ifname or not freq
                or not os.path.exists(f"/sys/class/net/{ifname}/phy80211")):
            return {}
        key = (ifname, freq, width)
        old = prev[1] if prev and prev[0] == key else None
        native = native_collect.nl80211(ifname, freq, old)
        if native is not None:
            result, baseline = native
            if baseline is not None:
                self.previous[band] = (key, baseline)
            return result
        data = channel_sample(ifname, freq)
        result = {"noise": data["noise"]} if "noise" in data else {}
        active = "channel active time"
        if active not in data:
            return result
        self.previous[band] = (key, data)
        if not isinstance(old, dict):
            return result
        duration = data[active] - old[active]
        fields = {"cu_total": "channel busy time", "cu_self_tx": "channel transmit time",
                  "cu_self_rx": "channel BSS receive time"}
        if duration <= 0:
            return result
        for key, counter in fields.items():
            if counter in data and counter in old:
                delta = data[counter] - old[counter]
                if 0 <= delta <= duration:
                    result[key] = 100 * delta // duration
        if result.get("cu_self_rx", 0) + result.get("cu_self_tx", 0) > result.get("cu_total", 100):
            result.pop("cu_self_rx", None)
            result.pop("cu_self_tx", None)
        return result


# Native layout of the two BE14 drivers' struct wifi_station and embedded
# wifi_sta_txrx_stats (four unsigned longs and six unsigned ints).
_STA_HEADER = struct.Struct("@6s6sHBIhhBII0L")
_STA_COUNTS = struct.Struct("@4L6I")
_STA_TRAILER = struct.Struct("@6IBB0L")  # wifi_sta_rates, repeater, valid
_STA_SIZE = _STA_HEADER.size + _STA_COUNTS.size + _STA_TRAILER.size


# wifi_radio_stats includes the TR-181 noise measurement after its packet counters.
_RADIO_COUNTS = struct.Struct("@8L4I9L7I6Li0L")
# wifi_bss_stats carries additional reserved/unsupported diagnostics after the MIB.
_BSS_COUNTS = struct.Struct("@4L8I2L2I4LI8L8I0L")
_IWREQ = struct.Struct("@16sPHH")
_SURVEY_ABI = Path("/sys/module/mt_wifi/parameters/be14_survey_abi")
_SURVEY = struct.Struct("<4s6sBx5Q")


def passive_ready(now, since, age):
    # Allow the entire sampled period to follow startup or retuning.
    return now - since >= (age + 750) / 1000


def passive_sample(sock, main, band, channel, freq, workspace=None):
    """One completed BRF1 bucket, already normalized to 500000 microseconds."""
    if type(channel) is not int or not 0 < channel <= 255 or type(freq) is not int:
        return None
    mhz = {"ng": 2407, "na": 5000, "6e": 5950}[band] + 5 * channel
    if band == "ng" and channel == 14:
        mhz = 2484
    if band == "6e" and channel == 2:
        mhz = 5935
    if freq != mhz:
        return None
    percentages = workspace is not None and hasattr(native_collect.library, "be14_airtime")
    values = passive_bucket(sock, main, channel, workspace, percentages)
    if values is None:
        return None
    age, busy, tx, rx, primary = values
    if not 240 <= age <= 1500:
        return None
    if not percentages:
        primary = round(primary / 5000) if primary <= 500000 else -1
        if rx + tx <= busy <= 500000:
            boundary = round((tx + rx) / 5000)
            tx = round(tx / 5000)
            rx = boundary - tx
        else:
            tx = rx = -1
        busy = round(busy / 5000) if busy <= 500000 else -1
    if tx < 0 or rx < 0 or tx + rx > busy:
        tx = rx = -1
    return age, busy, tx, rx, primary


def passive_bucket(sock, main, channel, workspace=None, percentages=False):
    name = main["name"]
    if not re.fullmatch(r"ra[ix]?0", name):
        return None
    if workspace is not None:
        return workspace.survey(sock, main, channel, percentages)
    # Same ioctl as the association snapshots. Bound the request to BRF1
    # but keep room for a legacy MAC table if the module reloads mid-read.
    buf = array("B", [0]) * 65535
    req = bytearray(_IWREQ.pack(name.encode(), buf.buffer_info()[0], _SURVEY.size, 0x4d3c).ljust(32, b"\0"))
    try:
        fcntl.ioctl(sock, 0x8bff, req)
    except OSError:
        return None
    if _IWREQ.unpack_from(req)[2] != _SURVEY.size:
        return None
    magic, bssid, primary, age, busy, tx, rx, cca = _SURVEY.unpack_from(buf)
    if (magic != b"BRF1" or not any(bssid) or bssid[0] & 1
            or bssid.hex(":") != main.get("bssid") or primary != channel
            or not 240 <= age <= 1500):
        return None
    return age, busy, tx, rx, cca


def wext_data(sock, ifname, oid, initial=b""):
    if not isinstance(ifname, str) or not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", ifname):
        return b""
    # Leave room for newer driver layouts. Only consume the returned length.
    data = array("B", bytes(1024))
    data[:len(initial)] = array("B", initial)
    request = bytearray(_IWREQ.pack(ifname.encode(), data.buffer_info()[0], len(data), oid).ljust(32, b"\0"))
    try:
        fcntl.ioctl(sock, 0x8BE1, request)  # RT_PRIV_IOCTL query
    except OSError:
        return b""
    length = _IWREQ.unpack_from(request)[2]
    return data[:length].tobytes() if 0 < length < len(data) else b""


def station_counters(sock, ifname, mac):
    if native_collect.library:
        return native_collect.counters(sock, ifname, 0x1981, ("tx_retries", "tx_errors"), mac)
    raw_mac = bytes.fromhex(mac.replace(":", ""))
    data = wext_data(sock, ifname, 0x1981, raw_mac)  # OID_802_11_STA
    if len(data) != _STA_SIZE or data[:6] != raw_mac:
        return {}
    end = _STA_HEADER.size + _STA_COUNTS.size
    if _STA_TRAILER.unpack_from(data, end)[-1] != 1:
        return {}
    counts = _STA_COUNTS.unpack_from(data, _STA_HEADER.size)
    return {"tx_retries": counts[8], "tx_errors": counts[4]}


_TRAFFIC = ("tx_bytes", "rx_bytes", "tx_packets", "rx_packets")
_PACKET_TYPES = ("tx_unicast", "rx_unicast", "tx_multicast", "rx_multicast", "tx_broadcast", "rx_broadcast")
_MIB_FIELDS = _TRAFFIC + ("tx_errors", "rx_errors", "tx_dropped", "rx_dropped") + _PACKET_TYPES


def radio_counters(sock, ifname):
    if native_collect.library:
        return native_collect.counters(sock, ifname, 0x190D, _MIB_FIELDS + ("noise",))
    data = wext_data(sock, ifname, 0x190D)  # OID_802_11_RADIO_STATS
    if len(data) != _RADIO_COUNTS.size:
        return {}
    counts = _RADIO_COUNTS.unpack(data)
    stats = dict(zip(_TRAFFIC + ("tx_errors", "rx_errors", "tx_dropped", "rx_dropped"), counts[:8]))
    # The driver derives unicast by subtraction. Omit it if a counter wrapped.
    for i, name in enumerate(_PACKET_TYPES):
        if i >= 2 or counts[28 + i] <= counts[2 + i]:
            stats[name] = counts[28 + i]
    if -127 <= counts[-1] < 0:
        stats["noise"] = counts[-1]
    return stats


def bss_counters(sock, ifname):
    if native_collect.library:
        return native_collect.counters(sock, ifname, 0x1931, _MIB_FIELDS)
    data = wext_data(sock, ifname, 0x1931)  # OID_802_11_WIFI_SSID_STATS
    if len(data) != _BSS_COUNTS.size:
        return {}
    counts = _BSS_COUNTS.unpack(data)
    result = dict(zip(_TRAFFIC, counts[:4]))
    result.update(tx_errors=counts[4], rx_errors=counts[11], tx_dropped=counts[14], rx_dropped=counts[15])
    result.update(zip(_PACKET_TYPES, counts[12:14] + counts[16:20]))
    return result


def station_idle_times(ifname):
    native = native_collect.nl80211(ifname)
    if native is not None:
        return native
    result = {}
    mac = None
    for line in command_output("iw", "dev", ifname, "station", "dump").splitlines():
        if line.startswith("Station "):
            fields = line.split()
            mac = fields[1].lower() if len(fields) == 4 and fields[2:] == ["(on", ifname + ")"] else None
        elif mac:
            idle = re.fullmatch(r"\s*inactive time:\s*(\d+) ms", line)
            if idle:
                result[mac] = int(idle[1]) // 1000
    return result


def map_utilization(sock, ap):
    # MAP's read-only AP metric has a fixed BSSID/CU prefix followed by
    # optional per-revision fields. The CU is encoded on a scale of 255.
    if native_collect.library:
        return native_collect.counters(sock, ap["name"], 0x099B, ("cu",), ap["bssid"]).get("cu")
    data = wext_data(sock, ap["name"], 0x099B)
    if len(data) >= 19 and data[:6].hex(":") == ap["bssid"]:
        return round(100 * data[6] / 255)


def station_sightings(vaps):
    return Counter((vap["radio"], sta["mac"]) for vap in vaps for sta in vap.get("sta_table", []))


_SIGNAL_ABI = Path("/sys/module/mt_wifi/parameters/be14_rate_retry_abi")
_SIGNAL_ROW = struct.Struct("<x6s5x4bB63x")
_SIGNAL_CAP = 8 + 544 * _SIGNAL_ROW.size


def _signal_chains(sock, ifname, expected, buf):
    # Legacy Python reader for the MT7990 MAC_TABLE_FIX ACK RSSI view.
    req = bytearray(_IWREQ.pack(ifname.encode(), buf.buffer_info()[0], _SIGNAL_CAP, 0x4d37).ljust(32, b"\0"))
    fcntl.ioctl(sock, 0x8bff, req)
    _, _, size, flag = _IWREQ.unpack_from(req)
    count, = struct.unpack_from("<Q", buf)
    if flag != 0x4d37 or size != _SIGNAL_CAP or count > 544 or count != len(expected):
        return {}
    seen, signals = set(), {}
    for i in range(count):
        mac, *chains, snr = _SIGNAL_ROW.unpack_from(buf, 8 + i * _SIGNAL_ROW.size)
        link = mac.hex(":")
        if link not in expected or link in seen:
            return {}
        seen.add(link)
        valid = [v for v in chains if -127 < v < 0 and v - snr >= -128]
        if valid:
            signals[link] = max(valid)
    return signals


def missing_signals(requests):
    """Read only VAPs missing signal, with one socket and no rate resampling."""
    signals = {}
    if not requests or _IWREQ.size != 28:
        return signals
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            workspace = native_collect.Workspace() if native_collect.library else None
            for name, records, missing in requests:
                try:
                    if workspace:
                        chains = workspace.signals(sock, name, records)
                    elif _SIGNAL_ABI.read_bytes().strip() == b"1":
                        chains = _signal_chains(sock, name, records, array("B", [0]) * 65535)
                    else:
                        break
                except OSError:
                    continue
                for link, dbm in chains.items():
                    if link in missing:
                        signals[name, link] = dbm
    except OSError:
        pass
    return signals


def address_sightings(vaps):
    # The WEXT result echoes a MAC, not a verified link ID. Keep ambiguous
    # samples out of every VAP, including when the duplicate is on another band.
    return Counter(sta["mac"] for vap in vaps for sta in vap.get("sta_table", []))


def associated_tx_retries(vaps):
    """Sum the current associations only when every station has a valid driver sample."""
    sightings = address_sightings(vaps)
    totals = {}
    if not sightings:
        return totals
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            for vap in vaps:
                stations = vap.get("sta_table")
                if not stations:
                    continue
                total = 0
                for sta in stations:
                    if sightings[sta["mac"]] != 1:
                        break
                    count = station_counters(sock, vap["name"], sta["mac"]).get("tx_retries")
                    if count is None:
                        break
                    total += count
                else:
                    totals[vap["name"]] = total
    except OSError:
        pass
    return totals


_LUCI_RETRY_CACHE = "/var/run/luci-unifi-retries.json"
_CACHE_LIMIT = 256 * 1024


def retry_associations(vaps, before, aps):
    """Private telemetry keys from the existing pre-census; no extra driver calls.

    A normal link generation cannot reappear in the same driver instance.
    The regular finish() check still discards a row that changed during a poll.
    Never infer continuity from only a MAC, association uptime, or an MLD.
    """
    keys = {}
    networks = {(a["name"], a.get("bssid")): a.get("identity_network") for a in aps}
    # A changing/unknown cohort must not lend an older sample to a new MLO
    # link. A member token includes the physical endpoint, not just the MLD.
    cohorts = {}
    complete = True
    ordinary_churn = {}
    for v in vaps:
        port = tuple(v.get(k) for k in ("name", "bssid", "essid", "radio"))
        stations, prior = v.get("sta_table"), before.get(port)
        if not isinstance(stations, list):
            complete = False
            continue
        if not prior:
            # Even an empty iwinfo list cannot prove that this VAP was included
            # in the driver census. Do not reuse an MLO retry cohort when one
            # active link may have been omitted from the snapshot.
            complete = False
        if prior:
            net, (idx, scope, cookie, records) = prior
            observed = {s["mac"] for s in stations}
            if len(observed) != len(stations) or observed - records.keys():
                complete = False
            elif removed := records.keys() - observed:
                # A pure departure on a fully ordinary BSS cannot add a new MLO
                # member. Keep the old fence for mixed, unclassified or unstable
                # ports; the target must have a different SSID and disjoint MACs.
                if (idx and cookie and all(role == 1 and owner == link and gen and not ticket
                                           for link, (role, owner, gen, ticket) in records.items())):
                    ordinary_churn[port] = (cookie, set(records))
                else:
                    complete = False
            for link, (role, owner, gen, ticket) in records.items():
                if role == 2:
                    endpoint = [port, v.get("id"), net, idx, scope, cookie, link, gen, ticket]
                    cohorts.setdefault(owner, []).append(endpoint)
    for v in vaps:
        port = tuple(v.get(k) for k in ("name", "bssid", "essid", "radio"))
        if port not in before:
            continue
        network, (idx, scope, cookie, records) = before[port]
        if network != networks.get(port[:2]) or not idx or not cookie:
            continue
        for s in v.get("sta_table", ()):
            mac = s["mac"]
            role, owner, generation, ticket = records.get(mac, (0, None, 0, 0))
            if role == 1 and owner == mac and generation and not ticket:
                form = [port, v.get("id"), network, idx, scope, cookie, mac, generation]
                keys[port[0], mac] = hashlib.sha256(json.dumps(form, separators=(",", ":")).encode()).hexdigest()
            elif role == 2 and owner and generation and ticket and network and scope and complete:
                members = cohorts[owner]
                if ordinary_churn:
                    addresses = {owner} | {r[6] for r in members}
                    if any(p[2] == port[2] or old_cookie != cookie or not addresses.isdisjoint(peers)
                           for p, (old_cookie, peers) in ordinary_churn.items()):
                        continue
                if (len(members) > 3 or len({r[0][3] for r in members}) != len(members) or
                        any(r[0][2] != port[2] or r[1] != v.get("id") or r[2] != network or
                            r[4] != scope or r[5] != cookie or r[8] != ticket or not r[3] or not r[7]
                            or networks.get(r[0][:2]) != network for r in members)):
                    continue
                members = sorted(members, key=lambda r: (r[0], r[6]))
                form = [port, mac, owner, members]
                keys[port[0], mac] = "mlo:" + hashlib.sha256(json.dumps(form, separators=(",", ":")).encode()).hexdigest()
    return keys


def retry_sample(row, name, mac, uptime, now, floor, key=None, oid_at=0, fresh=False):
    """A table lives <60s. A later OID can supersede it, never extend its TTL."""
    if not isinstance(row, dict) or type(row.get("time")) not in (int, float):
        return
    when = row["time"]
    if not now - 60 < when <= now:
        return
    age = now - when
    members, values = row.get("members"), row.get("stations")
    if not isinstance(members, dict) or members.get(mac) != name or not isinstance(values, dict):
        return
    marks = row.get("associations")
    stamp = marks.get(mac) if isinstance(marks, dict) else None
    same = key is not None and stamp == key
    if key is not None and stamp is not None and not same:
        return
    # LuCI seals each table/link only after the originating strict post-census.
    if isinstance(stamp, str) and stamp.startswith("mlo:"):
        verified = row.get("mlo_verified")
        same = same and isinstance(verified, dict) and verified.get(mac) is True
        if not same and not fresh and (not floor or when < floor):
            return
    if floor is not None and when < floor and not same:
        return
    if not fresh and (uptime <= age if type(uptime) is int else not same):
        return
    value = values.get(mac)
    overrides = row.get("oid")
    if same and overrides is not None and not isinstance(overrides, dict):
        return
    if same and isinstance(overrides, dict) and mac in overrides:
        override = overrides[mac]
        if (not isinstance(override, list) or len(override) != 2 or type(override[0]) not in (int, float)
                or not when <= override[0] <= now):
            return
        when, value = override
    if when >= oid_at and type(value) is int and value >= 0:
        return value


def _fill_cached_retries(pending, oid_at, cache_path=None, min_time=0, associations=None):
    """Reuse optional LuCI samples without starting iwpriv, reading kmsg or waiting on writers."""
    try:
        fd = os.open(cache_path or _LUCI_RETRY_CACHE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as src:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or
                    info.st_mode & 0o077 or info.st_size > _CACHE_LIMIT):
                return
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
            buf = src.read(_CACHE_LIMIT + 1)
        if len(buf) > _CACHE_LIMIT:
            return
        cache = json.loads(buf)
    except (OSError, ValueError, RecursionError):
        return
    if not isinstance(cache, dict):
        return
    now = time.monotonic()
    for band, ifname, sta in pending:
        row = cache.get(band)
        mac = sta["mac"]
        key = (ifname, mac)
        value = retry_sample(row, ifname, mac, sta.get("uptime"), now, min_time,
                             (associations or {}).get(key), oid_at.get(key, 0))
        # The direct TR-181 field is UINT; do not switch its range on fallback.
        if value is not None and value <= 0xffffffff:
            sta["tx_retries"] = value


def add_radio_measurements(report, snapshot, surveys):
    rows = snapshot["radios"]
    direct_stats = has_link_stats()
    try:
        passive = direct_stats and _SURVEY_ABI.read_bytes() in (b"1", b"1\n")
    except OSError:
        passive = False
    countries = {row.get("country") for row in rows.values() if row.get("up")}
    if len(countries) == 1:
        country = COUNTRY_CODES.get(countries.pop())
        if country:
            report["country_code"] = country
    with ExitStack() as stack:
        try:
            sock = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        except OSError:
            sock = None
        workspace = native_collect.Workspace() if passive and sock and native_collect.library else None
        for radio, current in zip(report["radio_table"], report["radio_table_stats"]):
            band = radio["radio"]
            row = rows[band]
            vaps = [v for v in report["vap_table"] if v["radio"] == band and v.get("channel") == row.get("channel")]
            if passive:
                main = next((v for v in vaps if v["name"] == row.get("ifname")), None)
                sample = surveys.passive(sock, row, current, main, radio, workspace)
            else:
                sample = surveys.sample(band, row, current.get("bw"))
            source = ("brf1" if sample else "brf1_unavailable") if passive else None
            if not passive and "cu_total" in sample:
                source = "nl80211"
            if not passive and sock is not None and row.get("up") and row.get("ifname"):
                hw = radio_counters(sock, row["ifname"])
                if "noise" in hw:
                    sample.setdefault("noise", hw["noise"])
                current.update(hw)
            airtime = ("cu_total", "cu_self_rx", "cu_self_tx")
            # Network defaults omitted directions in this group to zero.
            if all(k in sample for k in airtime):
                radio["athstats"] = {k: sample[k] for k in airtime}
                radio["athstats"]["cu_interf"] = sample["cu_total"] - sample["cu_self_rx"] - sample["cu_self_tx"]
                if "noise" in sample:
                    radio["athstats"]["noise_floor"] = sample["noise"]
            if not passive and sock is not None and row.get("up") and vaps and not any(k in sample for k in airtime):
                cu = map_utilization(sock, vaps[0])
                if cu is not None:
                    sample["cu_total"] = cu
                    source = "map"
            current.update(sample)
            for vap in vaps:
                vap.update(sample)
                if row.get("frequency"):
                    vap["freq"] = row["frequency"]
            snapshot.setdefault("_be14_airtime", {})[band] = source or "unavailable"
        sightings = {} if direct_stats else address_sightings(report["vap_table"])
        pending = []
        for vap in report["vap_table"]:
            if sock is not None:
                for key, value in bss_counters(sock, vap["name"]).items():
                    # LuCI and UCG share the net_device drop series. A private
                    # BSS MIB can omit kernel-side drops; do not splice it in.
                    if key in ("rx_dropped", "tx_dropped"):
                        continue
                    # Keep the net_device traffic series continuous across upgrades.
                    if key in _PACKET_TYPES or key not in vap:
                        vap[key] = value
            stations = vap.get("sta_table") or []
            idle = (station_idle_times(vap["name"]) if stations and
                    os.path.exists("/sys/class/net/" + vap["name"] + "/phy80211") else {})
            for sta in stations:
                if sta["mac"] in idle:
                    sta["idletime"] = idle[sta["mac"]]
                if not direct_stats and sightings[sta["mac"]] == 1:
                    key = (vap["name"], sta["mac"])
                    counters = station_counters(sock, *key) if sock is not None else {}
                    sta.update(counters)
                    if "tx_retries" in counters:
                        surveys.retry_oid_at[key] = time.monotonic()
                    # InformIdentity only exports paired driver counters.
                    # Never match a controller association to the LuCI cache,
                    # whose key cannot prove the controller binding.
                    elif "tx_retries" not in sta and "_be14_before" not in snapshot:
                        pending.append((vap["radio"], vap["name"], sta))
        # Association snapshots can briefly omit a still-connected link. Retain
        # its newer OID fence until every older fallback sample has expired.
        cutoff = time.monotonic() - 60
        if surveys.retry_oid_at and min(surveys.retry_oid_at.values()) <= cutoff:
            surveys.retry_oid_at = {key: value for key, value in surveys.retry_oid_at.items() if value > cutoff}
        if pending:
            associations = retry_associations(report["vap_table"], snapshot.get("_be14_before", {}), snapshot.get("aps", ()))
            _fill_cached_retries(pending, surveys.retry_oid_at, min_time=snapshot.get("_be14_retry_after", 0),
                                 associations=associations)
