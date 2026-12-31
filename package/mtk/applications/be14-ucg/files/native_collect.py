"""Read-only, process-local bindings to the packaged MT7990 collector."""
from contextlib import contextmanager
from pathlib import Path
from ipaddress import IPv6Address
from socket import inet_ntoa, if_nametoindex
import struct


def _load(path):
    library = CDLL(str(path))
    library.be14_peers.argtypes = [c_int, c_char_p, c_char_p, c_int, c_void_p, c_size_t]
    if hasattr(library, "be14_policy"):
        library.be14_policy.argtypes = [c_int, c_char_p, c_char_p, c_void_p, c_size_t]
    for symbol in ("be14_link_details", "be14_link_details_v2", "be14_link_details_v3"):
        if hasattr(library, symbol):
            getattr(library, symbol).argtypes = [c_int, c_char_p, c_char_p, c_void_p, c_size_t]
    library.be14_survey.argtypes = [c_int, c_char_p, c_char_p, c_int, c_void_p, c_size_t]
    if hasattr(library, "be14_airtime"):
        library.be14_airtime.argtypes = library.be14_survey.argtypes
    library.be14_signals.argtypes = [c_int, c_char_p, c_int, c_void_p, c_size_t]
    library.be14_counters.argtypes = [c_int, c_char_p, c_int, c_char_p, c_void_p]
    library.be14_devices.argtypes = [c_void_p, c_size_t]
    if hasattr(library, "be14_nl80211"):
        library.be14_nl80211.argtypes = [c_uint, c_uint, c_void_p, c_size_t, c_char_p]
    if hasattr(library, "be14_loadavg"):
        library.be14_loadavg.argtypes = [c_void_p, c_size_t]
    if hasattr(library, "be14_sensors") and hasattr(library, "be14_free_sensors"):
        library.be14_sensors.argtypes = [c_char_p, POINTER(c_void_p)]
        library.be14_free_sensors.argtypes = [c_void_p]
        library.be14_free_sensors.restype = None
    if hasattr(library, "be14_device_table") and hasattr(library, "be14_free_devices"):
        library.be14_device_table.argtypes = [POINTER(c_void_p)]
        library.be14_free_devices.argtypes = [c_void_p]
        library.be14_free_devices.restype = None
    if hasattr(library, "be14_system"):
        library.be14_system.argtypes = [POINTER(_SystemSample), POINTER(c_uint64), c_uint]
        library.be14_system.restype = None
    if hasattr(library, "be14_activity_batch"):
        library.be14_activity_batch.argtypes = [c_void_p, c_size_t]
    if hasattr(library, "be14_radio_totals"):
        library.be14_radio_totals.argtypes = [c_void_p, c_size_t, c_void_p]
    if hasattr(library, "be14_lan_table") and hasattr(library, "be14_free_lan"):
        library.be14_lan_table.argtypes = [c_uint, c_int, POINTER(c_void_p)]
        library.be14_free_lan.argtypes = [c_void_p]
        library.be14_free_lan.restype = None
    return library


try:
    from ctypes import (CDLL, POINTER, byref, c_char_p, c_int, c_size_t, c_void_p, c_uint64,
                        create_string_buffer, string_at, c_uint, Structure)

    class _SystemSample(Structure):
        _fields_ = [("ticks", c_uint64 * 8), ("memory", c_uint64 * 5), ("busy", c_uint64),
                    ("total", c_uint64), ("count", c_uint), ("present", c_uint)]

    library = _load(Path(__file__).resolve().with_name("be14_collect.so"))
except (ImportError, OSError, AttributeError):
    # Older installations and standalone source tools retain their Python
    # reader. Never retry an invalid driver result via a second reader.
    library = None


_PEER = struct.Struct("<6s6sBQQBBB6Q4sBII16sBII")
_HEADER = struct.Struct("<4sQ")
_SURVEY = struct.Struct("<5Q")
_AIRTIME = struct.Struct("<Q4b")
_SIGNAL = struct.Struct("<6sb")
_DEVICE = struct.Struct("=16s10Q")
_SENSOR = struct.Struct("=qq128s128s")
_IDLE = struct.Struct("=6sI")
_CHANNEL = struct.Struct("=Q32x4b")
_ACTIVITY = struct.Struct("=Qd12Q")
_LINK = struct.Struct("=2Q4i")
_TOTALS = struct.Struct("=6Q")
_RADIO_DELTA = struct.Struct("=3I")
_RADIO_TOTALS = struct.Struct("=2Id")
_LAN_ENTRY = struct.Struct("=I4B16s6sH3I")
_MISSING = 0xffffffff
_NO_PAIR = (2**64 - 1, 2**64 - 1)
_DEVICE_FIELDS = ("rx_bytes", "rx_packets", "rx_errors", "rx_dropped",
                  "tx_bytes", "tx_packets", "tx_errors", "tx_dropped", "rx_multicast", "tx_collisions")


def activity_batch(groups, now):
    """Pack only returning sessions. Leave association and ACK policy to the caller."""
    if library is None or not hasattr(library, "be14_activity_batch"):
        return None
    count = sum(len(links) for _, links, _, prior in groups if prior is not None)
    if not 0 < count <= 544:
        return None
    offset = 0
    try:
        buf = create_string_buffer(count * _ACTIVITY.size)
        for _, links, _, prior in groups:
            if prior is None:
                continue
            dt = now - prior.at
            for i, link in enumerate(links):
                sta = link.sta
                first = link.first if link.on_lan or link.on_native else sta
                old = prior.radio[i].get("retry") if prior.radio else None
                rx, tx = prior.values[i]
                a, b = old or _NO_PAIR
                x, y = link.first_mpdu or _NO_PAIR
                _ACTIVITY.pack_into(buf, offset, len(links), dt, rx, tx,
                                    first["rx_bytes"], first["tx_bytes"], sta["rx_bytes"], sta["tx_bytes"],
                                    a, b, x, y,
                                    sta.get("wifi_tx_attempts", _NO_PAIR[0]), sta.get("tx_retries", _NO_PAIR[1]))
                offset += _ACTIVITY.size
    except (MemoryError, OverflowError, struct.error):
        # Python also accepts counters outside the fixed-width ABI.
        return None
    if library.be14_activity_batch(buf, offset) == count:
        return buf


def activity_result(buf, index, count):
    offset = index * _ACTIVITY.size
    first = _LINK.unpack_from(buf, offset)
    if first[2] < 0:
        return None
    rows = [first]
    for i in range(1, count):
        rows.append(_LINK.unpack_from(buf, offset + i * _ACTIVITY.size))
    return rows, _TOTALS.unpack_from(buf, offset + _LINK.size)


def radio_totals(rows, samples):
    if (library is None or not hasattr(library, "be14_radio_totals")
            or not 0 < len(rows) <= 544 or len(samples) != len(rows)):
        return None
    try:
        buf = create_string_buffer(len(rows) * _RADIO_DELTA.size)
        out = create_string_buffer(_RADIO_TOTALS.size)
        for i, (sta, sample) in enumerate(zip(rows, samples)):
            _RADIO_DELTA.pack_into(buf, i * _RADIO_DELTA.size, sample.get("packet_delta", _MISSING),
                                   sta.get("wifi_tx_attempts_mov", _MISSING), sta.get("tx_retries_mov", _MISSING))
    except (MemoryError, OverflowError, struct.error):
        return None
    if library.be14_radio_totals(buf, len(buf), out) == 0:
        packets, retries, pct = _RADIO_TOTALS.unpack_from(out)
        result = {}
        if packets != _MISSING:
            result["tx_packets"] = packets
        if retries != _MISSING:
            result.update(tx_retries=retries, tx_retries_pct=round(pct, 2))
        return result


def _mac(value):
    if isinstance(value, str) and len(value) == 17:
        try:
            raw = bytes.fromhex(value.replace(":", ""))
            if len(raw) == 6 and raw.hex(":") == value:
                return raw
        except ValueError:
            pass


def _iface(name):
    if isinstance(name, str) and name.isascii() and "\0" not in name:
        return name.encode()
    return b""


def radio_policy(iface):
    """On-demand diagnostic snapshot. No grant is inferred from a driver table."""
    name = _iface(iface)
    if (not hasattr(library, "be14_policy") or not 0 < len(name) < 16
            or b"/" in name or name in (b".", b"..")):
        return None
    from socket import socket, AF_INET, SOCK_DGRAM
    try:
        ap = _mac((Path("/sys/class/net") / iface / "address").read_text().strip())
        if not ap:
            return None
        buf = create_string_buffer(65535)
        with socket(AF_INET, SOCK_DGRAM) as sock:
            count = library.be14_policy(sock.fileno(), name, ap, buf, len(buf))
    except (OSError, ValueError):
        return None
    if count != -2 and not 0 <= count <= 46:
        return None
    channel, eml, six, compiled, device, phase, code, expiry = struct.unpack_from("<6BHI", buf, 10)
    result = dict(bssid=ap.hex(":"), channel=channel,
                  eml_config=("disabled", "emlsr", "emlmr")[eml],
                  emlmr_operational=None, emlmr_control=False,
                  emlmr_blocked="no_mr_starec_or_ack", six_ghz=bool(six))
    if buf[:4] == b"BWP3":
        mask, center, band = struct.unpack_from("<HBB", buf, 140)
        result.update(hardware_radio=band, operating_center_320=center or None,
                      puncture_bitmap=mask if center else None)
    if buf[:4] in (b"BWP2", b"BWP3"):
        wm, wa, stop, _, epoch = struct.unpack_from("<8s8sBBQ", buf, 114)
        result.update(wm_build=wm.rstrip(b"\0").decode("ascii") or None,
                      wa_build=wa.rstrip(b"\0").decode("ascii") or None,
                      driver_epoch=epoch, emlmr_firmware="unverified", firmware_lease=False,
                      afc_stop=("none", "pending", "command_ack")[stop])
    if not six:
        return result
    # Mirror the HE operation field selection, not a measured RF power.
    mode = ("LPI", "SP", "LPI+SP")[device] if phase == 3 else "LPI"
    result.update(he_power_mode=mode, afc_compiled=bool(compiled),
                  afc_state=("idle", "disabled", "hold", "run")[phase] if compiled else "not_built",
                  response_code=code if compiled and (phase == 3 or code) else None,
                  expiry_raw=expiry or None, grant_verified=False, auto_sp=False,
                  table_state="invalid" if count == -2 else "unavailable", limits_20mhz=[])
    if count > 0:
        result["table_state"] = "observed"
        result["limits_20mhz"] = [
            dict(center_mhz=5955 + 20 * index, limit_dbm=half / 2)
            for index, half in struct.iter_unpack("Bb", buf[22:22 + 2 * count])]
    return result


def link_details(iface):
    """Compatibility list. Active means enabled by the driver's TID maps."""
    return link_details_status(iface)[1]


def link_details_status(iface, expected_bssid=None):
    """Return (state, MLO rows). An unclassified peer prevents a negative finding."""
    name = _iface(iface)
    read = (getattr(library, "be14_link_details_v3", None) or getattr(library, "be14_link_details_v2", None)
            or getattr(library, "be14_link_details", None))
    if (read is None or not 0 < len(name) < 16
            or b"/" in name or name in (b".", b"..")):
        return "unavailable", []
    from socket import socket, AF_INET, SOCK_DGRAM
    try:
        ap = _mac((Path("/sys/class/net") / iface / "address").read_text().strip())
        if not ap or (expected_bssid is not None and ap.hex(":") != expected_bssid):
            return "unavailable", []
        buf = create_string_buffer(65535)
        with socket(AF_INET, SOCK_DGRAM) as sock:
            n = read(sock.fileno(), name, ap, buf, len(buf))
    except (OSError, ValueError):
        return "unavailable", []
    return _decode_link_details(buf, n, ap)


def _decode_link_details(buf, n, ap):
    # The native call validates the exact wire length and masks. Its -1
    # cannot distinguish a missing ABI, short read or rejected driver table.
    if not 0 <= n <= 544 or len(buf) < _HEADER.size:
        return "unavailable", []
    magic, cookie = _HEADER.unpack_from(buf)
    if magic not in (b"BML9", b"BMLA", b"BMLB", b"BMLC") or not cookie:
        return "unavailable", []
    extended = magic != b"BML9"
    detail = struct.Struct("<6s6s6sBQQBBBBHHHBB")
    stride = detail.size + {b"BML9": 0, b"BMLA": 3, b"BMLB": 4, b"BMLC": 29}[magic]
    if _HEADER.size + n * stride > len(buf):
        return "unavailable", []
    seen, owners, result = set(), set(), []
    incomplete = False
    for i in range(n):
        offset = _HEADER.size + i * stride
        (bssid, link, owner, role, generation, ticket, setup, _, link_id, caps,
         valid, active, nstr, dl, ul) = detail.unpack_from(buf, offset)
        if bssid != ap or role not in (0, 1, 2):
            return "unavailable", []
        # A setup link may use its own MLD address. The same address on
        # another row (even an ordinary or unclassified peer) is ambiguous.
        if link in seen or link in owners or (role == 2 and (owner in owners or owner in seen)):
            return "ambiguous", []
        seen.add(link)
        if role != 2:
            incomplete |= role == 0
            continue
        owners.add(owner)
        row = dict(bssid=bssid.hex(":"), link_mac=link.hex(":"), mld_mac=owner.hex(":"),
                   cookie=cookie, generation=generation, ticket=ticket, setup=bool(setup),
                   link_id=link_id, valid_links=valid, active_links=active, nstr_bitmap=nstr,
                   tid_map_dl=dl, tid_map_ul=ul, emlsr_capable=bool(caps & 1),
                   emlmr_capable=bool(caps & 2), epcs_capable=bool(caps & 4))
        if extended:
            delay, bitmap, reserved = struct.unpack_from("<BBB", buf, offset + detail.size)
            if reserved:
                return "unavailable", []
            row.update(emlmr_delay_code=delay if caps & 2 else None,
                       emlmr_wtbl_band_mask=None if bitmap == 255 else bitmap,
                       emlmr_operational=None, emlmr_control=False)
            # BMLB appends a validity bit and the peer's N-1 field after
            # the complete BMLA prefix. Valid/active masks are not limits.
            capacity = struct.unpack_from("B", buf, offset + 50)[0] if magic in (b"BMLB", b"BMLC") else 0
            if capacity:
                if capacity & 0xf0 != 0x80:
                    return "unavailable", []
                raw = capacity & 0x0f
                row.update(peer_max_simultaneous_links_raw=raw, peer_max_simultaneous_links=raw + 1)
        if magic == b"BMLC":
            fields, drops, ok, err = struct.unpack_from("<BQQQ", buf, offset + 51)
            if fields & 1:
                row["tx_terminal_drops"] = drops
            if fields & 2:
                row["management_tx"] = {"ok": ok, "error": err}
        if caps & 8:
            row["mscs_capable"] = True
        result.append(row)
    if incomplete:
        return "partial", result
    if not result:
        return ("ordinary_only" if n else "empty"), []
    return "ok", result


class Workspace:
    """Allocate only for valid requests. Legacy WEXT may ignore short lengths."""
    def __init__(self):
        self.buf = None

    def _reserve(self, survey=False):
        if self.buf is not None:
            return
        if survey:
            # Reserve the full WEXT capacity but fault in only the pages used.
            # The ctypes view keeps its anonymous mapping alive.
            try:
                import mmap
                from ctypes import c_char
                region = mmap.mmap(-1, 65535, flags=mmap.MAP_PRIVATE)
                self.buf = (c_char * 65535).from_buffer(region)
                return
            except (ImportError, AttributeError, OSError, TypeError, ValueError):
                pass
        self.buf = create_string_buffer(65535)

    def peers(self, sock, name, bssid, view, factory, fields):
        ap = _mac(bssid)
        if not ap:
            return
        self._reserve()
        n = library.be14_peers(sock.fileno(), _iface(name), ap, view, self.buf, len(self.buf))
        if not 0 <= n <= 544:
            return
        magic, cookie = _HEADER.unpack_from(self.buf)
        records = factory()
        records.has_uplink = magic in (b"BML4", b"BML7", b"BML8")
        rows = memoryview(self.buf)[_HEADER.size:_HEADER.size + n * _PEER.size]
        for row in _PEER.iter_unpack(rows):
            link, owner, role, generation, ticket, setup, links, mask = row[:8]
            key = link.hex(":")
            records[key] = role, owner.hex(":"), generation, ticket
            if not role or magic == b"BML2":
                continue
            if setup:
                records.setup.add(key)
            records.link_counts[key] = links
            records.metrics[key] = {k: v for k, v, bit in zip(fields, row[8:13], (1, 1, 2, 2, 4)) if mask & bit}
            if mask & 8:
                records.tx_mpdus[key] = row[13]
            if records.has_uplink:
                v4, age, port, bridge, v6, age6, port6, bridge6 = row[14:]
                if age == 255:
                    records.uplink[key] = False
                elif port:
                    records.uplink[key] = inet_ntoa(v4), port, bridge, age
                if port6:
                    records.uplink6[key] = str(IPv6Address(v6)), port6, bridge6, age6
        return cookie, records

    def survey(self, sock, main, channel, percentages=False):
        ap = _mac(main.get("bssid"))
        if not ap or not 0 < channel <= 255:
            return
        self._reserve(survey=True)
        name = _iface(main["name"])
        if percentages and hasattr(library, "be14_airtime"):
            if library.be14_airtime(sock.fileno(), name, ap, channel, self.buf, len(self.buf)):
                return _AIRTIME.unpack_from(self.buf, 12)
            return
        if library.be14_survey(sock.fileno(), name, ap, channel, self.buf, len(self.buf)):
            return _SURVEY.unpack_from(self.buf, 12)

    def signals(self, sock, name, expected):
        if not 0 < len(expected) <= 544:
            return {}
        self._reserve()
        n = library.be14_signals(sock.fileno(), _iface(name), len(expected), self.buf, len(self.buf))
        if n <= 0 or n != len(expected):
            return {}
        rows = _SIGNAL.iter_unpack(memoryview(self.buf)[:n * _SIGNAL.size])
        all_links = {raw.hex(":"): dbm for raw, dbm in rows}
        if len(all_links) != n or all_links.keys() != expected.keys():
            return {}
        return {key: value for key, value in all_links.items() if value > -127}


def counters(sock, name, oid, fields, mac=None):
    values = (c_uint64 * 15)()
    mask = library.be14_counters(sock.fileno(), _iface(name), oid, _mac(mac), values)
    return {k: (-values[i] if k == "noise" else values[i])
            for i, k in enumerate(fields) if mask & (1 << i)}


_MEMORY_FIELDS = ("mem_total", "mem_free", "mem_buffer", "mem_cached", "mem_used")


def system(previous):
    if library is None or not hasattr(library, "be14_system"):
        return None
    out = _SystemSample()
    n = len(previous) if previous and 4 <= len(previous) <= 8 else 0
    baseline = (c_uint64 * n)(*previous) if n else None
    library.be14_system(byref(out), baseline, n)
    stats = {key: out.memory[i] for i, key in enumerate(_MEMORY_FIELDS) if out.present & (1 << i)}
    if out.total:
        stats["cpu"] = round(100 * out.busy / out.total, 1)
    return stats, tuple(out.ticks[:out.count]) if out.count else None


def nl80211(name, frequency=0, previous=None):
    """None selects the legacy reader. An incomplete dump clears its baseline."""
    if library is None or not hasattr(library, "be14_nl80211"):
        return None
    if type(frequency) is not int or not 0 <= frequency < 2**32:
        return None
    try:
        index = if_nametoindex(name)
    except (OSError, ValueError):
        return ({}, None) if frequency else {}
    old = None
    if (isinstance(previous, tuple) and len(previous) == 2 and previous[0] == index
            and isinstance(previous[1], bytes) and len(previous[1]) == _CHANNEL.size):
        old = previous[1]
    buf = create_string_buffer(_CHANNEL.size if frequency else 544 * _IDLE.size)
    n = library.be14_nl80211(index, frequency, buf, len(buf), old)
    if n == -1:
        return None
    if not frequency:
        if not 0 < n <= 544:
            return {}
        rows = _IDLE.iter_unpack(memoryview(buf)[:n * _IDLE.size])
        result = {mac.hex(":"): seconds for mac, seconds in rows}
        return result if len(result) == n else {}
    if n != 1:
        return {}, None
    mask, noise, *cu = _CHANNEL.unpack_from(buf)
    sample = {key: val for key, val in zip(("cu_total", "cu_self_tx", "cu_self_rx"), cu) if val >= 0}
    if -127 <= noise < 0:
        sample["noise"] = noise
    return sample, (index, buf.raw) if mask & 1 else None


def loadavg():
    if library is None or not hasattr(library, "be14_loadavg"):
        return None
    out = create_string_buffer(256)
    if library.be14_loadavg(out, len(out)):
        return out.value.decode("ascii").split()
    return []


def sensors(root):
    if library is None or not hasattr(library, "be14_free_sensors") or not hasattr(library, "be14_sensors"):
        return None
    ptr = c_void_p()
    try:
        count = library.be14_sensors(str(root).encode(), byref(ptr))
        if count == 0:
            return []
        if not 0 < count <= 512 or not ptr.value:
            return None
        from ctypes import c_char
        rows = (c_char * (count * _SENSOR.size)).from_address(ptr.value)
        return [(chip.partition(b"\0")[0].decode(), label.partition(b"\0")[0].decode(), value, fan)
                for value, fan, chip, label in _SENSOR.iter_unpack(rows)]
    except UnicodeError:
        return None
    finally:
        library.be14_free_sensors(ptr)


@contextmanager
def _lan_table(index, neigh):
    # The C allocation is live only while the caller consumes the records.
    # iter_unpack copies each fixed-size field, never a second full dump.
    lib = library
    if not (hasattr(lib, "be14_lan_table") and hasattr(lib, "be14_free_lan")):
        yield None
        return
    from ctypes import c_char
    ptr = c_void_p()
    try:
        count = lib.be14_lan_table(index, neigh, byref(ptr))
        if count == 0:
            yield ()
        elif 0 < count <= 4096 and ptr.value:
            data = (c_char * (count * _LAN_ENTRY.size)).from_address(ptr.value)
            yield _LAN_ENTRY.iter_unpack(data)
        else:
            yield None
    finally:
        lib.be14_free_lan(ptr)


def addresses(name=None, ipv4_only=False):
    """Project only the ip-address fields used for local ownership checks."""
    if not hasattr(library, "be14_lan_table"):
        return None
    import socket
    try:
        # Include links without addresses, just like 'ip -j address show'.
        def links():
            return {if_nametoindex(name): name} if name else dict(socket.if_nameindex())

        names = links()
        with _lan_table(next(iter(names)) if name else 0, False) as rows:
            if rows is None or names != links():
                return None
            result = {i: dict(ifindex=i, ifname=dev, addr_info=[]) for i, dev in names.items()}
            for i, family, prefix, scope, peer, addr, _, _, flags, preferred, valid in rows:
                v4 = family == socket.AF_INET
                if ipv4_only and not v4:
                    continue
                local = socket.inet_ntop(family, addr[:4] if v4 else addr)
                info = dict(local=local, family="inet" if v4 else "inet6", prefixlen=prefix,
                            scope="global" if scope == 0 else "non-global",
                            preferred_life_time=preferred, valid_life_time=valid)
                if peer:
                    info["peer"] = True
                for mask, key in ((4, "optimistic"), (8, "dadfailed"), (32, "deprecated"), (64, "tentative")):
                    if flags & mask:
                        info[key] = True
                result[i]["addr_info"].append(info)
        return list(result.values())
    except (OSError, ValueError, KeyError, AttributeError):
        return None


def lan_neighbors(name):
    """For the local PPE comparison only. Conflicting MACs always veto a join."""
    if not hasattr(library, "be14_lan_table"):
        return None
    from ipaddress import ip_address
    from socket import AF_INET
    try:
        index = if_nametoindex(name)
        with _lan_table(index, True) as rows:
            if rows is None or index != if_nametoindex(name):
                return None
            direct = {}
            for row in rows:
                addr = ip_address(row[5][:4] if row[1] == AF_INET else row[5])
                mac = row[6].hex(":")
                if direct.setdefault(addr, mac) != mac:
                    direct[addr] = None
        return direct
    except (OSError, ValueError):
        return None


def devices():
    if library is None:
        return
    # Copy just the populated records. Free even on short reads and allocation
    # failures, including the partially grown table on an invalid procfs row.
    if hasattr(library, "be14_device_table") and hasattr(library, "be14_free_devices"):
        ptr = c_void_p()
        try:
            count = library.be14_device_table(byref(ptr))
            if count == 0:
                return b""
            if 0 < count <= 4096 and ptr.value:
                return string_at(ptr, count * _DEVICE.size)
            return None
        finally:
            library.be14_free_devices(ptr)
    buf = create_string_buffer(128 * _DEVICE.size)
    count = library.be14_devices(buf, 128)
    if 0 <= count <= 128:
        return memoryview(buf)[:count * _DEVICE.size]


def select_devices(table, names):
    result = {}
    # Each Inform projects the same table for VAPs and uplink. Avoid
    # materializing ten Python integers per unrelated interface each time.
    wanted = {name.encode("utf-8", "surrogateescape"): name for name in names}
    for offset in range(0, len(table), _DEVICE.size):
        name = wanted.get(bytes(table[offset:offset + 16]).rstrip(b"\0"))
        if name is not None:
            result[name] = dict(zip(_DEVICE_FIELDS, _DEVICE.unpack_from(table, offset)[1:]))
    return result
