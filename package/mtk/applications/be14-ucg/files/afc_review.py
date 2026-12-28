"""Offline review of a single AFC exchange. Never grants transmit rights."""
from datetime import datetime, timezone
import json
import math
import re
import time


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate field")
    return obj


def load_exchange(path):
    with open(path, "rb") as stream:
        data = stream.read(262145)
    return decode_exchange(data)


def decode_exchange(data):
    if len(data) > 262144:
        raise ValueError("oversized AFC message")
    return json.loads(data, object_pairs_hook=_unique, parse_constant=_reject)


def _reject(_):
    raise ValueError("invalid number")


def _items(value, maximum=256):
    if not isinstance(value, list) or not 0 < len(value) <= maximum:
        raise ValueError("invalid array")
    return value


def _string(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("empty identifier")
    return value


def _power(value):
    if type(value) not in (int, float) or not -128 <= value <= 36:
        raise ValueError("invalid power")
    # Round down to the half-dB resolution used by the private driver.
    return math.floor(value * 2) / 2


def _ranges(rows, limits):
    result = []
    for row in _items(rows):
        span = row["frequencyRange"] if limits else row
        lo, hi = span["lowFrequency"], span["highFrequency"]
        if type(lo) != int or type(hi) != int or not 5925 <= lo < hi <= 7125:
            raise ValueError("invalid frequency interval")
        if limits:
            if ("maxPsd" in row) == ("maxPSD" in row):
                raise ValueError("ambiguous PSD")
            power = _power(row.get("maxPsd", row.get("maxPSD")))
        else:
            power = None
        result.append((lo, hi, power))
    return sorted(result)


def _cover(ranges, start, end):
    cursor = start
    for lo, hi, _ in ranges:
        if lo > cursor:
            break
        cursor = max(cursor, hi)
        if cursor >= end:
            return True
    return False


_WIDTH = {131: 20, 132: 40, 133: 80, 134: 160, 137: 320}


def _channels(rows, limits):
    result = {}
    for row in _items(rows, 32):
        op = row["globalOperatingClass"]
        if type(op) != int or op not in (131, 132, 133, 134, 135, 136, 137):
            raise ValueError("unsupported operating class")
        channels = _items(row["channelCfi"], 64)
        powers = _items(row["maxEirp"], 64) if limits else [None] * len(channels)
        if len(channels) != len(powers):
            raise ValueError("power count mismatch")
        for ch, power in zip(channels, powers):
            if type(ch) != int or not 1 <= ch <= 233:
                raise ValueError("invalid channel")
            value = _power(power) if limits else None
            if op not in _WIDTH:
                continue  # no contiguous WEXT comparison for 80+80 or channel 2
            width = _WIDTH[op]
            first = width // 10 - 1
            step = 32 if op == 137 else width // 5
            if ch < first or (ch - first) % step or 5950 + 5*ch + width//2 > 7125:
                raise ValueError("invalid center channel")
            if (op, ch) in result:
                raise ValueError("duplicate center channel")
            result[op, ch] = value
    return result


def review(request, reply, sample, now=None):
    """Compare 20 MHz WEXT bins and list explicitly returned wider channels."""
    if request["version"] not in ("1.4", "1.4.0") or request["version"] != reply["version"]:
        raise ValueError("version mismatch")
    req, = _items(request["availableSpectrumInquiryRequests"], 1)
    res, = _items(reply["availableSpectrumInquiryResponses"], 1)
    certs = _items(req["deviceDescriptor"]["certificationId"], 32)
    if (_string(req["requestId"]) != res["requestId"] or
            _string(res["rulesetId"]) not in {_string(c["rulesetId"]) for c in certs}):
        raise ValueError("reply mismatch")
    code = res["response"]["responseCode"]
    if type(code) != int or code != 0:
        raise ValueError("unsuccessful response")
    stamp = res["availabilityExpireTime"]
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z", stamp):
        raise ValueError("expected UTC expiry")
    expiry = datetime.fromisoformat(stamp[:-1]).replace(tzinfo=timezone.utc).timestamp()
    now = time.time() if now is None else now
    if now < 1704067200:
        raise ValueError("clock not synchronized")
    remaining = max(0, int(expiry - now))
    result = dict(grant_verified=False, auto_sp=False, expires_utc=stamp,
                  remaining_seconds=remaining, limits_20mhz=[], explicit_wide_limits=[],
                  time_state="expired" if not remaining else "expiring" if remaining <= 300 else "current",
                  driver_comparison="unavailable")
    if not remaining:
        return result
    ranges, channels = [], {}
    if "availableFrequencyInfo" in res:
        ranges = _ranges(res["availableFrequencyInfo"], True)
        requested = _ranges(req["inquiredFrequencyRange"], False)
        if any(not _cover(requested, lo, hi) for lo, hi, _ in ranges):
            raise ValueError("unrequested frequency range")
    if "availableChannelInfo" in res:
        channels = _channels(res["availableChannelInfo"], True)
        asked = _channels(req["inquiredChannels"], False)
        if not channels or not channels.keys() <= asked.keys():
            raise ValueError("no matching channel response")
    # Never synthesize wide-channel permissions from a set of narrow ones.
    for (op, ch), power in sorted(channels.items()):
        if op == 131:
            continue
        width, center = _WIDTH[op], 5950 + 5*ch
        start, end = center - width//2, center + width//2
        if ranges:
            if not _cover(ranges, start, end):
                continue
            gain = math.floor(20 * math.log10(width)) / 2
            power = min(power, min(psd + gain for lo, hi, psd in ranges
                                   if lo < end and hi > start))
        result["explicit_wide_limits"].append(dict(center_mhz=center, width_mhz=width,
                                                   limit_dbm=power))
    for i in range(46):
        ch, center = 1 + 4*i, 5955 + 20*i
        bounds = []
        if channels:
            if (131, ch) not in channels:
                continue
            bounds.append(channels[131, ch])
        if ranges:
            if not _cover(ranges, center - 10, center + 10):
                continue
            bounds.extend(psd + 13 for lo, hi, psd in ranges
                          if lo < center + 10 and hi > center - 10)
        if bounds:
            result["limits_20mhz"].append(dict(center_mhz=center, limit_dbm=min(36, *bounds)))
    if not result["limits_20mhz"] and result["explicit_wide_limits"]:
        return result
    if not result["limits_20mhz"]:
        raise ValueError("no complete 20 MHz bin")
    if sample and sample.get("table_state") == "observed" and sample.get("limits_20mhz"):
        limits = {row["center_mhz"]: row["limit_dbm"] for row in result["limits_20mhz"]}
        outside = [row["center_mhz"] for row in sample["limits_20mhz"]
                   if row["center_mhz"] not in limits or row["limit_dbm"] > limits[row["center_mhz"]]]
        result.update(driver_comparison="outside" if outside else "within", outside_mhz=outside)
    return result
