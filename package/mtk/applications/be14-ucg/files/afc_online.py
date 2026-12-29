"""Opt-in AFC inquiries. No radio writes or trust in persisted grants."""
import fcntl
import http.client
import json
import math
import os
import re
import signal
import ssl
import stat
import sys
import time
from urllib.parse import urlsplit

from afc_review import _channels, _ranges, decode_exchange, review

CONFIG = "/etc/be14-afc.json"
STATE = "/var/run/be14-afc.json"
LOCK = "/var/run/be14-afc.lock"
CLOCK = "/var/run/be14-ucg-clock"
MAX_AGE = 12 * 3600
ERRORS = (OSError, ValueError, KeyError, TypeError, OverflowError, RecursionError,
          http.client.HTTPException, AttributeError, IndexError)


def _number(value, lo, hi):
    if type(value) not in (float, int) or not lo <= value <= hi:
        raise ValueError("invalid location")
    return value


def _secret(path):
    if not isinstance(path, str) or not re.fullmatch(r"/etc/[A-Za-z0-9._/-]+", path):
        raise ValueError("bad path")
    if not os.path.realpath(path).startswith("/etc/"):
        raise ValueError("credential outside /etc")
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_mode & 0o077:
        raise ValueError("require root-only regular file")
    return path


def read_config():
    with open(_secret(CONFIG), "rb") as stream:
        cfg = decode_exchange(stream.read(262145))
    if not isinstance(cfg, dict):
        raise ValueError("invalid provisioning")
    return cfg


def prepare(cfg, now):
    # A provisioner must refresh both the position and its validity. Never
    # ship serial numbers, coordinates, an endpoint or demo credentials.
    if cfg["enabled"] is not True or not re.fullmatch(r"[a-zA-Z0-9_-]{1,15}", cfg["interface"]):
        raise ValueError("disabled")
    if not re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", cfg["bssid"]):
        raise ValueError("invalid BSSID")
    if type(cfg.get("auto_sp", False)) is not bool:
        raise ValueError("invalid auto_sp")
    _number(cfg["location_valid_until"], now + 30, now + 86400)
    endpoint = cfg["endpoint"]
    if not isinstance(endpoint, str) or not endpoint.isascii() or any(ord(c) <= 32 for c in endpoint):
        raise ValueError("invalid endpoint")
    url = urlsplit(endpoint)
    if (url.scheme != "https" or not url.hostname or url.username is not None
            or url.port == 0 or url.fragment or url.query or not url.path.startswith("/") or "\\" in url.netloc):
        raise ValueError("invalid endpoint")
    inquiry = cfg["inquiry"].copy()
    if not isinstance(inquiry, dict):
        raise ValueError("invalid inquiry")
    dev = inquiry["deviceDescriptor"]
    ids = dev["certificationId"]
    if not isinstance(ids, list) or len(ids) != 1:
        raise ValueError("expected one certified ruleset")
    for value in (dev["serialNumber"], ids[0]["rulesetId"], ids[0]["id"]):
        if not isinstance(value, str) or not value.strip():
            raise ValueError("missing device identity")
    loc = inquiry["location"]
    ellipse = loc["ellipse"]
    if "linearPolygon" in loc or "radialPolygon" in loc:
        raise ValueError("multiple positions")
    _number(ellipse["center"]["latitude"], -90, 90)
    _number(ellipse["center"]["longitude"], -180, 180)
    _number(ellipse["minorAxis"], 0.001, _number(ellipse["majorAxis"], 0.001, 65000))
    _number(ellipse["orientation"], 0, 180)
    elev = loc["elevation"]
    if elev["heightType"] not in ("AGL", "AMSL"):
        raise ValueError("height reference")
    _number(elev["height"], -500, 10000)
    _number(elev["verticalUncertainty"], 0, 10000)
    if "inquiredFrequencyRange" in inquiry:
        _ranges(inquiry["inquiredFrequencyRange"], False)
    if "inquiredChannels" in inquiry:
        _channels(inquiry["inquiredChannels"], False)
    if not inquiry.get("inquiredFrequencyRange") and not inquiry.get("inquiredChannels"):
        raise ValueError("empty spectrum request")
    inquiry["requestId"] = os.urandom(16).hex()
    return url, dict(version="1.4", availableSpectrumInquiryRequests=[inquiry])


def transport(cfg):
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if "ca" in cfg:
        ctx.load_verify_locations(cafile=_secret(cfg["ca"]))
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if "cert" in cfg or "key" in cfg:
        ctx.load_cert_chain(_secret(cfg["cert"]), _secret(cfg["key"]), password=b"")
    if "token" in cfg:
        if not re.fullmatch(r"[A-Za-z0-9._~+/=-]{1,4096}", cfg["token"]):
            raise ValueError("invalid token")
        headers["Authorization"] = "Bearer " + cfg["token"]
    if "token" not in cfg and "cert" not in cfg:
        raise ValueError("no credentials")
    return ctx, headers


def post(cfg, url, request):
    ctx, headers = transport(cfg)
    conn = http.client.HTTPSConnection(url.hostname, url.port or 443, timeout=10, context=ctx)
    try:
        conn.request("POST", url.path, json.dumps(request, allow_nan=False).encode(), headers)
        reply = conn.getresponse()
        if reply.status != 200 or reply.getheader("Content-Encoding", "identity") != "identity":
            raise ValueError("unexpected AFC response")
        return decode_exchange(reply.read(262145))
    finally:
        conn.close()


def elapsed():
    # Include suspend in the relative deadline on Linux.
    if hasattr(time, "CLOCK_BOOTTIME"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def radio_stamp(view):
    return [view.get(k) for k in ("driver_epoch", "wm_build", "wa_build",
                                  "he_power_mode", "afc_stop", "response_code")]


def binding(cfg):
    from native_collect import radio_policy
    view = radio_policy(cfg["interface"])
    if (not view or not view["six_ghz"] or not view.get("afc_compiled")
            or view["bssid"] != cfg["bssid"]):
        raise ValueError("wrong radio")
    if view.get("afc_stop") != "none" or view.get("afc_state") != "disabled":
        raise ValueError("radio quarantined")
    return view


def revision():
    info = os.stat(CONFIG)
    return [info.st_ino, info.st_mtime_ns, info.st_ctime_ns]


def inquire(cfg):
    stamp = revision()
    start = elapsed()
    wall = time.time()
    url, request = prepare(cfg, wall)
    before = binding(cfg)
    if not os.path.exists(CLOCK) or cfg != read_config() or stamp != revision():
        raise ValueError("configuration changed")
    response = post(cfg, url, request)
    after = binding(cfg)
    now = time.time()
    if (not os.path.exists(CLOCK) or cfg != read_config() or revision() != stamp or before != after or
            abs(now - wall - (elapsed() - start)) > 2):
        raise ValueError("changed during inquiry")
    result = review(request, response, after, now)
    ttl = min(result["remaining_seconds"], int(cfg["location_valid_until"] - now), MAX_AGE)
    if ttl <= 30:
        raise ValueError("expired or too short")
    # This WEXT ABI supplies telemetry only. It has neither an atomic
    # limit commit nor a firmware-enforced deadline across process crashes.
    primary = 5935 if after["channel"] == 2 else 5950 + after["channel"] * 5
    covered = any(row["center_mhz"] == primary for row in result["limits_20mhz"])
    result.update(state="response_received", remaining_seconds=ttl,
                  primary_20mhz_listed=covered, table_state=after["table_state"],
                  afc_state=after["afc_state"], expiry_raw=after["expiry_raw"],
                  time_state="expiring" if ttl <= 300 else "current", config_stamp=stamp,
                  radio_stamp=radio_stamp(after), auto_sp_requested=cfg.get("auto_sp", False),
                  sp_blocked="no_enforced_wext_lease", observed_at=now,
                  deadline=elapsed() + ttl, valid_until=now + ttl,
                  interface=cfg["interface"], bssid=after["bssid"], channel=after["channel"])
    return result


def _publish(data):
    tmp = STATE + ".new"
    with open(tmp, "w", encoding="utf-8") as out:
        json.dump(data, out, separators=(",", ":"))
    os.replace(tmp, STATE)


def inactive(reason):
    return dict(state=reason, auto_sp=False, grant_verified=False)


def current(data, wall, mono):
    if data["state"] != "response_received":
        return data
    left = min(data["deadline"] - mono, data["valid_until"] - wall)
    if not math.isfinite(left) or left < 1:
        return inactive("expired")
    if abs((data["deadline"] - mono) - (data["valid_until"] - wall)) > 2:
        return inactive("clock_changed")
    return dict(data, remaining_seconds=int(left), time_state="expiring" if left <= 300 else "current")


def checked(data):
    data = current(data, time.time(), elapsed())
    if data["state"] == "response_received":
        if not os.path.exists(CLOCK):
            return inactive("clock_unavailable")
        if revision() != data["config_stamp"]:
            return inactive("configuration_changed")
        view = binding(data)
        if (radio_stamp(view) != data.get("radio_stamp") or
                view["channel"] != data["channel"] or view["table_state"] != data["table_state"]
                or view["afc_state"] != data["afc_state"] or view["expiry_raw"] != data["expiry_raw"]):
            return inactive("radio_changed")
    return data


def status():
    try:
        with open(LOCK, "rb") as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return inactive("stopped")
            except BlockingIOError:
                with open(STATE, "rb") as stream:
                    result = checked(json.load(stream))
                try:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    return result
                return inactive("stopped")
    except ERRORS:
        return inactive("unavailable")


def timeout(signum, frame):
    raise TimeoutError("AFC request timed out")


def run():
    os.umask(0o077)
    signal.signal(signal.SIGALRM, timeout)
    with open(LOCK, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        _publish(inactive("starting"))
        retry = 30
        last = None
        while True:
            stage = "configuration_error"
            try:
                cfg = read_config()
                if cfg.get("enabled") is not True:
                    _publish(inactive("disabled"))
                    return
                stage = "clock_unavailable"
                if not os.path.exists(CLOCK) or time.time() < 1704067200:
                    raise ValueError("clock")
                stage = "inquiry_failed"
                signal.alarm(25)
                try:
                    data = inquire(cfg)
                finally:
                    signal.alarm(0)
                retry = 30
                delay = max(15, (data["deadline"] - elapsed()) * 0.8)
            except ssl.SSLError:
                data = inactive("tls_failed")
                delay = retry
                retry = min(900, retry * 2)
            except ERRORS:
                data = inactive(stage)
                delay = retry
                retry = min(900, retry * 2)
            _publish(data)
            event = (data["state"], data.get("driver_comparison"), data.get("time_state"))
            if event != last or data["state"] == "response_received":
                print("AFC:", *event, flush=True)
                last = event
            wake = elapsed() + delay
            while elapsed() < wake:
                time.sleep(min(15, max(0, wake - elapsed())))
                if data["state"] == "response_received":
                    try:
                        live = checked(data)
                    except ERRORS:
                        live = inactive("radio_unavailable")
                    if live["state"] != "response_received":
                        _publish(live)
                        print("AFC:", live["state"], flush=True)
                        break
                    if live["time_state"] != data["time_state"]:
                        print("AFC:", live["time_state"], flush=True)
                        data = live


if __name__ == "__main__":
    run()
