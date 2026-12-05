"""Translate UniFi's per-BSS settings to the WEXT wireless configuration."""
import re
import socket

TRUE = (True, 1, "1", "enabled", "true")
FALSE = (False, 0, "0", "disabled", "false")
FIELDS = ("bss_transition", "uapsd", "dtim_period", "wpa_group_rekey",
          "macfilter", "maclist", "macfile", "sae_anti_clogging", "sae_sync", "beacon_ap_name", "prefer_5ghz")


def flag(value):
    if value in TRUE:
        return "1"
    if value in FALSE:
        return "0"
    raise ValueError("invalid WLAN boolean")


def number(value, lower, upper):
    if not re.fullmatch(r"[0-9]{1,9}", str(value)) or not lower <= int(value) <= upper:
        raise ValueError("invalid WLAN policy value")
    return int(value)


def mac_list(entries):
    if not isinstance(entries, list):
        raise ValueError("missing MAC filter list")
    result = set()
    for entry in entries:
        if not isinstance(entry, str) or not re.fullmatch(r"(?:[\da-fA-F]{2}:){5}[\da-fA-F]{2}", entry, re.ASCII):
            raise ValueError("invalid MAC filter address")
        if int(entry[:2], 16) & 1 or entry == "00:00:00:00:00:00":
            raise ValueError("invalid MAC filter address")
        result.add(entry.lower())
    if len(result) > 129:
        raise ValueError("MAC filter exceeds BE14 capacity")
    return sorted(result)


def acl_settings(row):
    enabled = row.get("mac_filter_enabled")
    if enabled is None:
        if row.get("mac_filter_list") or row.get("mac_filter_policy"):
            raise ValueError("incomplete MAC filter policy")
        return {}
    if flag(enabled) == "0":
        return dict(macfilter=None, maclist=None, macfile=None)
    policy = row.get("mac_filter_policy")
    if policy not in ("allow", "deny"):
        raise ValueError("missing MAC filter policy")
    entries = mac_list(row.get("mac_filter_list"))
    return dict(macfilter=policy if entries or policy == "allow" else None, maclist=entries or None, macfile=None)


def wire_acl(options, prefix):
    """Read an indexed ACL. Reject unknown selectors instead of dropping entries."""
    fields = {k[len(prefix):]: v for k, v in options.items() if k.startswith(prefix)}
    if not fields:
        return {}
    if flag(fields.get("status", "enabled")) == "0":
        return dict(mac_filter_enabled=False)
    entries = {}
    for key, value in fields.items():
        if key in ("status", "policy"):
            continue
        match = re.fullmatch(r"([0-9]+)\.(mac|status|comment)", key)
        if not match:
            raise ValueError("unknown MAC filter format")
        entries.setdefault(match[1], {})[match[2]] = value
    row = dict(mac_filter_enabled=True, mac_filter_policy=fields.get("policy"),
               mac_filter_list=[e.get("mac") for e in entries.values() if flag(e.get("status", True)) == "1"])
    acl_settings(row)
    return row


def options(row, band):
    result = acl_settings(row)
    for wire, local in (("bss_transition", "bss_transition"), ("uapsd_enabled", "uapsd")):
        if row.get(wire) is not None:
            result[local] = flag(row[wire])
    dtim = row.get("dtim_period")
    if dtim is None and row.get("dtim_mode") is not None:
        mode = row["dtim_mode"]
        if mode not in ("default", "custom"):
            raise ValueError("invalid DTIM mode")
        dtim = row.get("dtim_" + band) if mode == "custom" else None
        if dtim is None:
            dtim = 1 if band == "ng" else 3
    if dtim is not None:
        result["dtim_period"] = str(number(dtim, 1, 255))
    if row.get("group_rekey") is not None:
        seconds = number(row["group_rekey"], 0, 0x3ffffff - 1)
        if 0 < seconds < 10:
            raise ValueError("group rekey interval below driver minimum")
        result["wpa_group_rekey"] = str(seconds)
    for name in ("sae_anti_clogging", "sae_sync"):
        if row.get(name) is not None:
            result[name] = str(number(row[name], 1, 255))
    if row.get("advertise_device_name_in_beacon") is not None:
        result["beacon_ap_name"] = None
        if flag(row["advertise_device_name_in_beacon"]) == "1":
            name = row.get("beacon_name") or socket.gethostname()
            if not isinstance(name, str) or not name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in name):
                raise ValueError("invalid beacon AP name")
            # Clip only at a UTF-8 character boundary. Hex keeps DAT separators out of the profile.
            result["beacon_ap_name"] = name.encode()[:32].decode("utf-8", "ignore").encode().hex()
    return result
