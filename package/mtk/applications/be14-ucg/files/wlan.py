"""Translate the locally bound UniFi WLAN to BE14 AP interfaces."""
import re

BANDS = {"wifi0": "ng", "wifi1": "na", "wifi2": "6e"}
FIELDS = ("ssid", "encryption", "key", "ieee80211w", "hidden", "isolate")
AUTO_FIELDS = FIELDS + ("disabled", "be14_ucg_managed", "network", "mldgroup", "be14_ucg_mlo")
TRUE = (True, 1, "1", "enabled", "true")
FALSE = (False, 0, "0", "disabled", "false")


def provision_network(snapshot):
    return snapshot.get("provision_network", snapshot.get("management_network"))


def flag(value):
    if value in TRUE:
        return "1"
    if value in FALSE:
        return "0"
    raise ValueError("invalid WLAN boolean")


def flat(text):
    if not isinstance(text, str):
        raise ValueError("invalid controller settings")
    values = {}
    for line in text.split("\n"):
        key, sep, value = line.rstrip("\r").partition("=")
        if sep and key and not key.startswith("#"):
            if key in values and values[key] != value:
                raise ValueError("ambiguous controller setting")
            values[key] = value
    return values


def groups(values, prefix):
    result = {}
    for key, value in values.items():
        parts = key.split(".", 2)
        if len(parts) == 3 and parts[0] == prefix and parts[1].isdigit():
            result.setdefault(parts[1], {})[parts[2]] = value
    return result


def valid_wlan_id(value):
    # Network can provision a site's numeric WLAN number or its ObjectId.
    return isinstance(value, str) and re.fullmatch(r"(?:[0-9]{1,10}|[0-9a-fA-F]{24})", value) is not None


def report_wlans(msg):
    if "system_cfg" in msg:
        rows = groups(flat(msg["system_cfg"]), "wireless").values()
    else:
        rows = msg["vap_table"]
        if not isinstance(rows, list):
            raise ValueError("invalid controller VAP table")
    by_band = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        band = row.get("radio") or BANDS.get(row.get("parent") or row.get("radio_name"))
        ssid = row.get("ssid") or row.get("essid")
        ident = str(row.get("id", ""))
        if (band not in BANDS.values() or not isinstance(ssid, str) or not 1 <= len(ssid.encode()) <= 32
                or not valid_wlan_id(ident) or row.get("usage", "user") != "user"
                or row.get("status") == "disabled" or row.get("enabled") in FALSE
                or row.get("is_guest") in TRUE or row.get("guest_policy") in TRUE):
            continue
        names = by_band.setdefault(band, {})
        # Distinct WLANs with an identical SSID on one band cannot be matched by name.
        if names.setdefault(ssid, ident) != ident:
            names[ssid] = None
    return by_band


def wlan_choices(mapping):
    choices = {}
    for band, names in (mapping or {}).items():
        for ssid, ident in names.items():
            if valid_wlan_id(ident):
                choices.setdefault((ident, ssid), []).append(band)
    return [dict(id=ident, ssid=ssid, bands=bands) for (ident, ssid), bands in sorted(choices.items())]


def automatic_choices(msg, mapping):
    result = []
    for choice in wlan_choices(mapping):
        ident = choice["id"]
        try:
            rows = sys_vaps(msg["system_cfg"], ident, automatic=True) if "system_cfg" in msg else msg["vap_table"]
        except ValueError:
            continue
        eligible = []
        for band in choice["bands"]:
            # The controller can assign different access policies to individual BSSes.
            offered = {band: dict(eligible=True, section=None, device=None)}
            try:
                plan(rows, dict(bindings=offered, automatic=True, management_network=None), ident)
            except ValueError:
                continue
            eligible.append(band)
        if eligible:
            result.append(dict(choice, bands=eligible))
    return result


def sys_vaps(text, wlan_id, automatic=False):
    values = flat(text)
    auths = groups(values, "aaa")
    masters = {m.get("devname") for m in groups(values, "mlo").values()
               if m.get("mode") == "master" and m.get("status", "enabled") in TRUE}
    filtered = {a.get("devname") for a in groups(values, "macacl").values()
                if a.get("devname") and a.get("status") not in FALSE and a.get("acl.status") not in FALSE
                and values.get("macacl.status") not in FALSE}
    rows = []
    for i, vif in groups(values, "wireless").items():
        if vif.get("id") != wlan_id:
            continue
        if automatic and vif.get("status") == "disabled":
            continue
        # Match the per-BSS authenticator by its devname; controller indices can differ.
        dev = vif.get("devname")
        matches = [a for a in auths.values() if dev and a.get("devname") == dev]
        auth = matches[0] if len(matches) == 1 else auths.get(i, {})
        if len(matches) > 1 or (dev and auth.get("devname", dev) != dev) or auth.get("ssid", vif.get("ssid")) != vif.get("ssid"):
            raise ValueError("ambiguous WLAN authenticator")
        row = dict(id=wlan_id, radio=BANDS.get(vif.get("parent")), essid=vif.get("ssid"))
        if (vif.get("usage", "user") != "user" or vif.get("status") == "disabled" or dev in filtered or
                vif.get("is_guest") in TRUE or auth.get("is_guest") in TRUE or
                vif.get("schedule_enabled") in TRUE or auth.get("radius.macacl.status") in TRUE or
                (vif.get("mac_acl.status") in TRUE and (vif.get("mac_acl.policy") == "allow" or
                 any(re.fullmatch(r"mac_acl\.\d+\.mac", k) for k in vif))) or
                auth.get("wpa.psk_file.status") in TRUE or vif.get("vlan", "0") not in ("", "0") or
                any(v.get("devname") == dev and v.get("id", "0") != "0" for v in groups(values, "vlan").values()) or
                (auth.get("br.devname", "br0") != "br0")):
            if not automatic:
                raise ValueError("unsupported WLAN network policy")
            rows.append(dict(row, restricted=True))
            continue
        mgmt = {token for k, v in auth.items() if re.fullmatch(r"wpa\.key\.\d+\.mgmt", k) for token in v.split()}
        if mgmt == {"OWE"}:
            security = "owe"
        elif "SAE" in mgmt and mgmt <= {"SAE", "WPA-PSK"}:
            security = "sae-mixed" if auth.get("wpa3.transition") in TRUE or "WPA-PSK" in mgmt else "sae"
        elif mgmt == {"WPA-PSK"} and auth.get("wpa") == "2":
            security = "psk2"
        elif not automatic or not auth:
            raise ValueError("unsupported WLAN authentication")
        else:
            rows.append(dict(row, restricted=True))
            continue
        if automatic and vif.get("mld") and values.get("mlo.status") in TRUE:
            if vif["mld"] not in masters:
                raise ValueError("unknown controller MLD")
            row["mld"] = vif["mld"]
        rows.append(dict(row, security=security, x_passphrase=auth.get("wpa.psk"),
                         hide_ssid=vif.get("hide_ssid"), isolate=vif.get("l2_isolation"),
                         pmf=auth.get("pmf.mode")))
    return rows


def mld_name(row):
    # system_cfg names the master on each link. Structured VAPs can use its numeric index.
    if "mlo_enabled" in row and flag(row["mlo_enabled"]) == "0":
        return None
    if "mld" in row:
        if not isinstance(row["mld"], str) or not re.fullmatch(r"mld[0-9]{1,3}", row["mld"]):
            raise ValueError("invalid controller MLD")
        return row["mld"]
    if "mlo_enabled" in row:
        index = str(row.get("mld_index", ""))
        if index and not re.fullmatch(r"[0-9]{1,3}", index):
            raise ValueError("invalid controller MLD index")
        return "mld" + index
    return None


def group_links(requested, expected, snapshot, wlan_id):
    """Only links of this controller WLAN may share the vendor driver's one multi-link group."""
    if not requested:
        return
    members = [b for b in requested if snapshot["bindings"][b].get("mlo_capable")]
    settings = [expected[b]["settings"] for b in members]
    if snapshot.get("mlo_busy"):
        status = "busy"
    elif len(members) < 2:
        status = "links"
    elif (len({requested[b] for b in members}) != 1 or
          any(s["encryption"] not in ("sae", "owe") or s["ieee80211w"] != "2" for s in settings) or
          len({tuple(s.get(k) for k in FIELDS) for s in settings}) != 1):
        status = "policy"
    else:
        status = "configured"
        for s in settings:
            s.update(mldgroup="1", be14_ucg_mlo=wlan_id)
    for b in requested:
        expected[b]["mlo_status"] = status


def plan(rows, snapshot, wlan_id, allow_withdraw=False):
    if not isinstance(rows, list):
        raise ValueError("invalid VAP table")
    changes, expected, restricted, requested = {}, {}, set(), {}
    automatic = snapshot.get("automatic", False)
    fields = AUTO_FIELDS if automatic else FIELDS
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid VAP entry")
        if str(row.get("id", "")) != wlan_id:
            continue
        if allow_withdraw and (row.get("status") == "disabled" or row.get("enabled") in FALSE):
            continue
        code = row.get("radio") or BANDS.get(row.get("radio_name"))
        if code not in BANDS.values():
            raise ValueError("unknown radio for bound WLAN")
        binding = snapshot["bindings"].get(code)
        if not binding:
            continue
        if code in expected or code in restricted:
            raise ValueError("duplicate WLAN for band")
        ssid = row.get("essid")
        if not isinstance(ssid, str) or not 1 <= len(ssid.encode()) <= 32 or re.search(r"[\x00-\x1f\x7f]", ssid):
            raise ValueError("invalid WLAN SSID")
        mode = {"wpapsk": "psk2", "wpa2-psk": "psk2", "wpa3-sae": "sae",
                "wpa2-wpa3": "sae-mixed"}.get(row.get("security"), row.get("security"))
        if (row.get("restricted") is True or row.get("usage", "user") != "user" or row.get("status") == "disabled"
                or any(flag(row.get(k, False)) == "1" for k in (
                    "guest_policy", "is_guest", "vlan_enabled", "dynamic_vlan", "mac_filter_enabled",
                    "schedule_enabled", "wlan_schedule_enabled", "radius_mac_auth_enabled", "radius_macacl_enabled",
                    "private_preshared_keys_enabled", "private_presharedkeys_enabled"))
                or bool(row.get("private_preshared_keys") or row.get("private_presharedkeys"))
                or any(row.get(k) not in (None, 0, "0", "") for k in ("vlan", "vlan_id"))
                or (mode is not None and (mode not in ("psk2", "sae", "sae-mixed", "owe")
                                          or (code == "6e" and mode not in ("sae", "owe"))))
                or flag(row.get("enabled", True)) == "0"):
            if allow_withdraw and (binding.get("missing") or
                                   (binding.get("managed_secondary") and binding.get("be14_ucg_managed") == "1")):
                restricted.add(code)
                continue
            raise ValueError("unsupported WLAN network policy")
        if automatic and (not binding.get("eligible") or ssid in snapshot.get("other_ssids", {})
                          or row.get("security") is None):
            raise ValueError("automatic WLAN requires an available secondary AP, distinct SSID and explicit security")
        after = {k: binding[k] for k in fields if binding.get(k) is not None}
        after["ssid"] = ssid
        if automatic:
            after.pop("disabled", None)
            after["be14_ucg_managed"] = "1"
            after["network"] = provision_network(snapshot)
            previous_group = after.pop("be14_ucg_mlo", None)
            if binding.get("missing") or previous_group:
                after["mldgroup"] = "0"
            name = mld_name(row)
            if name:
                requested[code] = name
        if mode is not None:
            after["encryption"] = mode
            if mode == "owe":
                after.pop("key", None)
            else:
                key = row.get("x_passphrase")
                if not isinstance(key, str) or re.search(r"[\x00-\x1f\x7f]", key) or not (
                        8 <= len(key.encode()) <= 63 or (mode == "psk2" and re.fullmatch(r"[0-9a-fA-F]{64}", key))):
                    raise ValueError("invalid WLAN passphrase")
                after["key"] = key
            pmf = row.get("pmf")
            after["ieee80211w"] = str(pmf if pmf is not None else {"sae": 2, "owe": 2, "sae-mixed": 1, "psk2": 0}[mode])
            if after["ieee80211w"] not in ("0", "1", "2") or (mode in ("sae", "owe") and after["ieee80211w"] != "2") or (mode == "sae-mixed" and after["ieee80211w"] == "0"):
                raise ValueError("invalid WLAN PMF policy")
        for wire, local in (("hide_ssid", "hidden"), ("isolate", "isolate")):
            if row.get(wire) is not None:
                after[local] = flag(row[wire])
            elif automatic:
                after[local] = "0"
        expected[code] = dict(section=binding["section"], device=binding["device"], settings=after)
    group_links(requested, expected, snapshot, wlan_id)
    if allow_withdraw:
        for code in snapshot["bindings"].keys() - expected.keys():
            b = snapshot["bindings"][code]
            if not (b.get("missing") or b.get("disabled") == "1" or b.get("managed_secondary")):
                raise ValueError("cannot withdraw a locally owned AP")
            expected[code] = dict(section=b["section"], device=b["device"], inactive=True)
            if code in restricted:
                expected[code]["restricted"] = True
    if set(expected) != set(snapshot["bindings"]):
        raise ValueError("controller has not provisioned every bound band")
    for code, target in expected.items():
        binding = snapshot["bindings"][code]
        before = {k: binding[k] for k in fields if binding.get(k) is not None}
        if target.get("inactive"):
            if binding.get("be14_ucg_managed") != "1":
                continue
            after = dict(before, disabled="1")
            if after.pop("be14_ucg_mlo", None):
                after["mldgroup"] = "0"
        else:
            after = target["settings"]
            if before.get("be14_ucg_mlo") and after.get("mldgroup") == "0":
                target["verify_ungrouped"] = True
        if before != after:
            changes[code] = dict(section=binding["section"], device=binding["device"], before=before, after=after)
            if binding.get("missing"):
                changes[code]["create"] = True
    return changes, expected
