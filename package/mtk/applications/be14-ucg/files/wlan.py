"""Translate the locally bound UniFi WLAN to BE14 AP interfaces."""
import re

import wlan_policy as policy
import wlan_schedule as schedule
from wlan_policy import TRUE, FALSE, flag

BANDS = {"wifi0": "ng", "wifi1": "na", "wifi2": "6e"}
FIELDS = ("ssid", "encryption", "key", "ieee80211w", "hidden", "isolate")
AUTO_FIELDS = FIELDS + ("disabled", "be14_ucg_managed", "network", "mldgroup", "be14_ucg_mlo", "be14_ucg_scheduled")
LINK_FIELDS = FIELDS + ("macfilter", "maclist", "macfile", "be14_ucg_scheduled")


def provision_network(snapshot):
    return snapshot.get("provision_network", snapshot.get("management_network"))


def mlo_matches(snapshot, state, *, live=False):
    """A saved revision and the radio capabilities alone do not prove restored membership."""
    expected = state.get("mlo_bands", [])
    bindings = snapshot["bindings"]
    members = {b for b, v in bindings.items() if v.get("be14_ucg_mlo")}
    if state.get("mlo_status") != "configured":
        return not members and not expected
    if (not isinstance(expected, list) or not 2 <= len(expected) <= 3
            or not all(b in BANDS.values() for b in expected)
            or len(members) != len(expected) or members != set(expected)
            or snapshot.get("mlo_busy") or snapshot.get("stale_mlo")):
        return False
    network = provision_network(snapshot)
    first = bindings[expected[0]]
    if not network or not valid_wlan_id(snapshot.get("wlan_id")):
        return False
    for band in expected:
        link = bindings[band]
        if (not link.get("managed_secondary") or link.get("be14_ucg_managed") != "1"
                or link.get("be14_ucg_mlo") != snapshot.get("wlan_id") or link.get("mldgroup") != "1"
                or str(link.get("disabled", "0")).lower() not in ("0", "false", "off", "no")
                or link.get("network") not in (network, [network])
                or link.get("encryption") not in ("sae", "owe") or link.get("ieee80211w") != "2"
                or (link.get("encryption") == "sae" and not link.get("key"))
                or not link.get("ssid") or any(link.get(k) != first.get(k) for k in LINK_FIELDS)):
            return False
        if live and (not link.get("mlo_capable") or not link.get("bridge_attached")
                     or link.get("observed") != link["ssid"] or link.get("profile_group") != "1"
                     or link.get("applied", {}).get("mldgroup") != "1"):
            return False
    return True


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


def automatic_choices(msg, mapping, mlo_offers=None):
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
        if mlo_offers is None or len(eligible) < 2 or len(eligible) != len(choice["bands"]):
            continue
        # Check the complete authenticated offer together. A shared SSID or
        # a per-band policy check alone does not establish one controller MLD.
        group = {b: dict(eligible=True, mlo_capable=True, section=None, device=None) for b in eligible}
        try:
            _, targets = plan(rows, dict(bindings=group, automatic=True, management_network=None), ident)
        except ValueError:
            continue
        if all(t.get("mlo_status") == "configured" and t["settings"]["ssid"] == choice["ssid"]
               for t in targets.values()):
            # Never persist the planned settings or credentials for reporting.
            mode = targets[eligible[0]]["settings"]["encryption"]
            mlo_offers.append(dict(choice, bands=sorted(eligible), encryption=mode))
    return result


def sys_vaps(text, wlan_id, automatic=False):
    values = flat(text)
    auths = groups(values, "aaa")
    masters = {m.get("devname") for m in groups(values, "mlo").values()
               if m.get("mode") == "master" and m.get("status", "enabled") in TRUE}
    macacls = groups(values, "macacl")
    if values.get("macacl.status") in FALSE:
        macacls = {}
    qos = groups({k[4:]: v for k, v in values.items() if k.startswith("qos.vap.")}, "vap").values()
    vifs = groups(values, "wireless")
    vif_names = {v.get("devname") for v in vifs.values()}
    rows = []
    steering = groups(values, "bandsteering").values()
    for i, vif in vifs.items():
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
        try:
            acl = policy.wire_acl(vif, "mac_acl.")
            named = []
            for index, entry in macacls.items():
                if entry.get("status") in FALSE or entry.get("acl.status") in FALSE:
                    continue
                owner = entry.get("devname") or entry.get("acl")
                if owner is None:
                    # Do not silently drop enforcement when this table has no interface selector.
                    raise ValueError("unscoped MAC filter")
                if owner == dev or (owner == str(index) and vif.get("macacl") == owner):
                    named.append(entry)
                elif owner not in vif_names and entry.get("acl.policy") in ("allow", "deny"):
                    raise ValueError("unknown MAC filter selector")
            if len(named) > 1:
                raise ValueError("conflicting WLAN MAC filters")
            if named:
                separate = policy.wire_acl(named[0], "acl.")
                if (not separate or (policy.acl_settings(acl).get("macfilter") and
                                     policy.acl_settings(acl) != policy.acl_settings(separate))):
                    raise ValueError("unresolved WLAN MAC filter")
                acl = separate
            row.update(acl)
            if flag(vif.get("schedule_enabled", False)) == "1":
                entries = []
                for key, value in vif.items():
                    if not key.startswith("schedule_") or key in ("schedule_enabled", "schedule_invert"):
                        continue
                    match = re.fullmatch(r"schedule_([a-z]+)(?:\.[0-9]+)?", key)
                    if not match:
                        raise ValueError("unknown WLAN schedule selector")
                    entries.append(match[1] + "|" + value)
                row.update(schedule_enabled=True, schedule=entries, schedule_reversed=vif.get("schedule_invert", False))
            key = auth.get("wpa.psk")
            sae_keys = {k: v for k, v in auth.items() if k.startswith("sae.psk.")}
            if sae_keys:
                default = sae_keys.get("sae.psk.1.psk")
                if (not default or (key is not None and key != default)
                        or sae_keys.get("sae.psk.1.mac", "").lower() != "ff:ff:ff:ff:ff:ff"
                        or set(sae_keys) - {"sae.psk.1.psk", "sae.psk.1.mac"}):
                    raise ValueError("per-station SAE credentials")
                key = default
            if (vif.get("usage", "user") != "user" or vif.get("status") == "disabled" or
                    vif.get("is_guest") in TRUE or auth.get("is_guest") in TRUE or
                    auth.get("radius.macacl.status") in TRUE or auth.get("radius.das.status") in TRUE or
                    auth.get("radius.dad.status") in TRUE or auth.get("wpa.psk_file.status") in TRUE or
                    auth.get("wpa.psk_file") not in (None, "", "0", "disabled") or any(k.startswith("wpa.psk_file.") and
                        k != "wpa.psk_file.status" and auth.get("wpa.psk_file.status") not in FALSE for k in auth) or
                    vif.get("vlan", "0") not in ("", "0") or auth.get("br.devname", "br0") != "br0" or
                    any(v.get("devname") == dev and v.get("id", "0") != "0" for v in groups(values, "vlan").values()) or
                    (values.get("qos.status") in TRUE and any(q.get("devname") == dev and
                        any(k.endswith(".maxspeed") and v not in ("", "0", "-1") for k, v in q.items()) for q in qos))):
                raise ValueError("unsupported WLAN network policy")
        except ValueError:
            if not automatic:
                raise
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
        prefer = vif.get("no2ghz_oui")
        if (values.get("bandsteering.status") in TRUE and values.get("bandsteering.mode") == "prefer_5g" and
                any(pair.get("status", "enabled") in TRUE and dev in (pair.get("vap.1.devname"), pair.get("vap.2.devname"))
                    for pair in steering)):
            prefer = True
        rows.append(dict(row, security=security, x_passphrase=key, no2ghz_oui=prefer,
                         advertise_device_name_in_beacon=vif.get("advertise_ap_name"),
                         timezone=values.get("system.timezone"),
                         bss_transition=auth.get("bss_transition"), uapsd_enabled=vif.get("uapsd"),
                         dtim_period=vif.get("dtim_period"), group_rekey=auth.get("wpa.group_rekey"),
                         sae_anti_clogging=auth.get("sae.anti_clogging"), sae_sync=auth.get("sae.sync"),
                         hide_ssid=vif.get("hide_ssid"), isolate=vif.get("l2_isolation"),
                         pmf=auth.get("pmf.mode")))
    legacy_low = any(r.get("radio") == "ng" and r.get("no2ghz_oui") in TRUE for r in rows)
    if legacy_low:
        for r in rows:
            if r.get("radio") == "na":
                r["no2ghz_oui"] = True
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
    if snapshot.get("mlo_busy") or snapshot.get("stale_mlo"):
        # Do not turn a rejected controller MLD into ordinary secondary APs.
        # policy_plan() can still process withdrawals in closing-only mode.
        raise ValueError("MLO group unavailable")
    elif len(members) < 2:
        status = "links"
    elif (len({requested[b] for b in members}) != 1 or
          any(s["encryption"] not in ("sae", "owe") or s["ieee80211w"] != "2" for s in settings) or
          any(any(s.get(k) != settings[0].get(k) for k in LINK_FIELDS)
              for s in settings[1:])):
        status = "policy"
    else:
        status = "configured"
        for s in settings:
            s.update(mldgroup="1", be14_ucg_mlo=wlan_id)
    for b in requested:
        expected[b]["mlo_status"] = status


def personal_security(row):
    raw = row.get("security")
    mode = {"wpapsk": "psk2", "wpa2-psk": "psk2", "wpa3-sae": "sae",
            "wpa2-wpa3": "sae-mixed"}.get(raw, raw)
    if (row.get("wpa_enc") not in (None, "", "auto", "ccmp")
            or row.get("wpa3_enhanced_192") in TRUE
            or row.get("pmf_cipher") not in (None, "", "auto", "aes-128-cmac")):
        raise ValueError("unsupported WLAN cipher policy")
    if raw == "wpapsk" and flag(row.get("wpa3_support", False)) == "1":
        mode = "sae-mixed" if flag(row.get("wpa3_transition", False)) == "1" else "sae"
    elif raw == "wpapsk" and (row.get("wpa3_transition") in TRUE or row.get("wpa_mode") == "wpa1"):
        raise ValueError("unsupported WPA mode")
    if row.get("wpa_psk_radius") not in (None, "", "disabled") or row.get("sae_psk_vlan_required") in TRUE:
        raise ValueError("external or VLAN-specific credentials")
    key = row.get("x_passphrase")
    entries = row.get("sae_psk", [])
    if entries:
        if not isinstance(entries, list) or len(entries) != 1 or not isinstance(entries[0], dict):
            raise ValueError("multiple SAE credentials")
        entry = entries[0]
        if (mode not in ("sae", "sae-mixed") or entry.get("id") or entry.get("vlan") not in (None, 0, "0")
                or str(entry.get("mac", "")).lower() != "ff:ff:ff:ff:ff:ff"
                or not entry.get("psk") or key not in (None, entry["psk"])
                or entry.keys() - {"psk", "mac", "id", "vlan"}):
            raise ValueError("per-station SAE credentials")
        key = entry["psk"]
    pmf = row.get("pmf")
    if row.get("pmf_mode"):
        named = {"disabled": "0", "optional": "1", "required": "2"}.get(row["pmf_mode"])
        if named is None or (pmf is not None and str(pmf) != named):
            raise ValueError("ambiguous WLAN PMF policy")
        pmf = named
    if mode in ("sae", "sae-mixed", "psk2", "owe"):
        if mode != "owe" and (not isinstance(key, str) or re.search(r"[\x00-\x1f\x7f]", key) or not (
                8 <= len(key.encode()) <= 63 or (mode == "psk2" and re.fullmatch(r"[0-9a-fA-F]{64}", key)))):
            raise ValueError("invalid WLAN passphrase")
        pmf = str(pmf if pmf is not None else {"sae": 2, "owe": 2, "sae-mixed": 1, "psk2": 0}[mode])
        if (pmf not in ("0", "1", "2") or (mode in ("sae", "owe") and pmf != "2")
                or (mode == "sae-mixed" and pmf == "0")):
            raise ValueError("invalid WLAN PMF policy")
    return mode, key, pmf


def plan(rows, snapshot, wlan_id, allow_withdraw=False, minute=None, closing_only=False):
    if not isinstance(rows, list):
        raise ValueError("invalid VAP table")
    changes, expected, restricted, requested = {}, {}, set(), {}
    scheduled, steering = set(), {}
    automatic = snapshot.get("automatic", False)
    fields = (AUTO_FIELDS if automatic else FIELDS) + policy.FIELDS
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
        if code in expected or code in restricted or code in scheduled:
            raise ValueError("duplicate WLAN for band")
        ssid = row.get("essid")
        if not isinstance(ssid, str) or not 1 <= len(ssid.encode()) <= 32 or re.search(r"[\x00-\x1f\x7f]", ssid):
            raise ValueError("invalid WLAN SSID")
        try:
            mode, key, pmf = personal_security(row)
            isolate = row.get("isolate")
            if row.get("l2_isolation") is not None:
                if isolate is not None and flag(isolate) != flag(row["l2_isolation"]):
                    raise ValueError("conflicting WLAN isolation settings")
                isolate = row["l2_isolation"]
            windows = schedule.normalize(row)
            advanced = policy.options(row, code)
            if automatic:
                # The selected dedicated AP follows this complete controller revision.
                # Remove options that were withdrawn, including a previous allow list.
                for field in policy.FIELDS:
                    if binding.get("be14_ucg_managed") == "1" and field in binding and field not in advanced:
                        advanced[field] = None
            prefer = row.get("band_steering_enabled", row.get("no2ghz_oui"))
            if prefer is not None:
                steering[code] = flag(prefer)
                advanced["prefer_5ghz"] = "0"
            if snapshot.get("driver_policy") is False and (advanced.get("sae_sync") or advanced.get("sae_anti_clogging")
                    or advanced.get("beacon_ap_name") or steering.get(code) == "1" or (advanced.get("macfilter") and mld_name(row))):
                advanced = None
            if windows and (not automatic or (row.get("timezone") is not None and not isinstance(row["timezone"], str))):
                advanced = None
        except ValueError:
            advanced = None
        if (advanced is None or row.get("restricted") is True or row.get("usage", "user") != "user" or row.get("status") == "disabled"
                or any(flag(row.get(k, False)) == "1" for k in (
                    "guest_policy", "is_guest", "vlan_enabled", "dynamic_vlan", "wifi_rate_limit_enabled",
                    "radius_mac_auth_enabled", "radius_macacl_enabled",
                    "private_preshared_keys_enabled", "private_presharedkeys_enabled", "radius_das_enabled", "radius_das",
                    "radius_dac_enabled", "radius_das_dac_enabled"))
                or any(row.get(k) not in (None, "", -1, "-1", 0, "0") for k in ("qos_rate_max_down", "qos_rate_max_up"))
                or row.get("usergroup_id") not in (None, "", "default")
                or bool(row.get("private_preshared_keys") or row.get("private_presharedkeys"))
                or any(row.get(k) not in (None, 0, "0", "") for k in ("vlan", "vlan_id"))
                or (mode is not None and (mode not in ("psk2", "sae", "sae-mixed", "owe")
                                          or (code == "6e" and mode not in ("sae", "owe"))))
                or flag(row.get("enabled", True)) == "0"):
            if allow_withdraw and (binding.get("missing") or binding.get("disabled") == "1" or
                                   (binding.get("managed_secondary") and binding.get("be14_ucg_managed") == "1")):
                restricted.add(code)
                continue
            raise ValueError("unsupported WLAN network policy")
        local_minute = schedule.site_minute(row.get("timezone")) if windows and row.get("timezone") else minute
        paused = allow_withdraw and schedule.blocked(windows, local_minute)
        if paused:
            scheduled.add(code)
            continue
        if closing_only:
            expected[code] = dict(section=binding["section"], device=binding["device"], skipped=True)
            continue
        if automatic and (not binding.get("eligible") or ssid in snapshot.get("other_ssids", {})
                          or row.get("security") is None):
            raise ValueError("automatic WLAN requires an available secondary AP, distinct SSID and explicit security")
        after = {k: binding[k] for k in fields if binding.get(k) is not None}
        for name, value in advanced.items():
            if value is None:
                after.pop(name, None)
            else:
                after[name] = value
        after["ssid"] = ssid
        if automatic:
            after.pop("disabled", None)
            after["be14_ucg_managed"] = "1"
            if windows:
                after["be14_ucg_scheduled"] = "1"
            else:
                after.pop("be14_ucg_scheduled", None)
            after["network"] = provision_network(snapshot)
            previous_group = after.pop("be14_ucg_mlo", None)
            if binding.get("missing") or previous_group:
                after["mldgroup"] = "0"
            name = mld_name(row)
            if name:
                requested[code] = (name, tuple(map(tuple, windows)), (row.get("timezone") or None) if windows else None)
        if mode is not None:
            after["encryption"] = mode
            if mode == "owe":
                after.pop("key", None)
            else:
                after["key"] = key
            after["ieee80211w"] = pmf
        for local, value in (("hidden", row.get("hide_ssid")), ("isolate", isolate)):
            if value is not None:
                after[local] = flag(value)
            elif automatic:
                after[local] = "0"
        expected[code] = dict(section=binding["section"], device=binding["device"], settings=after)
        if "beacon_ap_name" in advanced and advanced["beacon_ap_name"] is None:
            expected[code]["verify_beacon_off"] = True
        if "macfilter" in advanced and advanced["macfilter"] is None:
            expected[code]["verify_acl_off"] = True
    if all(expected.get(b, {}).get("settings") for b in ("ng", "na")) and steering.get("ng") == "1":
        low, high = (expected[b]["settings"] for b in ("ng", "na"))
        if (all(low.get(k) == high.get(k) for k in ("ssid", "key", "encryption", "ieee80211w", "macfilter", "maclist"))
                and steering.get("na") != "0"):
            low["prefer_5ghz"] = high["prefer_5ghz"] = "1"
    group_links(requested, expected, snapshot, wlan_id)
    if allow_withdraw:
        for code in snapshot["bindings"].keys() - expected.keys():
            b = snapshot["bindings"][code]
            if not (b.get("missing") or b.get("disabled") == "1" or b.get("managed_secondary")):
                raise ValueError("cannot withdraw a locally owned AP")
            expected[code] = dict(section=b["section"], device=b["device"], inactive=True)
            if code in scheduled:
                expected[code]["scheduled"] = True
            if code in restricted:
                expected[code]["restricted"] = True
    if closing_only:
        # Keep a remaining pair intact, but never reload a single orphaned MLO link.
        withdrawing = any(t.get("inactive") and snapshot["bindings"][b].get("be14_ucg_mlo") == wlan_id
                          for b, t in expected.items())
        remaining = [b for b, t in expected.items() if t.get("skipped")
                     and snapshot["bindings"][b].get("be14_ucg_mlo") == wlan_id
                     and snapshot["bindings"][b].get("mldgroup") == "1"
                     and snapshot["bindings"][b].get("disabled") != "1"]
        if withdrawing and len(remaining) == 1:
            band = remaining[0]
            binding = snapshot["bindings"][band]
            if not binding.get("managed_secondary"):
                raise ValueError("cannot ungroup a locally owned AP")
            expected[band] = dict(section=binding["section"], device=binding["device"], ungroup_only=True)
    if set(expected) != set(snapshot["bindings"]):
        raise ValueError("controller has not provisioned every bound band")
    for code, target in expected.items():
        if target.get("skipped"):
            continue
        binding = snapshot["bindings"][code]
        before = {k: binding[k] for k in fields if binding.get(k) is not None}
        if target.get("ungroup_only"):
            after = dict(before, mldgroup="0")
            after.pop("be14_ucg_mlo")
        elif target.get("inactive"):
            if binding.get("be14_ucg_managed") != "1":
                continue
            after = dict(before, disabled="1")
            if target.get("scheduled"):
                after["be14_ucg_scheduled"] = "1"
            else:
                after.pop("be14_ucg_scheduled", None)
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
