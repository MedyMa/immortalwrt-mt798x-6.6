"""Default: 6 GHz policy only. Explicit --diagnostics: one local BSS sample."""

import json
import sys
import time
from socket import if_nametoindex

from native_collect import radio_policy


def afc_summary(iface, policy):
    if not policy.get("afc_compiled"):
        return {"state": "not_built", "ready": False}
    from afc_online import ERRORS, prepare, radio_stamp, read_config, status, transport
    result = {"state": "unavailable", "ready": False}
    try:
        cfg = read_config()
        if (cfg.get("interface") != iface or cfg.get("bssid") != policy["bssid"]
                or policy.get("afc_stop") != "none" or policy.get("afc_state") != "disabled"):
            return result
        # Validate provisioning locally. Only the separately enabled service
        # may send an inquiry. The editor never receives the profile itself.
        prepare(cfg, time.time())
        transport(cfg)
        result["ready"] = True
        current = status()
        if current["state"] != "response_received":
            result["state"] = current["state"]
        elif (current.get("interface") == iface and current.get("bssid") == policy["bssid"]
              and current.get("channel") == policy["channel"]
              and current.get("radio_stamp") == radio_stamp(policy)):
            # Only expose the reviewed bounds, never the inquiry or identity.
            limits = [{"center_mhz": row["center_mhz"], "limit_dbm": row["limit_dbm"]}
                      for row in current["limits_20mhz"][:46]]
            result.update(state="response_received", remaining=current["remaining_seconds"],
                          limits_20mhz=limits)
    except ERRORS:
        pass
    return result


def unavailable():
    return dict(links_state="unavailable", links=[], limited=False, airtime={"state": "unavailable"},
                management_tx_link_state="unavailable")


def snapshot(iface, diagnostics=False):
    index = if_nametoindex(iface)
    radio = radio_policy(iface)
    if not radio or (not diagnostics and not radio.get("six_ghz")):
        return unavailable() if diagnostics else None
    view = {k: radio[k] for k in ("bssid", "six_ghz", "he_power_mode", "auto_sp",
                                  "afc_state", "afc_stop", "table_state", "limits_20mhz")
            if k in radio}
    if radio["six_ghz"]:
        view["afc"] = afc_summary(iface, radio)
    if diagnostics:
        view.update(unavailable(), channel=radio["channel"])
        for key in ("hardware_radio", "operating_center_320", "puncture_bitmap"):
            if key in radio:
                view[key] = radio[key]
        try:
            from link_diagnostics import read_diagnostics
            view.update(read_diagnostics(iface, index, radio))
            if any("management_tx" in link for link in view["links"]):
                view["management_tx_link_state"] = "observed"
        except (ImportError, AttributeError, OSError, ValueError, KeyError, TypeError):
            # A staged upgrade or missing optional reader must not hide policy.
            pass
    if if_nametoindex(iface) != index or radio_policy(iface) != radio:
        return unavailable() if diagnostics else None
    return view


if __name__ == "__main__":
    diagnostics = len(sys.argv) == 3 and sys.argv[1] == "--diagnostics"
    try:
        if diagnostics:
            view = snapshot(sys.argv[2], diagnostics=True)
        else:
            view = snapshot(sys.argv[1]) if len(sys.argv) == 2 else None
    except (ImportError, OSError, ValueError, KeyError, TypeError):
        view = unavailable() if diagnostics else None
    print(json.dumps(view, separators=(",", ":")))
