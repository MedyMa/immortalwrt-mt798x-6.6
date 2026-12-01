import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import direct_wifi as wifi


class DirectWifiTests(unittest.TestCase):
    def setUp(self):
        self.token = "0123456789abcdef01234567"
        self.path = dict(network="wan", bridge="br-wan", gateway="192.168.1.1", issue=None,
                         bands={"ng": "radio2", "na": "radio5"}, aps=[])
        self.change = dict(action="create", request=self.token, ssid="Separate", key="private-pass",
                           bands=["ng", "na"], network="wan", bridge="br-wan", gateway="192.168.1.1")

    def test_only_new_sections_on_verified_uplink(self):
        with patch.object(wifi, "topology", return_value=self.path):
            aps, _ = wifi.plan(self.change, {})
            self.assertEqual([a["device"] for a in aps], ["radio2", "radio5"])
            for fields, reason in [({"bridge": "br-lan"}, "conflict"), ({"bands": ["6e"]}, "slot"),
                                   ({"bands": ["ng", "ng"]}, "slot"), ({"key": "short"}, "credentials")]:
                with self.assertRaisesRegex(wifi.DirectError, reason):
                    wifi.plan(dict(self.change, **fields), {})
            with self.assertRaisesRegex(wifi.DirectError, "duplicate"):
                wifi.plan(self.change, {"primary": dict(mode="ap", ssid="Separate", disabled="1")})
            with self.assertRaisesRegex(wifi.DirectError, "conflict"):
                wifi.plan(self.change, {aps[0]["section"]: dict(mode="ap", ssid="Renamed")})
            self.path["aps"] = [dict(ssid="Separate")]
            with self.assertRaisesRegex(wifi.DirectError, "duplicate"):
                wifi.plan(self.change, {})

    def test_removal_requires_ownership_and_the_displayed_revision(self):
        section = f"be14_direct_{self.token}_ng"
        owned = {".type": "wifi-iface", "mode": "ap", "be14_direct": self.token,
                 "ssid": "Separate", "network": "wan", "device": "radio2"}
        cfg = {section: owned, "primary": owned.copy(), f"be14_direct_{self.token}_na": {**owned, "be14_direct": "0"}}
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        config = Path(directory.name) / "wireless"
        config.write_text("option key 'before'\n")
        self.enterContext(patch.object(wifi, "WIRELESS_CONFIG", config))
        group = wifi.profiles(cfg)[self.token]
        self.assertEqual([row["section"] for row in group], [section])
        remove = dict(action="remove", id=self.token, revision=wifi.revision(group))
        with patch.object(wifi, "topology", side_effect=AssertionError("uplink may be offline")):
            self.assertEqual(wifi.plan(remove, cfg), (group, None))
        # An external commit that only changes the key is absent from the summary.
        staging = config.with_suffix(".tmp")
        staging.write_text("option key 'after'\n")
        staging.replace(config)
        with self.assertRaisesRegex(wifi.DirectError, "conflict"):
            wifi.plan(remove, cfg)
        remove["revision"] = wifi.revision(group)
        cfg[section]["ssid"] = "Recently changed"
        with self.assertRaisesRegex(wifi.DirectError, "conflict"):
            wifi.plan(remove, cfg)

    def test_native_vlan_must_match_bridge_and_wireless_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            settings = root / "br-wan/bridge"
            settings.mkdir(parents=True)
            (settings / "vlan_filtering").write_text("1")
            (settings / "default_pvid").write_text("20")
            entries = [{"ifname": port, "vlans": [{"vlan": vlan, "flags": ["PVID", "Egress Untagged"]}]}
                       for port, vlan in [("br-wan", 20), ("ra1", 20), ("ra2", 30)]]
            with patch.object(wifi, "NET", root), patch.object(wifi, "net_json", return_value=entries):
                self.assertTrue(wifi.native_bridge("br-wan"))
                self.assertTrue(wifi.native_bridge("br-wan", "ra1"))
                self.assertFalse(wifi.native_bridge("br-wan", "ra2"))
                (settings / "default_pvid").write_text("1")
                self.assertFalse(wifi.native_bridge("br-wan"))

    def test_retries_match_the_operation_and_never_return_passphrase(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(wifi, "JOB", Path(tmp) / "job"):
            wifi.record(self.change, "done")
            self.assertEqual(wifi.start(self.change), {"state": "done", "error": None})
            self.assertEqual(wifi.start(dict(self.change, key="different")), {"state": "failed", "error": "conflict"})
            self.assertNotIn(self.change["key"], wifi.JOB.read_text())
            self.assertNotIn("signature", wifi.progress(self.token))


if __name__ == "__main__":
    unittest.main()
