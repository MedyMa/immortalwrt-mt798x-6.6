import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import forward as f
import gateway as g


class ForwardTests(unittest.TestCase):
    def test_proof(self):
        desc = {"index": 0, "ifindex": 12, "generation": "7", "protocol": "vxlan", "synchronized": True}
        flow = {
            "tunnel": 0,
            "tunnel_generation": "6",
            "binding_verified": True,
            "npu_path": True,
            "hardware_count_available": True,
            "hardware_packets": "34",
            "hardware_bytes": "3400",
        }
        doc = {
            "schema": 4,
            "npu": {"coverage": "complete", "firmware_ready": True, "mcu_alive": True},
            "tunnels": {"coverage": "complete", "entries": [desc]},
            "flow_diagnostics": {
                "schema": 1,
                "source": "hnat_owner_ledger",
                "collection_enabled": True,
                "read_coverage": "complete",
                "available": True,
                "entries": [flow],
            },
        }
        self.assertEqual(f.proof(doc, 12), "no_binding")
        flow["tunnel_generation"] = "7"
        self.assertEqual(f.proof(doc, 12), "hardware_traffic")
        self.assertEqual(f.proof(doc, 11), "no_sync")
        flow["hardware_packets"] = "0"
        self.assertEqual(f.proof(doc, 12), "bound")
        flow["npu_path"] = False
        self.assertEqual(f.proof(doc, 12), "no_binding")
        doc["tunnels"]["coverage"] = "partial"
        self.assertEqual(f.proof(doc, 12), "unavailable")

    def test_direction(self):
        txt = """ppe-delta-v2 2000 505 9 5 0 9 1
192.168.1.20 9.9.9.9 35123 443 6 0 50 1
192.168.1.20 9.9.9.9 35123 443 6 1 200 3
9.9.9.9 192.168.1.20 443 35123 6 2 150 3
1.1.1.1 192.168.1.9 443 9021 6 2 100 1"""
        self.assertEqual(
            f.counts(txt, "192.168.1.20"),
            {
                "ms": 2000,
                "up": 50,
                "down": 350,
                "bridge": 150,
                "packets": 7,
                "unassigned": 5,
                "missed": 0,
            },
        )
        for bad in (txt.replace("v2", "v1"), txt.replace("505", "508"), txt[:-14]):
            with self.assertRaises(ValueError):
                f.counts(bad, "192.168.1.20")

    def test_bypass(self):
        self.assertEqual(
            g.exceptions('ip daddr @psw_white counter return comment "x" # handle 14'),
            [("ip daddr @psw_white", "14")],
        )
        for bad in [
            "",
            "ip daddr @psw_lan counter return # handle 10",
            "return # handle 1",
            "ip protocol tcp return # handle 3",
        ]:
            with self.assertRaises(RuntimeError):
                g.exceptions(bad)

    def test_unmanaged(self):
        with patch.object(g, "setting", return_value="0"), patch.object(g, "run", return_value=""):
            with self.assertRaises(RuntimeError):
                g.pair("unpair", "")
            self.assertFalse(g.pairing()["active"])

    def test_cleanup(self):
        with patch.object(f, "index", return_value=42), patch.object(f, "ip") as ip:
            f.remove(f.BR, 21)
            ip.assert_not_called()
            f.remove(f.BR, 42)
            ip.assert_called_once()
