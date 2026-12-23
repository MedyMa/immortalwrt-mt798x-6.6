"""Unprivileged unit tests for rule generation and UniFi accounting."""

import csv
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "files"), str(ROOT / "tools")]
import account
import gateway as g


class GatewayTests(unittest.TestCase):
    def test_destination_validation(self):
        self.assertEqual(g.targets("9.9.9.9 8.8.8.8 9.9.9.9"), "8.8.8.8, 9.9.9.9")
        for target in (
            "",
            "224.0.0.1",
            "::1",
            "0.0.0.0/0",
            "10.0.0.1",
            "192.168.2.1",
            "127.0.0.1",
            "1.1.1.1;drop",
            "8.8.8.8 " * 33,
        ):
            with self.subTest(target=target), self.assertRaises(ValueError):
                g.targets(target)

    def test_restricted(self):
        rules = g.rules(g.targets("8.8.8.8"))
        self.assertNotIn("snat", rules)
        self.assertNotIn("fw4 forward", rules)
        self.assertNotIn(g.DIRECT, rules)
        self.assertIn("th dport 443", rules)
        self.assertIn("ip daddr { 8.8.8.8 }", rules)

    def test_default_off(self):
        text = (ROOT / "files/config").read_text()
        self.assertIn("option enabled '0'", text)
        self.assertIn("option mode 'restricted'", text)
        self.assertNotIn("wireless", (ROOT / "files/init").read_text())

    def test_scoped_cleanup(self):
        from unittest.mock import patch

        data = (
            'counter accept comment "be14-ucg-gw-proxy" # handle 17\naccept comment "user" # handle 3\n'
        )
        with patch.object(g, "run", return_value=data):
            self.assertEqual(g.handles(), [("proxy", "17")])
            self.assertFalse(g.handles(g.HOOK))
            self.assertFalse(g.handles(g.FORWARD))


class AccountingTests(unittest.TestCase):
    def row(self, **overrides):
        data = {
            "UTC Date / Time": "2026-12-23T08:48:25.311Z",
            "Action": "allowed",
            "Direction": "outgoing",
            "Src. Ip": "192.168.222.96",
            "Src. MAC": "02:00:00:00:00:01",
            "Src. Zone": "Internal",
            "Dst. Zone": "External",
            "In": "R4-Test",
            "Out": "R4-Pilot",
            "Application": "GitHub",
            "Bytes": "556941",
            "Bytes Rec.": "552083",
            "Bytes Sent": "4858",
            "Flow Count": "2",
        }
        return dict(data, **overrides)

    def read(self, *rows, **kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / "flows.csv"
            with f.open("w", encoding="utf-8-sig", newline="") as out:
                w = csv.DictWriter(out, fieldnames=sorted(account.COLS), delimiter=";")
                w.writeheader()
                w.writerows(rows)
            return account.read_snapshot(
                f,
                network="192.168.222.0/24",
                ingress="R4-Test",
                vpn="R4-Pilot",
                wan="Internet 1",
                relay=["192.168.1.6", "192.168.222.117"],
                **kwargs,
            )

    def test_relay_and_unattributed_not_counted(self):
        result = self.read(
            self.row(),
            self.row(**{"Src. Ip": "192.168.1.6", "In": "Default", "Out": "Internet 1"}),
            self.row(**{"Src. Ip": "192.168.222.117"}),
            self.row(**{"Src. MAC": ""}),
            self.row(**{"Src. MAC": "00:00:00:00:00:00"}),
            self.row(**{"Src. Zone": "Gateway"}),
            self.row(Action="blocked"),
            self.row(Out="Internet 2"),
        )
        self.assertEqual(result["client_bytes"], 556941)
        self.assertEqual(
            {x["role"] for x in result["groups"]}, {"client", "infrastructure", "unknown_mac"}
        )

    def test_null_and_time(self):
        result = self.read(
            self.row(**{"Bytes Rec.": "null", "Bytes Sent": "null", "Bytes": "60"}),
            self.row(**{"UTC Date / Time": "2026-12-23T08:50:00Z"}),
            end=account.timestamp("2026-12-23T16:50:00+08:00"),
        )
        self.assertEqual(result["client_bytes"], 0)
        self.assertEqual(result["incomplete_rows"], 1)
        self.assertEqual(result["excluded"]["outside_interval"], 1)

    def test_bad_numbers(self):
        for bad in ("1", "-1", "null", "=CMD()"):
            with self.assertRaises(ValueError):
                self.read(self.row(Bytes=bad))

    def test_mac_filter(self):
        self.assertEqual(self.read(self.row(), mac="02:00:00:00:00:02")["client_bytes"], 0)
        with self.assertRaises(ValueError):
            self.read(self.row(), mac="ff:ff:ff:ff:ff:ff")


if __name__ == "__main__":
    unittest.main()
