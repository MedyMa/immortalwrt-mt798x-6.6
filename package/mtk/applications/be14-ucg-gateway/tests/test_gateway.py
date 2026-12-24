"""Unprivileged unit tests for rule generation and UniFi accounting."""

import csv
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_dual_stack_is_opt_in(self):
        self.assertIn("option ipv6 '0'", (ROOT / "files/config").read_text())
        self.assertNotIn(g.PEER6, g.rules("9.9.9.9"))
        with self.assertRaises(ValueError):
            g.rules("9.9.9.9", source6="2001:db8::1")
        with patch.object(g, "server_key", return_value="public"):
            info = g.pair("server", "")
            self.assertEqual(info["address6"], g.PEER6 + "/128")
            self.assertEqual(info["dns6"], g.DNS6)
            self.assertNotIn("private", info)

    def test_family_specific_direct_sets(self):
        for match in ["ip6 daddr @psw_chn6", "tcp dport 8443 ip6 daddr @psw_white6_static"]:
            rule = match + " counter return # handle 8"
            self.assertEqual(g.exceptions(rule, ipv6=True), [(match, "8")])
            with self.assertRaises(RuntimeError):
                g.exceptions(rule)
        for match in [
            "ip daddr @psw_chn",
            "ip6 daddr @psw_lan6",
            "ip6 daddr @psw_vps6",
            "ip6 daddr @psw_white6 accept",
        ]:
            with self.assertRaises(RuntimeError):
                g.exceptions(match + " return # handle 1", ipv6=True)
        with patch.object(
            g, "run", return_value='accept comment "be14-ucg-gw-direct6" # handle 15'
        ):
            self.assertEqual(g.handles(g.POLICY6), [("direct6", "15")])
            self.assertFalse(g.handles(g.POLICY))

    def test_pair_persistence(self):
        for enabled, dual, value in [(True, True, "1"), (True, False, "0"), (False, True, "0")]:
            with patch.object(g, "run") as command:
                g.save_pair(enabled, dual)
            settings = [c.args[-1] for c in command.call_args_list if c.args[-2] == "set"]
            self.assertIn("be14_gateway.main.ipv6=" + value, settings)

    def test_incomplete_restore_does_not_generate_or_expose_keys(self):
        with (
            tempfile.TemporaryDirectory() as d,
            patch.object(g, "CONFIG", Path(d)),
            patch.object(g, "setting", return_value="1"),
            patch.object(g, "secure_folder"),
            patch.object(g, "run") as run,
        ):
            self.assertEqual(
                g.pairing(), dict(paired=True, incomplete=True, ipv6=True, active=False, connected=False)
            )
            with self.assertRaises(RuntimeError):
                g.server_key()
            self.assertFalse((Path(d) / "gw.key").exists())
            run.assert_not_called()

    def test_failed_key_creation_never_blocks_retry_or_overwrites(self):
        with tempfile.TemporaryDirectory() as d, patch.object(g, "read_key") as validate:
            key = Path(d) / "gw.key"

            def fail(out):
                out.write("partial")
                raise OSError("write failed")

            with self.assertRaises(OSError):
                g.install_key(key, fail)
            self.assertFalse(key.exists())
            validate.side_effect = ValueError("invalid")
            with self.assertRaises(ValueError):
                g.install_key(key, lambda out: out.write("invalid"))
            self.assertFalse(key.exists())
            validate.side_effect = None
            g.install_key(key, lambda out: out.write("first"))
            with self.assertRaises(FileExistsError):
                g.install_key(key, lambda out: out.write("second"))
            self.assertEqual(key.read_text(), "first")
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertEqual(list(Path(d).iterdir()), [key])

    def test_saved_pair_matches_live_interface(self):
        with (
            patch.object(g, "setting", return_value="1"),
            patch.object(g, "secure_folder"),
            patch.object(g, "read_key", side_effect=lambda p, *a: p.name),
            patch.object(g, "run") as run,
            patch.object(g.time, "time", return_value=1000),
            patch.object(Path, "read_text", return_value="0x1") as flags,
        ):
            run.side_effect = [g.DEV, "old", "new"]
            self.assertTrue(g.pairing()["incomplete"])
            for invalid in ("other 999", "peer 999 other 999", "", "peer invalid"):
                run.side_effect = [g.DEV, "public", "public", invalid]
                self.assertTrue(g.pairing()["incomplete"])
            flags.return_value = "0x0"
            run.side_effect = [g.DEV, "public", "public", "peer 999"]
            down = g.pairing()
            self.assertFalse(down["active"] or down["connected"])
            flags.return_value = "0x1"
            for stamp, connected in [(0, False), (820, False), (821, True), (1001, False)]:
                run.side_effect = [g.DEV, "public", "public", "peer " + str(stamp)]
                self.assertEqual(g.pairing()["connected"], connected)

    def test_rescan_after_passwall_reload(self):
        def handles(chain):
            if chain == g.INPUT:
                return [("proxy", "11")]
            if chain == g.POLICY and not delete.call_count:
                return [("direct", "51")]
            return []

        with (
            patch.object(g, "handles", side_effect=handles),
            patch.object(g, "run", return_value="table inet " + g.TABLE),
            patch.object(g.time, "sleep"),
            patch.object(g, "nft", side_effect=[RuntimeError("rule disappeared"), None]) as delete,
        ):
            g.remove_rules()
            self.assertIn("handle 51", delete.call_args_list[0].args[0])
            self.assertEqual(
                delete.call_args_list[1].args[0],
                "delete rule inet fw4 input handle 11\ndelete table inet " + g.TABLE,
            )
            delete.side_effect = RuntimeError("still changing")
            with self.assertRaises(RuntimeError):
                g.remove_rules()
            self.assertEqual(delete.call_count, 6)

    def test_scoped_cleanup(self):
        data = 'counter accept comment "be14-ucg-gw-proxy" # handle 17\naccept comment "user" # handle 3\n'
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
