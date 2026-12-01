import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import wired


class WiredReport(unittest.TestCase):
    def setUp(self):
        cmd = patch.object(wired, "command_output", return_value="")
        cmd.start()
        self.addCleanup(cmd.stop)

    def test_parent_device_counters_follow_the_selected_port(self):
        link = dict(name="eth2", up=True, speed=10000, full_duplex=True)
        totals = dict(rx_packets=0, rx_bytes=0, tx_packets=17000001, tx_bytes=12345678901)
        with patch.object(wired, "wired_uplink", return_value=link), \
                patch.object(wired, "interface_counters", return_value={"eth2": totals}) as read:
            report = wired.uplink_report({})
        read.assert_called_once_with({"eth2"})
        self.assertEqual(report, {"uplink": "eth2", "if_table": [dict(link, num_port=1, **totals)]})

    def test_missing_port_statistics_stay_unknown(self):
        link = dict(name="sfp1", up=True, speed=2500)
        stats = {"br-wan": dict(rx_bytes=9000, rx_packets=44), "sfp1": dict(tx_packets=0)}
        with patch.object(wired, "wired_uplink", return_value=link), \
                patch.object(wired, "interface_counters", return_value=stats):
            self.assertEqual(wired.uplink_report({})["if_table"],
                             [dict(link, num_port=1, tx_packets=0)])

    def test_unresolved_or_inactive_link_has_no_counters(self):
        with patch.object(wired, "interface_counters") as read:
            for link in ({}, dict(name="eth2", up=False), dict(name="eth2", up=True)):
                with self.subTest(link=link), patch.object(wired, "wired_uplink", return_value=link):
                    self.assertEqual(wired.uplink_report({}), {})
            read.assert_not_called()
