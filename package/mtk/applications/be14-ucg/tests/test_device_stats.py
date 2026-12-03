import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import radio_stats
import system_stats
import wired


class DeviceStats(unittest.TestCase):
    def test_cpu_interval_memory_units_and_real_sensors(self):
        with TemporaryDirectory() as temp:
            root = Path(temp)
            collector = system_stats.SystemStats(root, root)
            (root / "stat").write_text("cpu 10 0 10 70 10 0 0 0 5 0\n")
            (root / "meminfo").write_text("MemTotal: 1024 kB\nMemAvailable: 768 kB\nCached: 110 kB\n")
            (root / "loadavg").write_text("0.55 0.80 1.33 1/23 4096")
            zone = root / "thermal/thermal_zone0"
            zone.mkdir(parents=True)
            (zone / "type").write_text("cpu-thermal")
            (zone / "temp").write_text("51500")
            fan = root / "hwmon/hwmon2"
            fan.mkdir(parents=True)
            (fan / "name").write_text("pwmfan")
            (fan / "pwm1").write_text("128")
            first = collector.report(100)
            self.assertNotIn("cpu", first["system-stats"])
            self.assertNotIn("fan_table", first)
            self.assertEqual(first["general_temperature"], 52)
            (root / "stat").write_text("cpu 20 0 20 110 50 0 0 0 10 0\n")
            (fan / "fan1_input").write_text("0")
            second = collector.report(101)
            self.assertEqual(second["system-stats"], {"cpu": "20.0", "mem": "25.0", "uptime": "101"})
            self.assertEqual(second["sys_stats"]["mem_used"], 256 * 1024)
            self.assertEqual(second["sys_stats"]["loadavg_15"], "1.33")
            self.assertEqual(second["fan_table"], [{"name": "pwmfan fan1", "rpm": 0}])
            (root / "stat").write_text("cpu 1 0 1 0 0\n")
            (root / "meminfo").unlink()
            (zone / "temp").write_text("-274000")
            third = collector.report(2)
            self.assertEqual(third["system-stats"], {"uptime": "2"})
            self.assertNotIn("has_temperature", third)

    def test_only_current_frequency_and_bss_receive_time(self):
        template = """
Survey data from ra0
    frequency: 5180 MHz [in use]
    channel active time: 99999 ms
    channel busy time: 50000 ms
Survey data from ra0
    frequency: 2412 MHz [in use]
    noise: -96 dBm
    channel active time: {0} ms
    channel busy time: {1} ms
    channel receive time: 590 ms
    channel BSS receive time: {2} ms
    channel transmit time: {3} ms
"""
        samples = [template.format(*values) for values in [(500, 100, 45, 20), (600, 177, 68, 38),
                                                            (80, 20, 3, 4), (80, 20, 3, 4)]]
        row = dict(ifname="ra0", frequency=2412, up=True)
        surveys = radio_stats.RadioSurveys()
        with patch.object(radio_stats, "command_output", side_effect=samples):
            self.assertEqual(surveys.sample("ng", row), {"noise": -96})
            self.assertEqual(surveys.sample("ng", row), {"noise": -96, "cu_total": 77,
                                                         "cu_self_rx": 23, "cu_self_tx": 18})
            self.assertEqual(surveys.sample("ng", row), {"noise": -96})
            self.assertEqual(surveys.sample("ng", dict(row, frequency=5955)), {})
        self.assertEqual(surveys.sample("ng", dict(row, up=False)), {})
        with patch.object(radio_stats, "command_output", return_value=template.format(600,177,68,38)):
            self.assertEqual(surveys.sample("ng", row), {"noise": -96})

    def test_exact_station_abi_and_direction(self):
        mac = "02:00:00:00:12:34"
        data = bytearray(radio_stats._STA_SIZE)
        data[:6] = bytes.fromhex(mac.replace(":", ""))
        start = radio_stats._STA_HEADER.size
        radio_stats._STA_COUNTS.pack_into(data, start, 10, 11, 12, 13, 3, 0, 0, 0, 27, 0)
        with patch.object(radio_stats, "wext_data", return_value=data):
            self.assertEqual(radio_stats.station_counters(None, "ra1", mac), {})
            radio_stats._STA_TRAILER.pack_into(data, start + radio_stats._STA_COUNTS.size, 0, 0, 0, 0, 0, 0, 0, 1)
            self.assertEqual(radio_stats.station_counters(None, "ra1", mac), {"tx_retries": 27, "tx_errors": 3})
            self.assertEqual(radio_stats.station_counters(None, "ra1", "02:00:00:00:12:35"), {})
            data.append(0)
            self.assertEqual(radio_stats.station_counters(None, "ra1", mac), {})

    def test_retry_total_requires_all_current_stations_and_unique_sightings(self):
        sta = [{"mac": mac} for mac in ("02:00:00:00:00:01", "02:00:00:00:00:02")]
        aps = [dict(name="ra1", radio="ng", sta_table=sta), dict(name="ra0", radio="ng", sta_table=[])]
        with patch.object(radio_stats, "station_counters", side_effect=[{"tx_retries": 0}, {"tx_retries": 3}]):
            self.assertEqual(radio_stats.associated_tx_retries(aps), {"ra1": 3})
        with patch.object(radio_stats, "station_counters", side_effect=[{"tx_retries": 3}, {}]):
            self.assertEqual(radio_stats.associated_tx_retries(aps), {})
        aps[0]["sta_table"] = [sta[0]]
        with patch.object(radio_stats, "station_counters", return_value={"tx_retries": 0}):
            self.assertEqual(radio_stats.associated_tx_retries(aps), {"ra1": 0})
        aps[1]["sta_table"] = [sta[0]]
        with patch.object(radio_stats, "station_counters") as sample:
            self.assertEqual(radio_stats.associated_tx_retries(aps), {})
            sample.assert_not_called()

    def test_wext_only_and_roaming_do_not_fabricate_split_airtime_or_retries(self):
        band = dict(radio="ng", ifname="ra0", frequency=2412, channel=1, up=True, country="US")
        aps = [dict(radio="ng", name=name, bssid="02:00:00:00:00:01", channel=1,
                    sta_table=[{"mac": "02:00:00:00:00:02"}]) for name in ("ra0", "ra1")]
        report = dict(radio_table=[{"radio": "ng"}], radio_table_stats=[{}], vap_table=aps)
        def response(sock, ifname, oid, initial=b""):
            if oid == 0x099B:
                return bytes.fromhex("020000000001") + bytes([102]) + bytes(12)
            return b""
        with patch.object(radio_stats, "command_output", return_value=""), \
                patch.object(radio_stats, "wext_data", side_effect=response), \
                patch.object(radio_stats, "station_counters") as station:
            radio_stats.add_radio_measurements(report, {"radios": {"ng": band}}, radio_stats.RadioSurveys())
        self.assertEqual(report["country_code"], 840)
        self.assertEqual(report["radio_table_stats"][0], {"cu_total": 40})
        self.assertNotIn("athstats", report["radio_table"][0])
        self.assertEqual([vap["cu_total"] for vap in aps], [40, 40])
        station.assert_not_called()

    def test_mib_and_lldp_are_scoped_to_the_physical_uplink(self):
        chassis = {"id": [{"type": "mac", "value": "02:00:00:01:00:33"}]}
        peer = {"name": "eth2", "via": "LLDP", "chassis": [chassis], "port": [{"id": [{"value": "Port 6"}]}]}
        lldp = {"lldp": [{"interface": [dict(peer, name="eth1"), peer]}]}
        with patch.object(wired, "command_output", return_value=json.dumps(lldp)):
            self.assertEqual(wired.lldp_neighbors("eth2"), [dict(local_port_name="eth2", local_port_idx=1,
                chassis_id="02:00:00:01:00:33", port_id="Port 6", is_wired=True)])
        with patch.object(wired, "command_output", return_value='{"lldp":[{"interface":[]}]}'):
            self.assertEqual(wired.lldp_neighbors("eth2"), [])
        with patch.object(wired, "command_output", return_value=""):
            self.assertIsNone(wired.lldp_neighbors("eth2"))
        with patch.object(wired, "command_output", return_value=" tx_multicast_packets: 0\n tx_multicast_bytes: 910\n rx_broadcast_packets: 4294967301\n"):
            self.assertEqual(wired.ethernet_packet_types("eth2"), {"tx_multicast": 0, "rx_broadcast": 4294967301})

    def test_management_addresses_follow_the_identity_interface(self):
        link = dict(ifname="br-wan", addr_info=[dict(local="192.0.2.6", prefixlen=24, scope="global"),
             dict(local="2001:db8::1", prefixlen=64, scope="global"),
             dict(local="2001:db8::2", prefixlen=64, scope="global", tentative=True),
             dict(local="fe80::9", prefixlen=64, scope="link")])
        with patch.object(wired, "net_json", return_value=[link, dict(link, ifname="ra1")]):
            self.assertEqual(wired.management_addresses(dict(management_device="br-wan", ip="192.0.2.6")),
                             {"ipv6": ["2001:db8::1"], "netmask": "255.255.255.0"})
