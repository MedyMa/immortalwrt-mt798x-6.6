"""Offline regression for controller and local MLO identity separation."""
from copy import deepcopy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import mlo_identity as identity
import telemetry


class Ownership(unittest.TestCase):
    def setUp(self):
        self.aps, self.radios, self.learned = [], {}, {}
        self.radios["ng"] = dict(name="wifi0", radio="ng", up=False)
        self.owner = "02:00:00:00:00:ff"
        for i, (band, dev) in enumerate((("na", "rai1"), ("6e", "rax1"))):
            self.learned[band] = {"lab": "42"}
            self.radios[band] = dict(name="wifi" + str(i+1), radio=band, up=True,
                                     applied_htmode="EHT80", live_htmode="EHT80")
            self.aps.append(dict(name=dev, radio=band, essid="lab", bssid=f"02:00:00:00:01:0{i}",
                                 identity_network="lan", address_network="lan", address_device="br-lan",
                                 inform_binding="local", inform_mlo="sae",
                                 sta_table=[dict(mac=f"02:00:00:00:02:0{i}", rx_rate=200000+i, tx_rate=300000+i)]))
        for module, name, value in ((identity, "runtime_abi", 2),
                                    (identity, "_l3_evidence", ({}, {})),
                                    (telemetry, "interface_counters", {})):
            mock = patch.object(module, name, return_value=value)
            mock.start()
            self.addCleanup(mock.stop)

    def sample(self, ports):
        samples = {}
        for port in ports:
            i = int(port[1][-1])
            sta = self.aps[i]["sta_table"][0]["mac"]
            peers = identity.PeerRecords()
            peers[sta] = (2, self.owner, 10 + i, 9)
            peers.link_counts[sta] = 2
            peers.metrics[sta] = dict(rx_bytes=1000+i, tx_bytes=2000+i)
            if not i:
                peers.setup.add(sta)
            samples[port] = (100+i, ("br-lan", None), 10, peers)
        return samples

    def report(self, previous=None):
        inst = identity.InformIdentity(controller=True, sample=self.sample)
        inst.remember(previous or self.aps)
        data = telemetry.wireless_report(dict(radios=self.radios, aps=self.aps), self.learned)
        networks = {(a["name"], a["bssid"]): a["identity_network"] for a in self.aps}
        return inst.finish(data, inst.before(), networks)

    def test_controller_and_local_same_name(self):
        for binding in ("local", "42"):
            for ap in self.aps:
                ap["inform_binding"] = binding
            report = self.report()
            self.assertEqual(report["num_sta"], 1)
            self.assertNotIn("inform_", json.dumps(report))
            for i, vap in enumerate(report["vap_table"]):
                self.assertEqual(vap.get("id"), "42" if binding == "42" else None)
                sta, = vap["sta_table"]
                self.assertEqual(sta["mld_mac"], self.owner)
                self.assertEqual((sta["rx_rate"], sta["tx_bytes"]), (200000+i, 2000+i))

    def test_unconfirmed_group_or_owner(self):
        initial = deepcopy(self.aps)
        for binding in ("local", "42"):
            for field, value in (("inform_mlo", "owe"), ("inform_mlo", None), ("address_device", "br-guest"),
                                 ("inform_binding", None), ("inform_binding", "43"), ("inform_binding", "42" if binding == "local" else "local")):
                with self.subTest(binding=binding, field=field, value=value):
                    self.aps = deepcopy(initial)
                    for ap in self.aps:
                        ap["inform_binding"] = binding
                    self.aps[0][field] = value
                    report = self.report()
                    self.assertNotIn("num_sta", report)
                    self.assertFalse(any("sta_table" in v for v in report["vap_table"]))

    def test_ordinary_stations_also_refresh_after_owner_change(self):
        for ap in self.aps:
            ap.pop("inform_mlo")
            ap.pop("identity_network")
        inst = identity.InformIdentity(controller=True, sample=self.sample)
        inst.remember(self.aps)
        previous = inst.before()
        for ap in self.aps:
            ap["inform_binding"] = "42"
        self.assertTrue(inst.discover(self.aps, previous))
        self.assertIsNone(inst.discover(self.aps, inst.before()))

    def test_reassignment_and_legacy_snapshot(self):
        previous = deepcopy(self.aps)
        for ap in self.aps:
            ap["inform_binding"] = "42"
        self.assertNotIn("num_sta", self.report(previous))
        for ap in self.aps:
            del ap["inform_binding"], ap["inform_mlo"]
        report = self.report()
        self.assertNotIn("num_sta", report)
        self.assertFalse(any("id" in v for v in report["vap_table"]))

    def bridge_only(self, device="br-lan"):
        for ap in self.aps:
            ap.pop("address_network", None)
            ap.pop("address_device", None)
            ap["bridge_device"] = device
            ap["sta_table"][0].update(ip="192.0.2.3", ipv6=["2001:db8::3"], hostname="unscoped",
                                      ipv6_addresses=["2001:db8::4"], ip_hint="192.0.2.5",
                                      uplink_ip="192.0.2.6", tx_retries=888)

    def test_bridge_only_preserves_links_without_addresses(self):
        for binding in ("local", "42"):
            self.bridge_only()
            for ap in self.aps:
                ap["inform_binding"] = binding
            # A global host hint, the matching MAC on another interface,
            # and stale records do not authorize any station L3 fields.
            with patch.object(identity, "_l3_evidence",
                              return_value=({("br-lan", self.owner, 4): {"192.0.2.1"},
                                             (None, self.owner, 4): {"192.0.2.2"}}, {})) as lookup:
                report = self.report()
                self.assertFalse(lookup.call_args.args[0])
            self.assertEqual(report["num_sta"], 1)
            self.assertNotIn("bridge_device", json.dumps(report))
            for i, vap in enumerate(report["vap_table"]):
                sta, = vap["sta_table"]
                self.assertEqual(vap.get("id"), binding if binding == "42" else None)
                self.assertEqual(sta["mld_mac"], self.owner)
                self.assertEqual((sta["rx_rate"], sta["tx_rate"], sta["rx_bytes"], sta["tx_bytes"]),
                                 (200000+i, 300000+i, 1000+i, 2000+i))
                self.assertFalse({"ip", "hostname", "ipv6", "ipv6_addresses", "ip_hint", "uplink_ip",
                                  "tx_retries", "wifi_tx_attempts"} & sta.keys())

    def test_bridge_only_does_not_override_conflicts(self):
        self.bridge_only()
        original = deepcopy(self.aps)
        for change in (dict(bridge_device="br-guest"), dict(bridge_device=None),
                       dict(address_network="lan", address_device="br-guest"),
                       dict(address_network="lan", address_device="br-lan"),
                       dict(address_network="lan"), dict(identity_network="guest"),
                       dict(inform_binding="42"), dict(inform_mlo="owe")):
            with self.subTest(change=change):
                self.aps = deepcopy(original)
                self.aps[0].update(change)
                report = self.report()
                self.assertNotIn("num_sta", report)
                self.assertFalse(any("sta_table" in v for v in report["vap_table"]))

    def test_first_discovery_conflict_cannot_be_erased_by_an_outage(self):
        for first in (None, "br-guest", "br-lan"):
            previous = deepcopy(self.aps)
            for ap in previous:
                ap["address_device"] = first
                ap.pop("bridge_device", None)
            self.bridge_only()
            self.assertEqual(self.report(previous).get("num_sta"), 1 if first == "br-lan" else None)

    def test_vlan_and_generation(self):
        self.bridge_only("lan-vlan")
        original = self.sample

        def census(ports):
            return {p: (i, ("br-lan", 20), c, peers) for p, (i, _, c, peers) in original(ports).items()}

        self.sample = census
        row = dict(ifname="lan-vlan", link="br-lan", linkinfo=dict(
            info_kind="vlan", info_data=dict(id=20, protocol="802.1Q")))
        for matches in ([], [row, row], [dict(row, link="br-guest")], [row]):
            with patch.object(identity, "_json_rows", return_value=matches):
                self.assertEqual(self.report().get("num_sta"), 1 if matches == [row] else None)
        with patch.object(identity, "_json_rows", return_value=[row]):
            for vid, change in ((21, 0), (20, 1)):
                def changed(ports):
                    return {p: (i, ("br-lan", vid), c + change, peers)
                            for p, (i, _, c, peers) in original(ports).items()}

                self.sample = unittest.mock.Mock(side_effect=[census(ports=self.ports_for_test()),
                                                            changed(self.ports_for_test())])
                self.assertNotIn("num_sta", self.report())

    def ports_for_test(self):
        return [identity._port(a) for a in self.aps]

    def test_filtered_port_requires_a_unique_pvid(self):
        row = dict(ifname="rai1", vlans=[dict(vlan=20, flags=["PVID", "Egress Untagged"])])
        for rows in ([row], [row, row], [row, dict(row, vlans=[])],
                     [dict(row, vlans=[dict(vlan=20, flags="PVID")])],
                     [dict(row, vlans=row["vlans"] * 2)]):
            with patch.object(Path, "readlink", return_value=Path("br-lan")), \
                    patch.object(Path, "read_text", return_value="1"), \
                    patch.object(identity.subprocess, "check_output", return_value=json.dumps(rows)):
                self.assertEqual(identity.network_scope({"rai1"}),
                                 {"rai1": ("br-lan", 20)} if rows == [row] else {})

    def test_local_inform_and_partial_inventory(self):
        import agent
        inst = identity.InformIdentity(controller=True, sample=self.sample)
        inst.remember(self.aps)
        state = dict(key="offline", url="offline", adopted_mac=self.owner, cfgversion="x",
                     gcm=True, report_wlans=self.learned)
        snap = dict(aps=self.aps, radios=self.radios, mac=self.owner, ip="192.0.2.3",
                    sshd_port=22, _be14_before=inst.before())
        with patch.object(agent, "INFORM_IDENTITY", inst), patch.object(agent, "RADIO_SURVEYS", None), \
                patch.object(agent.SYSTEM_STATS, "report", return_value={}), \
                patch.object(agent, "uplink_report", return_value={}), \
                patch.object(agent, "management_addresses", return_value={}):
            payload = agent.report(snap, state)
            self.assertEqual(payload["num_sta"], 1)
            for vap in payload["vap_table"]:
                self.assertNotIn("id", vap)
                self.assertGreater(vap["sta_table"][0]["rx_rate"], 0)
            self.assertNotIn("by_binding", payload)
            partial = agent.report(dict(snap, vap_inventory_incomplete=True), state)
            self.assertIn("radio_table_stats", partial)
            self.assertFalse({"vap_table", "num_sta", "fingerprints"} & partial.keys())

    def test_binding_breakdown(self):
        import agent
        snapshot = dict(aps=self.aps)
        data = self.report()
        before = deepcopy(data)
        groups = agent.wireless_breakdown(data, snapshot)
        self.assertEqual(groups["local"], dict(vaps=2, station_tables=2, links=2, measured_links=2,
                                              rx_rate_links=2, tx_rate_links=2))
        self.assertEqual(groups["managed"]["vaps"], 0)
        self.assertIsNone(groups["managed"]["links"])
        self.assertEqual(before, data)
        self.assertIsNone(agent.wireless_breakdown({}, snapshot))
        v = data["vap_table"][0]
        v["id"] = "42"
        self.assertEqual(agent.wireless_breakdown(data, snapshot)["unconfirmed"]["vaps"], 1)
        self.aps[0]["inform_binding"] = "42"
        v["sta_table"] = []
        groups = agent.wireless_breakdown(data, snapshot)
        self.assertEqual(groups["managed"]["links"], 0)
        self.assertEqual(groups["local"]["rx_rate_links"], 1)
        for key in ("name", "bssid", "radio", "essid", "id"):
            with patch.dict(v, {key: "changed"}):
                self.assertEqual(agent.wireless_breakdown(data, snapshot)["unconfirmed"]["vaps"], 1)
        for rows in (self.aps, data["vap_table"]):
            for key in ("name", "bssid"):
                with patch.dict(rows[1], {key: rows[0][key]}):
                    self.assertEqual(agent.wireless_breakdown(data, snapshot)["unconfirmed"]["vaps"], 2)

    def test_binding_receipt_scope(self):
        import agent
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d, patch.object(agent, "REPORT_INFO", Path(d) / "report"):
            state = dict(key="offline", url="offline", adopted_mac=self.owner)
            payload = dict(default=False, mac=self.owner)
            msg = {"_type": "setparam"}
            agent.observe_report(msg, dict(payload, **self.report()), state, {}, dict(aps=self.aps))
            info = agent.report_info(state)
            self.assertEqual(info["by_binding"]["local"]["measured_links"], 2)
            for value in (self.owner, "lab", "rai1", self.aps[0]["bssid"]):
                self.assertNotIn(value, json.dumps(info))
            self.assertEqual(agent.report_info(dict(state, url="other")), {})
            with patch.object(agent.time, "time", return_value=info["at"] + 120):
                self.assertEqual(agent.report_info(state), {})
            agent.observe_report(msg, payload, state, {}, dict(vap_inventory_incomplete=True))
            info = agent.report_info(state)
            self.assertTrue(info["inventory_incomplete"])
            self.assertIsNone(info["by_binding"])
            self.assertIsNone(info["vaps"])

    def test_partial_phy_readings_in_local_receipt(self):
        import agent
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as d, patch.object(agent, "REPORT_INFO", Path(d) / "report"):
            state = dict(key="offline", url="offline", adopted_mac=self.owner)
            payload = dict(default=False, mac=self.owner)
            for vaps, counts in (([], (None, None, None)), ([dict(sta_table=[])], (0, 0, 0)),
                                 ([dict(sta_table=[dict(rx_rate=1500), dict(rx_rate=2000, tx_rate=3000)])],
                                  (0, 2, 1))):
                agent.observe_report({"_type": "noop"}, dict(payload, vap_table=vaps), state, {})
                info = agent.report_info(state)
                self.assertEqual(tuple(info[k] for k in ("measured_links", "rx_rate_links", "tx_rate_links")),
                                 counts)
                self.assertNotIn(self.owner, json.dumps(info))


if __name__ == "__main__":
    unittest.main()
