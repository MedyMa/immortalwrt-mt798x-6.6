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


if __name__ == "__main__":
    unittest.main()
