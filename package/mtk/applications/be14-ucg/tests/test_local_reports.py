"""Regression for reporting-only WLAN associations, independent of provisioning."""
from collections import defaultdict
from copy import deepcopy
import json
from pathlib import Path
import runpy
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch, Mock

FILES = Path(__file__).resolve().parents[1] / "files"
sys.path.insert(0, str(FILES))
import agent
import mlo_identity as identity
import telemetry


class LocalReports(unittest.TestCase):
    def setUp(self):
        self.mac = "02:00:00:00:00:01"
        self.sta = "02:00:00:00:00:aa"
        self.ap = dict(name="rai0", section="home", bssid="02:00:00:00:01:01",
                       radio="na", essid="local", address_device="br-lan", address_network="lan",
                       standalone=True, inform_binding="local", sta_table=[
                           dict(mac=self.sta, rx_rate=123000, tx_rate=456000)])
        self.state = dict(adopted_mac=self.mac, url="https://192.0.2.1/inform", key="offline",
                          gcm=True, cfgversion="1", wlan_model="E7", report_wlans={"na":{"local":"42"}},
                          automatic_wlans=[dict(id="42", ssid="local", bands=["na"])])
        self.snap = dict(aps=[self.ap], mac=self.mac, url=self.state["url"], wlan_id="", bindings={},
                         radios={b: dict(name=n, radio=b, up=b=="na") for n,b in agent.BANDS.items()},
                         ip="192.0.2.2", sshd_port=22)
        self.request = [("na","local")]
        self.state["local_reports"] = agent.pin_local_reports(self.snap, self.state, self.request)
        self.neighbors = {("br-lan", self.sta, 4): {"192.0.2.44"}}
        self.scope = ("br-lan", None)
        self.inst = identity.InformIdentity(controller=True, sample=self.sample)
        for obj, name, result in ((agent.SYSTEM_STATS, "report", {}), (agent, "management_addresses", {}),
                                 (agent, "uplink_report", {}), (identity, "runtime_abi", 2),
                                 (identity, "_l3_evidence", (self.neighbors, {})),
                                 (telemetry, "interface_counters", {})):
            p = patch.object(obj, name, return_value=result)
            p.start()
            self.addCleanup(p.stop)

    def sample(self, ports):
        peers = identity.PeerRecords()
        peers[self.sta] = (1, self.sta, 1, 0)
        peers.metrics[self.sta] = dict(rx_bytes=120, tx_bytes=230)
        return {p: (11, self.scope, 5, peers) for p in ports}

    def report(self, previous=None):
        self.inst.remember(previous or self.snap["aps"])
        with patch.object(agent, "INFORM_IDENTITY", self.inst), \
             patch.object(agent, "RADIO_SURVEYS", None), \
             patch.object(agent, "reload_wifi", side_effect=AssertionError):
            return agent.report(dict(self.snap, _be14_before=self.inst.before()), self.state)

    def test_opt_in_preserves_owner_and_measurements(self):
        original = deepcopy((self.snap, self.state))
        msg = self.report()
        vap, = msg["vap_table"]
        self.assertEqual(vap["id"], "42")
        row, = vap["sta_table"]
        self.assertEqual((row["essid"],row["bssid"]), ("local", self.ap["bssid"]))
        self.assertEqual((row["rx_rate"],row["tx_rate"],row["rx_bytes"]), (123000,456000,120))
        self.assertEqual(agent.wireless_breakdown(msg, self.snap, self.state)["local"]["links"],1)
        self.assertEqual(original,(self.snap,self.state))
        self.assertFalse(any(k in json.dumps(msg) for k in ("standalone","local_reports","br-lan")))
        self.state.pop("local_reports")
        self.assertNotIn("id",self.report()["vap_table"][0])
        self.assertEqual(msg["version"],"8.8.16.20189")
        self.assertEqual(agent.firmware_version(""),msg["version"])
        self.assertEqual(agent.firmware_version("8.8.14.20179"),"8.8.14.20179")

    def test_refuse_ambiguity_moves_stale_identity_and_group(self):
        for key, bad in (("address_device","br-guest"), ("address_network","guest"),
                         ("section","other"), ("standalone",False), ("inform_mlo","sae"),
                         ("bssid","02:00:00:00:01:22"), ("identity_network","lan"),
                         ("inform_binding",None),("sta_table",[])):
            with self.subTest(field=key), patch.dict(self.ap, {key:bad}):
                self.assertNotIn("id",self.report()["vap_table"][0])
        for field, value in (("wlan_model","old"),("automatic_wlans",[]), ("report_wlans",{"na":{"local":"11"}}),
                             ("report_wlans",{"na":{"local":None}}), ("report_wlans",{"na":{"local":"42","other":"42"}})):
            with patch.dict(self.state, {field:value}):
                self.assertNotIn("id",self.report()["vap_table"][0])
        for key in ("name","essid","bssid"):
            extra=dict(self.ap,name="rai1",essid="extra",bssid="02:00:00:00:02:01")
            extra[key]=self.ap[key]
            with self.assertRaises(ValueError):
                agent.pin_local_reports(dict(self.snap,aps=[self.ap,extra]),self.state,self.request)
        for bad in ([], self.request*2, self.request+[("6e","missing")]):
            with self.assertRaises(ValueError):
                agent.pin_local_reports(self.snap,self.state,bad)
        self.assertNotIn("id",self.report([dict(self.ap,standalone=False)])["vap_table"][0])
        self.scope=("br-guest",None)
        self.assertNotIn("id",self.report()["vap_table"][0])

    def test_model_requires_live_scoped_address(self):
        self.ap["sta_table"][0].update(model_source="mdns", model_address="192.0.2.44",
                                       model_interface="br-lan",device_name="Mac16,10")
        msg=self.report()
        self.assertEqual(msg["vap_table"][0]["sta_table"][0]["device_name"],"Mac16,10")
        self.assertNotIn("fingerprints",msg)
        self.neighbors.clear()
        self.assertNotIn("device_name",self.report()["vap_table"][0]["sta_table"][0])
        self.ap["sta_table"][0]["model_source"]="manual"
        self.assertEqual(self.report()["fingerprints"]["hosts"][0]["custom"]["product_model"],"Mac16,10")

    def test_link_cli_atomic_and_reversible(self):
        self.state.pop("local_reports")
        before=deepcopy(self.state)
        cli=runpy.run_path(str(FILES/"be14-ucg-status"))["configure"]
        with TemporaryDirectory() as d, patch.object(agent,"LOCK",str(Path(d)/"lock")), \
             patch.object(agent,"STATE",Path(d)/"state"), \
             patch.dict(cli.__globals__,local=lambda op:self.snap, state_for=lambda url:self.state,
                        report_info=lambda state:dict(inventory_incomplete=False)):
            with self.assertRaises(ValueError):
                cli(["--link-local","na=local","ng=absent"])
            self.assertFalse(agent.STATE.exists())
            cli(["--link-local","na=local"])
            self.assertEqual(json.loads(agent.STATE.read_text()).pop("local_reports")[0]["id"],"42")
            cli(["--unlink-local"])
            self.assertEqual(json.loads(agent.STATE.read_text()),before)


class Restore(unittest.TestCase):
    def test_dnsmasq_name_only_for_confirmed_lease(self):
        mac="02:00:00:00:00:aa"
        lease=dict(macaddr=mac.upper(),hostname="tablet",ipaddr="192.0.2.8",expires=60)
        live={("br-lan",mac,4):{"192.0.2.8"}}
        for valid, rows, addresses in ((True,[lease],live), (False,[lease],{}), (False,[lease,lease],live),
                (False,[dict(lease,expires=0)],live),(False,[dict(lease,hostname="<x>")],live),
                (False,[dict(lease,macaddr="02:00:00:00:00:bb")],live),
                (False,[lease],{**live,("br-X",mac,4):{"192.0.2.8"}})):
            names=defaultdict(set)
            identity._lease_names(rows,{"br-lan":{"lan"}},addresses,names)
            self.assertEqual(bool(names),valid)

    def test_resumed_live_mlo_group_skips_duplicate_network_reload(self):
        for old,live,want in ((True,True,0),(False,True,1),(True,False,1)):
            settings=dict(ssid="lab",be14_ucg_mlo="42",mldgroup="1",be14_ucg_managed="1")
            expected,changes,bindings={},{},{}
            for band in ("na","6e"):
                base=dict(device=band,section="sec_"+band)
                expected[band]=dict(base,settings=settings)
                changes[band]=dict(base,before=dict(mldgroup="0"),after=settings)
                bindings[band]=dict(base,**settings,profile_group="1",bridge_attached=True,
                                    applied=dict(ssid="lab",mldgroup="1"),observed="lab" if live else None)
            snap=dict(bindings=bindings,wlan_id="42",automatic=True,provision_network="wan")
            state=dict(pending=dict(wlan_id="42",version="v",network="wan",automatic=True,
                policy_fields=True,group_fields=True,started_boot="old" if old else agent.BOOT_ID.read_text().strip(),
                changes=changes,expected=expected))
            reload=Mock()
            def read(op,**kw):
                self.assertEqual(op,"snapshot")
                return deepcopy(snap)
            with patch.object(agent,"save"):
                agent.finish_pending(state, read=read, reload=reload)
            self.assertEqual(reload.call_count,want)
            self.assertEqual("pending" in state,not live)
