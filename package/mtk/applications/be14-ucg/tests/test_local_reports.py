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

REAL_L3 = identity._l3_evidence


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

    def test_only_confirmed_local_lease_survives_neighbor_aging(self):
        ip = "192.0.2.44"
        dev = "br-lan"
        station = self.ap["sta_table"][0]
        station.update(uptime=120)
        self.ap["local_idle"] = {self.sta: 8}
        row = dict(dev=dev, dst=ip, lladdr=self.sta, confirmed=65, state=["STALE"])
        lease = dict(macaddr=self.sta, ipaddr=ip, expires=100, hostname="Test-Phone")
        fdb = {(dev, self.sta): [("rai0", None, 60)]}
        subnets = {(dev, 5): {identity.ipaddress.IPv4Network("192.0.2.0/24")}}
        def check(rows, leases, ports=fdb, own=None):
            def read(args, _):
                if args[0] == "ip":
                    return rows
                if "luci-rpc" in args:
                    return {"dhcp_leases": leases}
                return {}
            with patch.object(identity, "_l3_evidence", REAL_L3), \
                 patch.object(identity, "_json_rows", side_effect=read), \
                 patch.object(identity, "_local_subnets", return_value=(subnets, own or set())), \
                 patch.object(identity, "_learned_ports", return_value=ports):
                result = self.report()["vap_table"][0]["sta_table"][0]
                self.assertEqual(result["rx_rate"], 123000)
                return result
        for state in ("STALE", "DELAY", "PROBE"):
            s = check([dict(row, state=[state])], [lease])
            self.assertEqual((s["ip"], s["idletime"], s["active"], s["ap_mac"]), (ip, 8, True, self.mac))
            self.assertEqual(s["hostname"], "Test-Phone")
        for invalid in ("", "bad name", "-", "x" * 97, "test\n", 123):
            s = check([row], [dict(lease, hostname=invalid)])
            self.assertEqual(s["ip"], ip)
            self.assertNotIn("hostname", s)
        for ports in ({}, {(dev, self.sta): [("rai0", None, 119)]}):
            s = check([row], [lease], ports)
            self.assertNotIn("hostname", s)
            self.assertNotIn("ip", s)
        self.assertEqual(check([dict(row, state=["REACHABLE"])], [], {})["ip"], ip)
        for bad in (dict(confirmed=300), dict(state=["FAILED"]), dict(dev="br-guest"),
                    dict(flags=["proxy"]), dict(extern_learn=True), dict(confirmed=119)):
            self.assertNotIn("ip", check([dict(row, **bad)], [lease]))
        other = "02:00:00:00:00:bb"
        for leases in ([], [lease, lease], [dict(lease, expires=0)], [dict(lease, macaddr=other)],
                       [lease, dict(lease, ipaddr="192.0.2.45")], [lease, dict(lease, macaddr=other)]):
            self.assertNotIn("ip", check([row], leases))
        for bad in (dict(lladdr=other), dict(dst="192.0.2.45"), dict(dev="br-test")):
            self.assertNotIn("ip", check([row, dict(row, **bad)], [lease]))
        for bad in ([], [None], [("rai1", None, 5)], [("rai0", 2, 5)], [("rai0", None, 119)]):
            self.assertNotIn("ip", check([row], [lease], {(dev, self.sta): bad}))
        self.assertNotIn("ip", check([row], [lease], own={ip}))
        subnets[("br-test", 6)] = subnets[dev, 5]
        self.assertNotIn("ip", check([row], [lease]))
        del subnets["br-test", 6]
        self.state.pop("local_reports")
        result = check([row], [lease])
        for field in ("idletime", "active", "ap_mac", "ip", "hostname"):
            self.assertNotIn(field, result)

    def test_throughput_is_bound_to_acknowledged_session(self):
        sample = agent.LocalActivity()
        def frame(t, rx, tx, ack=True, gen=1, rates=None):
            payload = self.report()
            snap = dict(self.snap, _be14_before=self.inst.before())
            for _, (_, _, _, records) in snap["_be14_before"].values():
                records[self.sta] = (1, self.sta, gen, 0)
            row = payload["vap_table"][0]["sta_table"][0]
            row.update(rx_bytes=rx, tx_bytes=tx)
            with patch.object(agent.time, "monotonic", return_value=t):
                pending = sample.prepare(payload, snap, self.state)
            if ack:
                sample.previous = pending
            self.assertEqual((row["rx_rate"], row["tx_rate"], row["rx_bytes"], row["tx_bytes"]),
                             (123000, 456000, rx, tx))
            self.assertEqual(payload.get("inform_min_interval"), 1 if pending else None)
            if rates is None:
                self.assertNotIn("rx_bytes-r", row)
                self.assertNotIn("tx_bytes-r", row)
            else:
                self.assertEqual((row["rx_bytes-r"], row["tx_bytes-r"]), rates)
            return row.get("throughput")
        self.assertIsNone(frame(0, 100, 200))
        self.assertEqual(frame(2, 150, 550, rates=(25, 175)), 200)
        self.assertEqual(frame(3, 150, 550, rates=(0, 0)), 0)
        self.assertIsNone(frame(4, 149, 890))
        self.assertIsNone(frame(5, 250, 900, gen=2))
        self.assertIsNone(frame(6, 250, 1200))
        self.assertIsNone(frame(90, 300, 1250))
        self.assertEqual(frame(91, 301, 1251, ack=False, rates=(1, 1)), 2)
        self.assertIsNone(frame(92, 350, 1300))
        self.assertIsNone(frame(93, None, 1400))
        self.assertIsNone(frame(94, 450, 1500))
        self.state["key"] = "changed"
        self.assertIsNone(frame(95, 500, 1550))
        with patch.dict(self.ap, inform_binding="42", standalone=False):
            self.assertIsNone(frame(96, 550, 1550))
            self.assertFalse(sample.previous)
        self.assertIsNone(frame(97, 600, 1800))
        self.assertEqual(agent.live_delay(1, 0.25), 0.75)
        self.assertEqual(agent.live_delay(1, 1.5), 1.5)

    def test_local_rates_follow_each_peer_not_row_order(self):
        sampler = agent.LocalActivity()
        second = "02:00:00:00:00:bb"
        fields = ("throughput", "rx_bytes-r", "tx_bytes-r")
        self.ap["sta_table"][0].update(dict.fromkeys(fields, 9999))

        def frame(at, first_bytes, second_bytes, gen=1):
            payload = self.report()
            snap = dict(self.snap, _be14_before=self.inst.before())
            for _, (_, _, _, records) in snap["_be14_before"].values():
                records[second] = (1, second, gen, 0)
            vap, = payload["vap_table"]
            first, = vap["sta_table"]
            first.update(rx_bytes=first_bytes[0], tx_bytes=first_bytes[1])
            other = dict(first, mac=second, rx_bytes=second_bytes[0], tx_bytes=second_bytes[1])
            vap.update(num_sta=2, sta_table=[other, first] if at == 2 else [first, other])
            with patch.object(agent.time, "monotonic", return_value=at):
                sampler.previous = sampler.prepare(payload, snap, self.state)
            return [tuple(row.get(k) for k in fields) for row in (first, other)]

        empty = (None, None, None)
        self.assertEqual(frame(0, (100, 100), (200, 200)), [empty, empty])
        self.assertEqual(frame(2, (100, 400), (620, 200)), [(150, 0, 150), (210, 210, 0)])
        self.assertEqual(frame(4, (101, 403), (630, 290), 2), [(2, 0, 1), empty])
        self.assertEqual(frame(6, (100, 406), (650, 302), 2), [empty, (16, 10, 6)])

    def test_live_tick_requires_receipt_and_local_only_inventory(self):
        self.state.update(key="12"*16)
        raw = bytes.fromhex(self.mac.replace(":", ""))
        self.inst.remember(self.snap["aps"])
        snapshot = dict(self.snap, _be14_before=self.inst.before())
        received = []
        interval = 1
        def receive(url, body):
            received.append(agent.unpack(body, raw, self.state["key"], True))
            if interval is None:
                return None
            return agent.packet(dict(_type="noop", interval=interval), raw, self.state["key"], True)
        with TemporaryDirectory() as d, patch.multiple(
                agent, LAST_FAILURE=Path(d)/"failure", LAST_INFORM=Path(d)/"receipt", LOCK=Path(d)/"lock",
                REPORT_INFO=Path(d)/"report", LOCAL_ACTIVITY=agent.LocalActivity(), INFORM_IDENTITY=self.inst,
                RADIO_SURVEYS=None, state_for=lambda url:self.state, local=lambda op:deepcopy(snapshot),
                post=receive, reload_wifi=Mock(side_effect=AssertionError), save=Mock(side_effect=AssertionError)):
            with patch.object(agent.time, "monotonic", return_value=1):
                self.assertEqual(agent.tick(), 1)
                self.assertEqual(received[-1]["inform_min_interval"], 1)
                self.assertNotIn("throughput", received[-1]["vap_table"][0]["sta_table"][0])
            interval = 14
            with patch.object(agent.time, "monotonic", return_value=2):
                self.assertEqual(agent.tick(), 14)
                sent = received[-1]["vap_table"][0]["sta_table"][0]
                self.assertEqual((sent["throughput"], sent["rx_bytes-r"], sent["tx_bytes-r"]), (0, 0, 0))
                data = agent.report_info(self.state)
                self.assertEqual(data["local_activity"], dict(ipv4_links=1, sampled_links=1,
                                 moving_links=0, requested_seconds=14))
                self.assertEqual(data["local_rates"], dict(hostname_links=0, sampled_links=1,
                                 upload_links=0, download_links=0))
                self.assertNotIn(self.sta, json.dumps(data))
            interval = None
            self.assertEqual(agent.tick(), 15)
            self.assertFalse(agent.LOCAL_ACTIVITY.previous)
            interval = 1
            with patch.object(agent.time, "monotonic", return_value=5):
                self.assertEqual(agent.tick(), 1)
            self.assertNotIn("throughput", received[-1]["vap_table"][0]["sta_table"][0])
            snapshot["aps"].append(dict(self.ap, name="rai1", bssid="02:00:00:00:01:02",
                                        standalone=False, essid="managed", inform_binding="43", sta_table=[]))
            self.assertEqual(agent.tick(), 3)
            self.assertNotIn("inform_min_interval", received[-1])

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
    def test_restore_state_permissions_and_identity(self):
        url = "http://192.0.2.1:8080/inform"
        with TemporaryDirectory() as d, patch.object(agent, "STATE", Path(d, "ucg", "state.json")):
            path = agent.STATE
            path.parent.mkdir()
            path.parent.chmod(0o755)
            state = dict(url=url, key="ab" * 16, cfgversion="42")
            path.write_text(json.dumps(state))
            path.chmod(0o644)
            self.assertEqual(agent.state_for(url), state)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(path.parent.stat().st_mode & 0o777, 0o700)
            with self.assertRaises(ValueError):
                agent.state_for("http://192.0.2.2:8080/inform")
            path.write_text("{")
            with self.assertRaises(ValueError):
                agent.state_for(url)
            self.assertEqual(path.read_text(), "{")
            path.unlink()
            other = Path(d, "other")
            other.write_text(json.dumps(state))
            other.chmod(0o644)
            path.symlink_to(other)
            with self.assertRaises(ValueError):
                agent.state_for(url)
            self.assertEqual(other.stat().st_mode & 0o777, 0o644)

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
        for old,live,want in ((True,True,0),(False,True,1),(True,False,0),(False,False,1)):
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
            if not live:
                self.assertIn("mlo_uptime", state["pending"])
                with patch.object(agent, "save"):
                    agent.finish_pending(state, read=read, reload=reload)
                    self.assertEqual(reload.call_count, want)
                    if old:
                        snap["mlo_recovered"] = True
                        state["pending"]["rollback"] = True
                        state["applied_binding"] = ["old"]
                        agent.finish_pending(state, read=read, reload=reload)
                        self.assertNotIn("pending", state)
                        self.assertNotIn("applied_binding", state)
                        reload.assert_not_called()

    def test_precommit_mlo_restore_waits_for_fresh_plan(self):
        expected, changes, bindings = {}, {}, {}
        for band in ("na", "6e"):
            base = dict(device=band, section="sec_" + band)
            settings = dict(mldgroup="1", be14_ucg_mlo="42")
            expected[band] = dict(base, settings=settings)
            changes[band] = dict(base, before=dict(mldgroup="0"), after=settings)
            bindings[band] = dict(base, mldgroup="0", mlo_capable=True)
        snap = dict(bindings=bindings, wlan_id="42")
        for started in ("old", None):
            state = dict(applied_binding=["old"], pending=dict(wlan_id="42", version="v",
                started_boot=started, changes=changes, expected=expected))
            read = Mock(return_value=snap)
            reload = Mock()
            with patch.object(agent, "save"):
                agent.finish_pending(state, read=read, reload=reload)
            self.assertEqual(state, {})
            read.assert_called_once_with("snapshot", stations=False)
            reload.assert_not_called()
