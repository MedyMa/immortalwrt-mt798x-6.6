import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import agent
import inform
from wlan import plan


class ProvisionUplink(unittest.TestCase):
    def test_ssh_adoption_while_management_bridge_starts(self):
        url, key = "http://192.0.2.1:8080/inform", "56" * 16
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.multiple(agent, STATE=root / "state", LOCK=str(root / "lock"),
                                LAST_INFORM=root / "receipt", LAST_FAILURE=root / "failure",
                                local=lambda op: {"url": url}), patch.object(agent.os, "umask"), \
                    patch.object(sys, "argv", ["agent", "set-adopt", url, key]):
                self.assertEqual(agent.main(), 0)
                state = agent.state_for(url)
                self.assertEqual(state["key"], key)
                self.assertNotIn("adopted_mac", state)

    def test_legacy_pairing_survives_interface_change_and_controller_outage(self):
        lan = "02:00:00:00:00:01"
        wan = "02:00:00:00:00:02"
        url = "http://192.0.2.1:8080/inform"
        key = "12" * 16
        snap = dict(mac=wan, ip="192.0.2.6", url=url, radios={}, sshd_port=22, wlan_id="", bindings={})
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "br-lan").mkdir()
            (root / "br-lan/address").write_text(lan)
            state = root / "state.json"
            state.write_text(json.dumps(dict(url=url, key=key, cfgversion="1", gcm=True)))
            receipt = root / "last-inform"
            receipt.write_text(json.dumps([url, lan, agent.DEFAULT_VERSION, int(time.time()) - 600]))
            with patch.multiple(agent, NET=root, STATE=state, LOCK=str(root / "lock"), LAST_INFORM=receipt,
                                LAST_FAILURE=root / "failure", local=lambda *args: snap.copy(),
                                wireless_report=lambda *args: {}, uplink_report=lambda *args: {}):
                with patch.object(agent, "post", return_value=None) as post:
                    agent.tick()
                    payload = inform.unpack(post.call_args.args[1], bytes.fromhex(lan.replace(":", "")), key, True)
                    self.assertEqual((payload["mac"], payload["ip"]), (lan, snap["ip"]))
                    self.assertEqual(json.loads(state.read_text())["adopted_mac"], lan)
                receipt.unlink()
                mac = bytes.fromhex(lan.replace(":", ""))
                with patch.object(agent, "post", return_value=inform.packet({"_type": "noop"}, mac, key, True)):
                    agent.tick()
                self.assertEqual(agent.inform_receipt(url)["mac"], lan)
                agent.set_pairing(json.loads(state.read_text()), "34" * 16, lan)
                self.assertFalse(receipt.exists())

    def test_secondary_ap_uses_its_selected_uplink(self):
        binding = dict(eligible=True, missing=True, section="be14_ucg_auto_ng", device="MT7990_1_1")
        snap = dict(automatic=True, management_network="lan", provision_network="wan",
                    wlan_id="8", bindings={"ng": binding})
        wlan = dict(id="8", radio="ng", essid="Testing", security="owe")
        changes, _ = plan([wlan], snap, "8", allow_withdraw=True)
        self.assertEqual(changes["ng"]["after"]["network"], "wan")
        self.assertEqual(agent.binding_signature(snap)[2], "wan")
        del snap["provision_network"]
        changes, _ = plan([wlan], snap, "8", allow_withdraw=True)
        self.assertEqual(changes["ng"]["after"]["network"], "lan")


class AdoptionRecovery(unittest.TestCase):
    def setUp(self):
        self.mac = "02:00:00:00:00:06"
        self.wire = bytes.fromhex(self.mac.replace(":", ""))
        self.url = "http://192.0.2.1:8080/inform"
        self.old, self.new = "12" * 16, "34" * 16
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.snap = dict(mac=self.mac, ip="192.0.2.6", url=self.url, radios={}, sshd_port=22, wlan_id="", bindings={})
        self.enterContext(patch.multiple(agent, STATE=self.root / "state.json", LOCK=str(self.root / "lock"),
                                        LAST_INFORM=self.root / "receipt", LAST_FAILURE=self.root / "failure",
                                        local=lambda *args, **kw: self.snap.copy(), wireless_report=lambda *a: {},
                                        uplink_report=lambda *a: {}, management_addresses=lambda *a: {}))
        self.clock = self.enterContext(patch.object(agent.time, "time", return_value=2000))
        self.uptime = self.enterContext(patch.object(agent.time, "monotonic", return_value=1000))
        self.state = dict(url=self.url, key=self.old, gcm=True, cfgversion="9", adopted_mac=self.mac,
                          wlan_model="E7", report_wlans={"na": {"local": "saved"}})
        agent.save(self.state)
        reload = self.enterContext(patch.object(agent, "reload_wifi"))
        self.addCleanup(reload.assert_not_called)

    def rejected(self):
        for i in range(4):
            self.clock.return_value += 10
            agent.record_failure(self.state, self.mac, 400)
        self.assertTrue(agent.rejected_pairing(self.url, self.mac))

    def reply(self, key, msg, gcm=True):
        return inform.packet(msg, self.wire, key, gcm)

    def test_http_recovery_keeps_saved_pair_until_new_key_is_confirmed(self):
        self.rejected()
        reject = agent.InformRejected(400)
        with patch.object(agent, "post", side_effect=reject) as post, self.assertRaises(agent.InformRejected):
            agent.tick()
        self.assertEqual(post.call_count, 1)
        self.assertTrue(agent.recover_pairing(self.url, self.mac)["requested"])
        offer = {"_type": "setparam", "mgmt_cfg": "authkey=" + self.new + "\nuse_aes_gcm=true"}
        adoption = self.reply(inform.FACTORY_KEY, offer, False)
        noop = {"_type": "noop", "interval": 7}
        with patch.object(agent, "post", side_effect=[reject, adoption, None]) as post:
            agent.tick()
        discovery = inform.unpack(post.call_args_list[1].args[1], self.wire, inform.FACTORY_KEY)
        self.assertEqual((discovery["mac"], discovery["cfgversion"], discovery["default"]), (self.mac, "0", True))
        self.assertNotIn("vap_table", discovery)
        saved = agent.state_for(self.url)
        self.assertEqual(saved.pop("adoption_candidate")["key"], self.new)
        self.assertIn("adoption_window", saved)
        del saved["adoption_window"]
        self.assertEqual(saved, self.state)
        self.assertFalse(agent.inform_receipt(self.url))
        with patch.object(agent, "post", side_effect=[reject, self.reply(self.new, noop)]) as post:
            self.assertEqual(agent.tick(), 7)
        self.assertEqual(post.call_count, 2)
        confirmation = inform.unpack(post.call_args_list[1].args[1], self.wire, self.new, True)
        self.assertFalse(confirmation["default"])
        self.assertNotIn("vap_table", confirmation)
        new = agent.state_for(self.url)
        self.assertEqual((new["key"], new["gcm"], new["adopted_mac"]), (self.new, True, self.mac))
        self.assertNotIn("report_wlans", new)
        backup = self.root / "state.previous.json"
        self.assertEqual(json.loads(backup.read_text()), self.state)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(agent.inform_receipt(self.url)["mac"], self.mac)
        self.assertFalse(agent.LAST_FAILURE.exists())
        self.assertFalse(agent.recovery_requested(new, self.mac))

    def test_other_failures_wrong_target_and_provisioning_never_unlock_adoption(self):
        for reason in (404, 401, 403, 500, "transport", "reply"):
            self.rejected()
            agent.record_failure(self.state, self.mac, reason)
            agent.record_failure(self.state, self.mac, 400)
            self.assertFalse(agent.rejected_pairing(self.url, self.mac), reason)
        self.rejected()
        self.assertIn("error", agent.recover_pairing(self.url, "02:00:00:00:00:08"))
        self.assertIn("error", agent.recover_pairing(self.url.replace(".1:", ".2:"), self.mac))
        agent.save(dict(self.state, pending={"version": "10"}))
        self.assertIn("error", agent.recover_pairing(self.url, self.mac))
        agent.save(self.state)
        self.clock.return_value += 60
        self.assertIn("error", agent.recover_pairing(self.url, self.mac))
        agent.record_failure(self.state, self.mac, 400)
        self.assertFalse(agent.rejected_pairing(self.url, self.mac))

    def test_authorization_expires_and_old_key_can_resume(self):
        self.rejected()
        agent.recover_pairing(self.url, self.mac)
        offer = {"_type": "cmd", "cmd": "set-adopt", "key": self.new, "uri": self.url + "-elsewhere"}
        with patch.object(agent, "post", side_effect=[agent.InformRejected(400), self.reply(inform.FACTORY_KEY, offer, False)]) as post:
            agent.tick()
        self.assertEqual(post.call_count, 2)
        self.assertEqual(agent.state_for(self.url)["key"], self.old)
        self.uptime.return_value += 301
        with patch.object(agent, "post", side_effect=agent.InformRejected(400)) as post, self.assertRaises(agent.InformRejected):
            agent.tick()
        self.assertEqual(post.call_count, 1)
        agent.recover_pairing(self.url, self.mac)
        with patch.object(agent, "post", return_value=self.reply(self.old, {"_type": "noop"})):
            agent.tick()
        self.assertEqual(agent.state_for(self.url), self.state)
        self.assertFalse(agent.recovery_requested(self.state, self.mac))
        self.assertFalse(agent.rejected_pairing(self.url, self.mac))

    def test_candidate_cannot_downgrade_gcm_or_commit_after_auth_failure(self):
        self.rejected()
        agent.recover_pairing(self.url, self.mac)
        offer = {"_type": "cmd", "cmd": "adopt", "key": self.new}
        reject = agent.InformRejected(400)
        noop = {"_type": "noop"}
        with patch.object(agent, "post", side_effect=[reject, self.reply(inform.FACTORY_KEY, offer, False),
                                                      self.reply(self.new, noop, False)]):
            agent.tick()
        self.assertEqual(agent.state_for(self.url)["key"], self.old)
        with patch.object(agent, "post", side_effect=[reject, self.reply(self.old, noop), None]):
            agent.tick()
        self.assertFalse(agent.inform_receipt(self.url))
        with patch.object(agent, "post", return_value=self.reply(self.old, noop)):
            agent.tick()
        self.assertEqual(agent.state_for(self.url), self.state)

    def test_ssh_advanced_adoption_rotates_only_a_rejected_pairing(self):
        self.enterContext(patch.object(agent.os, "umask"))
        self.enterContext(patch.object(sys, "argv", ["agent", "set-adopt", self.url, self.new]))
        self.assertEqual(agent.main(), 1)
        self.rejected()
        self.assertEqual(agent.main(), 0)
        self.assertEqual(agent.main(), 0)
        self.assertEqual(agent.state_for(self.url)["key"], self.old)
        self.assertFalse(agent.inform_receipt(self.url))
        with patch.object(agent, "post", side_effect=[agent.InformRejected(400), self.reply(self.new, {"_type": "noop"})]):
            agent.tick()
        self.assertEqual(agent.state_for(self.url)["key"], self.new)
        self.assertEqual(json.loads((self.root / "state.previous.json").read_text()), self.state)
        agent.record_failure(self.state, self.mac, 400)
        self.assertFalse(agent.LAST_FAILURE.exists())

    def test_verified_https_recovers_and_rechecks_inflight_identity(self):
        self.url = self.snap["url"] = self.state["url"] = "https://192.0.2.1/inform"
        agent.save(self.state)
        self.rejected()
        offer = {"_type": "cmd", "cmd": "set-adopt", "key": self.new, "uri": self.url}
        discovery = self.reply(inform.FACTORY_KEY, offer, False)
        confirmation = self.reply(self.new, {"_type": "noop"})
        replies = iter([agent.InformRejected(400), discovery, confirmation])
        def change_interface(url, data):
            result = next(replies)
            if isinstance(result, Exception):
                raise result
            if result == confirmation:
                self.snap["mac"] = "02:00:00:00:00:08"
            return result
        with patch.object(agent, "post", side_effect=change_interface):
            self.assertEqual(agent.tick(), 1)
        self.assertEqual(agent.state_for(self.url)["key"], self.old)
        self.assertFalse(agent.inform_receipt(self.url))
        self.snap["mac"] = self.mac
        with patch.object(agent, "post", side_effect=[agent.InformRejected(400), confirmation]):
            agent.tick()
        self.assertEqual(agent.state_for(self.url)["key"], self.new)


if __name__ == "__main__":
    unittest.main()
