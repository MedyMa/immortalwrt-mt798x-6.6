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


if __name__ == "__main__":
    unittest.main()
