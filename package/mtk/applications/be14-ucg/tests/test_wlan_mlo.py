import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "files"))
import agent
from wlan import BANDS, plan, sys_vaps


def controller(members):
    cfg = ["mlo.status=enabled", "mlo.1.mode=master", "mlo.1.devname=mld0"] if members else []
    for i, (parent, band) in enumerate(BANDS.items(), 1):
        prefix = "wireless.%d." % i
        cfg += [prefix + key + "=" + value for key, value in
                dict(id="7", parent=parent, ssid="UniFi", devname="ath%d" % i).items()]
        if band in members:
            cfg.append(prefix + "mld=mld0")
        cfg += ["aaa.%d.%s=%s" % (i, key, value) for key, value in
                {"devname": "ath%d" % i, "wpa.key.1.mgmt": "SAE", "pmf.mode": "2", "wpa.psk": "example-only"}.items()]
    return "\n".join(cfg)


class MloProvisioning(unittest.TestCase):
    def setUp(self):
        self.bands = list(BANDS.values())
        self.snap = dict(wlan_id="7", automatic=True, provision_network="wan", mlo_busy=False,
                         bindings={b: dict(section="secondary_" + b, device=p, eligible=True, mlo_capable=True,
                                           missing=True) for p, b in BANDS.items()})

    def provision(self, cfg):
        return plan(sys_vaps(cfg, "7", True), self.snap, "7", allow_withdraw=True)

    def install(self, expected):
        for b, target in expected.items():
            row = self.snap["bindings"][b]
            values = target["settings"]
            row.pop("be14_ucg_mlo", None)
            row.update(values, missing=False, managed_secondary=True, bridge_attached=True,
                       applied=values.copy(), observed=values["ssid"], profile_group=values["mldgroup"])

    def test_enable_change_members_and_disable(self):
        changes, targets = self.provision(controller([]))
        self.assertTrue(all(c["create"] and c["after"]["mldgroup"] == "0" for c in changes.values()))
        self.install(targets)
        changes, targets = self.provision(controller(self.bands))
        self.assertEqual(set(changes), set(self.bands))
        self.assertTrue(all(c["after"]["be14_ucg_mlo"] == "7" and c["after"]["mldgroup"] == "1" for c in changes.values()))
        self.install(targets)
        self.assertTrue(agent.active(self.snap["bindings"], targets))
        self.assertEqual(self.provision(controller(self.bands))[0], {})
        self.snap["bindings"]["ng"]["profile_group"] = "0"
        self.assertFalse(agent.active(self.snap["bindings"], targets))
        changes, targets = self.provision(controller(["na", "6e"]))
        self.assertEqual(set(changes), {"ng"})
        self.install(targets)
        changes, targets = self.provision(controller([]))
        self.assertEqual(set(changes), {"na", "6e"})
        self.assertTrue(all(c["after"]["mldgroup"] == "0" and "be14_ucg_mlo" not in c["after"] for c in changes.values()))
        self.install(targets)
        self.snap["bindings"]["na"]["profile_group"] = "1"
        self.assertFalse(agent.active(self.snap["bindings"], targets))
        self.assertEqual(self.provision(controller([]))[0], {})

    def test_failed_readback_rolls_back_without_restoring_withdrawn_group(self):
        self.install(self.provision(controller(self.bands))[1])
        cfg = controller(self.bands) + "\nwireless.1.status=disabled\nwireless.2.status=disabled"
        changes, targets = self.provision(cfg)
        state = dict(cfgversion="old", pending=dict(wlan_id="7", automatic=True, group_fields=True, network="wan",
                     changes=changes, expected=targets, version="new"))
        writes = []

        def read(op, **data):
            if op == "snapshot":
                return self.snap
            self.assertEqual(op, "replace")
            writes.append(data)
            for b, c in data["changes"].items():
                live = self.snap["bindings"][b]
                for key in c["before"].keys() | c["after"].keys():
                    live.pop(key, None)
                live.update(c["after"])
                live["observed"] = None if live.get("disabled") == "1" else live["ssid"]
                live["applied"] = c["after"].copy()
                # Simulate a driver still presenting the old group after reload.
                live["profile_group"] = "1"

        reloads = []
        with patch.object(agent, "controller_bridge", return_value=True), patch.object(agent, "save"):
            with patch.object(agent.time, "monotonic", return_value=1000):
                for _ in range(2):
                    agent.finish_pending(state, read=read, reload=lambda: reloads.append(True))
                self.assertEqual(len(reloads), 1)
                self.assertIn("pending", state)
            with patch.object(agent.time, "monotonic", return_value=1200), self.assertRaisesRegex(ValueError, "revision withheld"):
                agent.finish_pending(state, read=read, reload=lambda: reloads.append(True))
        self.assertNotIn("pending", state)
        self.assertEqual(state["cfgversion"], "old")
        self.assertEqual(set(writes[-1]["changes"]), {"6e"})
        self.assertTrue(writes[-1]["rollback"])
        self.assertTrue(all(b.get("be14_ucg_mlo") is None and b["mldgroup"] == "0" for b in self.snap["bindings"].values()))
        self.assertTrue(all(self.snap["bindings"][b]["disabled"] == "1" for b in ("ng", "na")))

    def test_slow_5ghz_cac_confirms_without_a_second_reload(self):
        changes, expected = self.provision(controller(self.bands))
        self.install(expected)
        self.snap["bindings"]["na"]["observed"] = None
        pending = dict(wlan_id="7", automatic=True, group_fields=True, network="wan",
                       changes=changes, expected=expected, version="new")
        state = dict(cfgversion="old", pending=pending)
        reloads = []

        def read(op, **unused):
            self.assertEqual(op, "snapshot")
            return self.snap

        with patch.object(agent, "save"), patch.object(agent.time, "monotonic") as clock:
            clock.return_value = 1000
            with patch.object(agent.time, "time", return_value=1000):
                agent.finish_pending(state, read=read, reload=lambda: reloads.append(True))
            self.snap["bindings"]["na"]["observed"] = "previous-SSID"
            clock.return_value = 1500
            with patch.object(agent.time, "time", return_value=9000):
                agent.finish_pending(state, read=read, reload=lambda: reloads.append(True))
            self.assertIn("pending", state)
            self.assertEqual(state["cfgversion"], "old")
            clock.return_value = 1610
            self.snap["bindings"]["na"]["observed"] = "UniFi"
            agent.finish_pending(state, read=read, reload=lambda: reloads.append(True))
        self.assertEqual(state["cfgversion"], "new")
        self.assertNotIn("pending", state)
        self.assertEqual(len(reloads), 1)

    def test_resumed_cac_wait_expires_after_reboot_or_agent_upgrade(self):
        changes, expected = self.provision(controller(self.bands))
        self.install(expected)
        self.snap["bindings"]["na"]["observed"] = None
        for previous in ({}, {"mlo_boot": "earlier-boot", "mlo_uptime": 6000}):
            with self.subTest(previous=previous):
                pending = dict(wlan_id="7", automatic=True, group_fields=True, network="wan", version="new",
                               changes=changes, expected=expected, mlo_reload_at=800, **previous)
                state = dict(cfgversion="old", pending=pending)
                ops = []
                def read(op, **unused):
                    ops.append(op)
                    return self.snap
                with patch.object(agent, "save"), patch.object(agent.time, "monotonic") as clock:
                    clock.return_value = 10
                    agent.finish_pending(state, read=read, reload=lambda: self.fail("repeated reload"))
                    self.assertEqual(pending["mlo_uptime"], 10)
                    clock.return_value = 669
                    agent.finish_pending(state, read=read, reload=lambda: self.fail("repeated reload"))
                    self.assertIn("pending", state)
                    clock.return_value = 670
                    with self.assertRaisesRegex(ValueError, "revision withheld"):
                        agent.finish_pending(state, read=read, reload=lambda: ops.append("reload"))
                self.assertNotIn("pending", state)
                self.assertEqual(ops.count("replace"), 1)
                self.assertEqual(ops.count("reload"), 1)

    def test_local_reservation_while_pending(self):
        changes, targets = self.provision(controller(self.bands))
        self.snap["mlo_busy"] = True
        state = dict(cfgversion="old", pending=dict(wlan_id="7", automatic=True, group_fields=True, network="wan",
                     changes=changes, expected=targets, version="new"))
        def read(op, **unused):
            self.assertEqual(op, "snapshot")
            return self.snap
        with patch.object(agent, "save"):
            agent.finish_pending(state, read=read)
        self.assertNotIn("pending", state)
        self.assertEqual(state["cfgversion"], "old")

    def test_upgrade_while_an_old_revision_is_pending(self):
        state = {"pending": {"automatic": True}}
        with patch.object(agent, "save"):
            agent.confirm_revision(state, "old-agent", self.snap, {})
        self.assertNotIn("pending", state)
        self.assertNotEqual(agent.binding_signature(self.snap), state["applied_binding"])

    def test_unrelated_groups_capacity_radio_and_security(self):
        self.assertTrue(all("mlo_status" not in t for t in self.provision(
            controller([]) + "\nmlo.status=enabled\nmlo.1.mode=master\nmlo.1.devname=mld0\nwireless.9.id=9\nwireless.9.mld=mld0")[1].values()))
        cfg = controller(self.bands)
        signature = agent.binding_signature(self.snap)
        self.snap["mlo_busy"] = True
        self.assertNotEqual(signature, agent.binding_signature(self.snap))
        self.assertTrue(all(t["mlo_status"] == "busy" and t["settings"]["mldgroup"] == "0" for t in self.provision(cfg)[1].values()))
        self.snap["mlo_busy"] = False
        self.snap["bindings"]["ng"]["mlo_capable"] = False
        targets = self.provision(cfg)[1]
        self.assertEqual([b for b, t in targets.items() if t["settings"]["mldgroup"] == "1"], ["na", "6e"])
        self.snap["bindings"]["na"]["mlo_capable"] = False
        self.assertEqual(self.provision(cfg)[1]["6e"]["mlo_status"], "links")
        self.snap["bindings"]["na"]["mlo_capable"] = True
        changed = cfg.replace("aaa.2.wpa.psk=example-only", "aaa.2.wpa.psk=another-key")
        self.assertTrue(all(t["mlo_status"] == "policy" for t in self.provision(changed)[1].values()))

    def test_revocation_and_structured_wlan(self):
        _, targets = self.provision(controller(self.bands))
        self.install(targets)
        cfg = controller(self.bands) + "\nwireless.1.status=disabled\nwireless.2.vlan=123"
        changes, targets = self.provision(cfg)
        self.assertEqual(set(changes), set(self.bands))
        self.assertEqual(targets["na"]["restricted"], True)
        self.assertEqual(targets["6e"]["mlo_status"], "links")
        self.assertTrue(all(c["after"]["mldgroup"] == "0" for c in changes.values()))
        rows = [dict(id="7", radio=b, essid="UniFi", security="owe", mlo_enabled=True, mld_index=0) for b in self.bands]
        self.assertTrue(all(t["mlo_status"] == "configured" for t in plan(rows, self.snap, "7")[1].values()))
        rows[1]["mld_index"] = 2
        self.assertTrue(all(t["mlo_status"] == "policy" for t in plan(rows, self.snap, "7")[1].values()))
        self.snap["automatic"] = False
        self.assertTrue(all("mldgroup" not in t["settings"] for t in plan(rows, self.snap, "7")[1].values()))


if __name__ == "__main__":
    unittest.main()
