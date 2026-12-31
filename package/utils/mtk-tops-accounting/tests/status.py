#!/usr/bin/env python3
"""Host regression for both installed entry points, using only fixture nodes."""
from pathlib import Path
import json
import subprocess
import tempfile

source = Path(__file__).resolve().parents[1] / "src/status.c"
with tempfile.TemporaryDirectory() as workspace:
    root = Path(workspace)
    tops, usage = root / "mtk-tops-status", root / "mtk-npu-usage"
    subprocess.run(["cc", "-O2", "-Wall", "-Wextra", "-Werror", "-std=c11",
                    f'-DSYSROOT="{root}"', source, "-ljson-c", "-o", tops], check=True)
    usage.symlink_to(tops.name)

    def read(cmd=tops):
        return json.loads(subprocess.check_output([cmd], timeout=4))

    def node(path, data):
        dest = root / path
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(data)
        return dest

    assert read()["npu"]["coverage"] == "missing"
    assert read(usage)["coverage"] == "driver_unsupported"
    npu = "proc/npu/"
    mcu = "sys/bus/platform/drivers/mediatek,npu/123/npu/mcu/"
    ready = dict(schema=1, firmware_ready=True, mcu_alive=True, registered_tunnel_types=4)
    state = node(mcu + "state", json.dumps(ready))
    node(mcu + "fw_info", "NPU rev 1\n")
    node("proc/device-tree/model", "Fixture\0")
    node("proc/sys/net/netfilter/nf_conntrack_acct", "1\n")
    node(npu + "telemetry-capabilities", "schema=1 mailbox_bounded=1 utilization_cores=5\n")
    assert read(usage)["coverage"] == "missing"
    raw = "CPU Utilization:\n" + "".join(f"Core{k}\t\t0.000%\n" for k in "0123M")
    tiny = raw.replace("0.000%", "0.001%", 1)
    cores = node(npu + "cpu-utilization-milli", tiny)
    assert read(usage)["percent_milli"] == 1
    cap = "18446744073709551615"
    header = "# schema=1 max_tunnels=32 snapshot=per_entry unit=metadata\n"
    t = node(npu + "tunnels", header + f"# sync 31 {cap} 21 1 3 -11 10\n"
             f"# cls 31 {cap} 123\n# crypto 31 {cap} 255\n"
             f"31 {cap} 5 5 17 10.5.1.4 4789 10.5.1.2 4789 1 1 1\n")
    dh = "# schema=1 source=rx_dma_tunnel_reason coverage=cpu_returns unit=inner_frame_bytes\n"
    node(npu + "dataplane", dh + f"31 {cap} 5 42 {cap}\n31 1 2 3 4\n")
    node("sys/kernel/debug/hnat/accounting", "ledger\n")
    node("sys/kernel/debug/hnat/flow_diagnostics", '{"schema":1,"source":"hnat_owner_ledger","x":3}')
    node(npu + "communication", '{"schema":1,"source":"other"}')
    obj = read()
    assert obj["schema"] == 4 and obj["platform"] == "Fixture"
    assert obj["npu"]["utilization"]["cores"]["Core0"] == 1
    assert obj["npu"]["firmware_info"] == "NPU rev 1"
    assert obj["tunnels"]["coverage"] == "complete" and obj["tunnels"]["count"] == 1
    row = obj["tunnels"]["entries"][0]
    assert row["classifier_index"] == 123 and row["cdrt_index"] == 255
    assert row["sync_health"]["last_error"] == -11 and row["generation"] == cap
    assert obj["dataplane"]["invalid_entries"] == 1
    assert obj["dataplane"]["entries"][0]["rx_bytes"] == cap
    assert not obj["dataplane"]["complete_hardware_totals"]
    assert obj["accounting"]["conntrack_accounting_enabled"]
    assert obj["accounting"]["hnat_ledger_snapshot"] == "ledger"
    assert not obj["accounting"]["add_tops_events_to_byte_totals"]
    assert obj["flow_diagnostics"]["x"] == 3 and not obj["firmware_communication"]["available"]
    ledger = "experimental_enabled=1\nipv6_account_epoch=42\nipv6_account_engines=3\nipv6_account_polling=1\n"
    for ppe in range(3):
        for unit in ("bytes", "packets"):
            ledger += (f"ppe={ppe} mib_read_{unit}={cap} ct_written_{unit}=1 bridge_{unit}=0 "
                       f"discarded_{unit}=0 unowned_{unit}=0 prefill_{unit}=0 no_ct_{unit}=0\n")
        ledger += (f"ppe={ppe} poll_active_owned_slots=1 paused=0 quarantine=0 read_error=0 "
                   "unknown_loss_events=0 stale_owner_events=0 baseline_rejected=0 "
                   "bridge_active=0 bridge_stale=0 bridge_nomem=0\n")
        ledger += "".join(f"ppe={ppe} extra_{i}={cap}\n" for i in range(32))
    ledger += ("poll_active_owned_slots_total=3 poll_nominal_round_ms=100 poll_enabled=1\n"
               "poll_freshness=nominal_round_is_not_a_deadline; time_budget_contention_and_keepalive_change_sample_gaps\n")
    assert 4096 < len(ledger) < 32768
    node("sys/kernel/debug/hnat/accounting", ledger)
    account = read()["accounting"]
    assert account["hnat_ledger_coverage"] == "complete"
    assert account["hnat_ledger_snapshot"] == ledger.rstrip("\n")
    node("sys/kernel/debug/hnat/accounting", "x" * 32769)
    account = read()["accounting"]
    assert account["hnat_ledger_coverage"] == "truncated" and not account["hnat_ledger_snapshot"]
    (root / mcu / "fw_info").write_bytes(b"fw\xff")
    (root / "sys/kernel/debug/hnat/accounting").write_bytes(b"ledger\xe0\x80\x80")
    node(npu + "communication", '{"schema":1,"source":"host_mailbox_transport","x":[NaN]}')
    obj = read()
    assert not obj["npu"].get("firmware_info") and obj["npu"]["utilization"]["available"]
    assert obj["accounting"]["hnat_ledger_coverage"] == "invalid"
    assert not obj["firmware_communication"]["available"] and obj["tunnels"]["count"] == 1
    t.write_text(header + "# cls 1 2 3\n1 3 4 1 47 10.0.0.1 0 10.0.0.2 0 1 0 1\n"
                 "2 18446744073709551616 4 1 47 10.0.0.1 0 10.0.0.2 0 1 0 1\n")
    table = read()["tunnels"]
    assert table["invalid_entries"] == 2 and "classifier_index" not in table["entries"][0]
    t.write_text("\n" * 16385)
    assert read()["tunnels"]["coverage"] == "truncated"
    for invalid in ("0.1%", "01.000%", "100.001%", "-1.001%", "0.000% extra"):
        cores.write_text(raw.replace("0.000%", invalid, 1))
        assert read(usage)["coverage"] == "invalid"
    cores.write_text(raw.replace("CoreM", "Core2"))
    assert not read(usage)["available"]
    cores.write_text(raw + "\n")
    assert read(usage)["coverage"] == "invalid"
    cores.write_text("x" * 513)
    assert read(usage)["coverage"] == "oversized"
    cores.unlink()
    node(npu + "cpu-utilization", raw.replace("0.000%", "100%"))
    assert read(usage)["percent_milli"] == 100000
    state.write_text(json.dumps({**ready, "mcu_alive": 1}))
    assert read()["npu"]["coverage"] == "invalid_schema"
    assert not read()["npu"]["utilization"]["available"]
    print("NPU and TOPS status fixtures passed")
