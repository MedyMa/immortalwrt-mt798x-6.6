"""Run with the SDK host bin on PATH and JSHN_SH pointing at jshn.sh."""
import json
import os
from pathlib import Path
import subprocess
import tempfile

source = Path("files/mtk-tops-status").read_text()
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    (root / "state").write_text(json.dumps(dict(schema=1, firmware_ready=True,
        mcu_alive=True, registered_tunnel_types=1)))
    helper = root / "usage"
    helper.write_text('#!/bin/sh\nprintf "%s" "$SAMPLE"\n')
    helper.chmod(0o700)
    script = source.replace("/usr/share/libubox/jshn.sh", os.getenv("JSHN_SH", "/usr/share/libubox/jshn.sh"))
    script = script.replace("/sys/bus/platform/drivers/mediatek,npu/*/npu/mcu/state", str(root / "state"))
    script = script.replace("/usr/bin/mtk-npu-usage", str(helper))
    for directory in ("/proc/", "/sys/"):
        script = script.replace(directory, tmp + directory)

    def usage(mean, **fields):
        data = dict(schema=1, available=True, core_count=5, coverage="complete",
                    unit="mean_core_busy_percent", percent_milli=mean, **fields)
        raw = subprocess.check_output(["bash", "-c", script],
            env=dict(os.environ, SAMPLE=json.dumps(data)))
        return json.loads(raw)["npu"]["utilization"]

    idle = dict.fromkeys(("Core0", "Core1", "Core2", "Core3", "CoreM"), 0)
    for mean, cores in [(123, idle), (0, {}), (0, None), (0, dict(idle, Core4=0)),
                        (0, dict(idle, CoreM=True)), (0, dict(idle, Core3=1))]:
        sample = usage(mean, cores=cores)
        assert not sample["available"] and "percent_milli" not in sample, sample
    assert usage(0, cores=idle)["percent_milli"] == 0
    assert usage(1, cores=dict(idle, Core0=1))["available"]
    assert usage(20000, cores=dict(idle, CoreM=100000))["cores"]["CoreM"] == 100000
    assert usage(50)["percent_milli"] == 50
    print("PASS five cores, inconsistent and malformed reports, idle, small load and legacy mean")
