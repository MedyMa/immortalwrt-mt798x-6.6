"""Exercise mtwifi_vif_config with the actual wifi-scripts iterator and jshn.

Run in mtwifi-cfg with jshn on PATH:
    python3 tests/bridge.py /path/to/jshn.sh /path/to/busybox ash
"""

import json
import subprocess
import sys
import tempfile
from pathlib import Path

wrapper = Path("files/netifd/mtwifi.sh").read_text()
iterator = Path(
    "../../../network/config/wifi-scripts/files/lib/netifd/netifd-wireless.sh"
).read_text()
lib = Path(sys.argv[1] if len(sys.argv) > 1 else "/usr/share/libubox/jshn.sh").read_text()
shell = sys.argv[2:] or ["bash"]
iterator = "\n".join(
    line for line in iterator.splitlines() if not line.startswith(". ")
)
code = (
    lib
    + "\n"
    + iterator
    + "\n"
    + wrapper[
        wrapper.index("MTWIFI_CFG_IFNAME_KEY=") : wrapper.index(
            "mtwifi_vif_ap_set_data()"
        )
    ].replace("/sys/class/net/", "net/")
    + """
logger() { :; }
ubus() { echo "$*" >result; }
_wireless_add_vif() { return "$NOTIFY"; }
MTWIFI_NOTIFY_FAILED=0
json_load "$1"
NOTIFY=$2
for_each_interface "ap sta" mtwifi_vif_config
"""
)
with tempfile.TemporaryDirectory() as temp:
    root = Path(temp) / "net"
    for br in ("br-lan", "br-wan"):
        (root / br / "bridge").mkdir(parents=True)
    for old, new in [("wan", "lan"), ("lan", "wan")]:
        for port in ("ra0", "rai0", "rax0", "ra1", "eth2"):
            p = root / port / "master"
            p.parent.mkdir(exist_ok=True)
            p.unlink(missing_ok=True)
            p.symlink_to("../br-" + old)
            for target, mode, bridge, fail in [
                ([new], "ap", "br-" + new, 0),
                ([old], "ap", "br-" + old, 0),
                ([new, old], "ap", "br-" + new, 0),
                ([new], "sta", "br-" + new, 0),
                ([new], "ap", "br-" + new, 1),
                ([new], "ap", "br-guest", 0),
            ]:
                config = {"mode": mode, "network": target}
                data = {
                    "interfaces": {
                        "01": {
                            "name": "default_MT7990_1",
                            "config": config,
                            "bridge": bridge,
                            "mtwifi_ifname": port,
                        }
                    }
                }
                subprocess.check_output(
                    [*shell, "-c", code, "test", json.dumps(data), str(fail)],
                    cwd=temp,
                    text=True,
                )
                call = Path(temp) / "result"
                result = call.read_text() if call.exists() else ""
                call.unlink(missing_ok=True)
                expect = (
                    port in ("ra0", "rai0", "rax0")
                    and target == [new]
                    and mode == "ap"
                    and bridge == "br-" + new
                    and not fail
                )
                assert bool(result) == expect, (
                    target,
                    mode,
                    bridge,
                    fail,
                    port,
                    result,
                )
                if expect:
                    assert f"network.interface.{old} remove_device" in result
                    assert json.loads(result.split("remove_device ")[1]) == {
                        "name": port,
                        "link-ext": True,
                    }
print(
    "PASS 60 bridge cases, both directions, primary APs only, skip secondary, failed notify, STA, multi-network and foreign bridges"
)
