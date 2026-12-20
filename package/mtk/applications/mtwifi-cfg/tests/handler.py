"""Exercise the shipped WEXT wrapper's exit statuses, including the last eval."""
from pathlib import Path
import subprocess
import sys
import tempfile

handler = Path("files/netifd/mtwifi.sh").read_text()
lib = Path("../../../network/config/wifi-scripts/files/lib/netifd/netifd-wireless.sh").read_text()
# Keep init_wireless_driver/add_driver and _wdev_handler. Stand in for
# driver I/O, UCI/ubus and the Lua process, without running a real radio.
handler = handler.replace(". /lib/netifd/netifd-wireless.sh", "").replace("/sbin/mtwifi_cfg", "cfg")
handler = handler.replace("/tmp/mtwifi.lock", "lock")
lib = "\n".join(line for line in lib.splitlines() if not line.startswith(". "))
mocks = """
cfg() {
    case "$1" in down|unwind) [ "$test_op" != teardown ] || [ "$MTWIFI_REMOVED_SLOT" = "1:1" ] || return 1;; esac
    case "$1" in setup|unwind) [ "$test_op" != setup ] || [ "$MTWIFI_OWNER_SLOT" = "1:1" ] || return 1;; esac
    echo "$1" >>calls
    case "$1" in
        setup) return "$setup" ;;
        unwind) return "$guard" ;;
    esac
    return 0
}
logger() { :; }
l1util() { :; }
json_load() { :; }
json_select() { :; }
json_get_vars() { :; }
json_get_var() { case "$2" in mtwifi_owner_slot) [ "$test_op" != setup ] || owner_slot="1:1";; mtwifi_unwind) unwind="$retry";; mtwifi_removed_slot) retired="1:1";; esac; }
json_add_string() { :; }
json_dump() { echo '{}'; }
for_each_interface() { :; }
_wireless_set_up() { return "$notify"; }
json_set_namespace() { :; }
wireless_setup_failed() { echo failed >>calls; }
"""
cases = [
    ("setup", 75, 0, 0, 0, 75, "setup"),
    ("setup", 77, 0, 0, 0, 77, "setup"),
    ("setup", 78, 0, 0, 0, 78, "setup"),
    ("setup", 137, 0, 0, 0, 78, "setup"),
    ("setup", 143, 0, 0, 0, 78, "setup"),
    ("setup", 1, 0, 0, 0, 1, "setup failed"),
    ("setup", 0, 1, 1, 0, 78, "setup unwind"),
    ("setup", 0, 1, 0, 0, 1, "setup unwind failed"),
    ("setup", 0, 0, 0, 0, 0, "setup"),
    ("teardown", 0, 0, 79, 1, 79, "unwind"),
    ("teardown", 0, 0, 1, 1, 1, "unwind whnat"),
    ("teardown", 0, 0, 0, 1, 0, "unwind whnat"),
    ("teardown", 0, 0, 0, 0, 0, "down whnat"),
]
shell = [str(Path(sys.argv[1]).resolve()), "ash"] if len(sys.argv) > 1 else ["/bin/bash"]
with tempfile.TemporaryDirectory() as folder:
    calls = Path(folder) / "calls"
    for op, setup, notify, guard, retry, code, events in cases:
        calls.write_text("")
        opts = f"test_op={op}; setup={setup}; notify={notify}; guard={guard}; retry={retry}\n"
        proc = subprocess.run([*shell, "-c", lib + mocks + opts + handler,
                               "mtwifi.sh", "mtwifi", op, "zzz", "{}"], cwd=folder)
        assert (proc.returncode, calls.read_text().split()) == (code, events.split()), (
            op, setup, notify, guard, retry, proc.returncode, calls.read_text())
        print("ok -", op, setup, notify, guard, retry, events)
