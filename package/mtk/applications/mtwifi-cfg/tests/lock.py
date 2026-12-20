"""Run from mtwifi-cfg with python3 tests/lock.py [path/to/busybox]."""

import fcntl
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


def locked(path):
    with path.open("a") as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False


def wait_until(predicate):
    deadline = time.monotonic() + 3
    while not predicate():
        if time.monotonic() >= deadline:
            raise TimeoutError("child or flock did not reach expected state")
        time.sleep(0.01)


def check(shell, handler):
    # Exercise the actual redirections without calling netifd or the driver.
    if handler == "reload_service":
        script = Path("files/mtwifi-cfg/mtwifi-whnat").read_text()
        script = script.replace("/sbin/mtwifi_cfg", "sh child").replace("/tmp/mtwifi.lock", "lock")
    else:
        script = Path("files/netifd/mtwifi.sh").read_text()
        script = script[script.index("drv_mtwifi_setup()"):script.index("add_driver mtwifi")]
        script += """
LOCK_FILE=lock
mtwifi_setup_locked() { sh child; :; }
mtwifi_teardown_locked() { sh child; :; }
"""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "child").write_text("echo ready > ready\nread done < release\n")
        # Opening both ends keeps cleanup nonblocking even if the child dies.
        os.mkfifo(root / "release")
        release = os.open(root / "release", os.O_RDWR)
        parent = subprocess.Popen([*shell, "-c", script + "\n" + handler + " test\n:"],
                                  cwd=root, start_new_session=True)
        try:
            wait_until((root / "ready").exists)
            assert locked(root / "lock")
            parent.terminate()
            parent.wait(timeout=3)
            assert locked(root / "lock"), "wrapper released the lock during driver work"
            os.write(release, b"done\n")
            wait_until(lambda: not locked(root / "lock"))
        finally:
            os.close(release)
            try:
                os.killpg(parent.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            parent.wait()
    print("ok -", shell[-1], handler)


if __name__ == "__main__":
    for command in ["drv_mtwifi_setup", "drv_mtwifi_teardown", "reload_service"]:
        check(["/bin/sh"], command)
        if len(sys.argv) > 1:
            check([str(Path(sys.argv[1]).resolve()), "ash"], command)
