"""Validate a narrowly scoped Secondary SSH change. No existing files are replaced."""
import os
from pathlib import Path
import runpy
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
ops = runpy.run_path(str(HERE / "install-engine.py"))
a = ops["a"]
require = a["require"]


def prepare(flag):
    require(flag in ("--check", "--launch") and sys.platform == "darwin" and os.getuid() != 0, "unsupported")
    with tempfile.TemporaryDirectory() as tmp, ops["transport"]():
        base = Path(tmp)
        for mode in ("death", "timeout"):
            a["trial"](base, "remote", mode)
        tx = a["make_root"](base)
        print("SSH receipt", tx.name, flush=True)
        data = {"guard.py": (tx / "guard.py").read_bytes(), "server.py": (HERE / "ssh-server.py").read_bytes()}
        with a["send"](tx, data, [flag]) as proc:
            proc.communicate(timeout=42)
            require(proc.returncode == 0, "stage launch or SSH preflight failed")
        if flag == "--check":
            print("SSH_PREFLIGHT_OK")
            return
        end = time.monotonic() + 58
        while time.monotonic() < end:
            state = ops["stage_status"](tx)
            if state == b"verified":
                print("SSH_PENDING fresh ubuntu, ocic probe, ocic egress, session checks required", flush=True)
                return
            require(state == b"waiting", "aborted")
            time.sleep(.75)
        raise TimeoutError("no confirmation, server will roll back")


if __name__ == "__main__":
    os.umask(0o077)
    require(len(sys.argv) == 2, "use --check or --launch")
    prepare(sys.argv[1])
