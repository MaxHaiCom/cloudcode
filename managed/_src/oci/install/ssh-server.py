"""Secondary by default, or explicitly selected Primary admin baseline only. Add a single first-wins OpenSSH drop-in, guarded by systemd."""
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import sys
import time

R = Path(__file__).resolve().parent
MAIN = Path("/etc/ssh/sshd_config")
DIR = MAIN.parent / "sshd_config.d"
DEST = DIR / "00-ocic-baseline.conf"
FIELDS = {
    "PermitRootLogin": "no", "PasswordAuthentication": "no",
    "KbdInteractiveAuthentication": "no", "AllowAgentForwarding": "no",
    "X11Forwarding": "no", "PermitTunnel": "no", "GatewayPorts": "no",
    "MaxAuthTries": "4", "LoginGraceTime": "45",
}
BASE = "".join(f"{name} {value}\n" for name, value in FIELDS.items())
PRIMARY = "--primary" in sys.argv
USERS = ("ubuntu", "root") if PRIMARY else ("ubuntu", "root", "ocic")


def validate(user, old, new):
    expected = {k.lower(): [v] for k, v in FIELDS.items()}
    expected["pubkeyauthentication"] = ["yes"]
    if user == "ocic":
        expected.update(forcecommand=["/usr/local/libexec/ocic-ssh"],
                        allowstreamlocalforwarding=["remote"], permitlisten=["none"],
                        permitopen=["none"], maxsessions=["1"])
    for k, v in expected.items():
        if new.get(k) != v:
            raise ValueError("unexpected effective " + k)
    for k in set(old) | set(new):
        if k not in {x.lower() for x in FIELDS} and old.get(k) != new.get(k):
            raise ValueError("unrelated OpenSSH change: " + k)


def effective(call, path):
    call("/usr/sbin/sshd", "-t", "-f", str(path))
    result = {}
    for u in USERS:
        rows = call("/usr/sbin/sshd", "-T", "-C", f"user={u},host=localhost,addr=127.0.0.1", "-f", str(path))
        result[u] = {}
        for line in rows.splitlines():
            k, _, v = line.partition(" ")
            result[u].setdefault(k, []).append(v)
    return result


def existing():
    paths = [MAIN] + sorted(p for p in DIR.glob("*.conf") if p != DEST)
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in paths}


def stage(g):
    check, call = g["check"], g["call"]
    check(os.uname().nodename == ("example-primary" if PRIMARY else "example-secondary"))
    check(not os.path.lexists(DEST))
    check(call("systemctl", "is-active", "ssh.service").strip() == "active")
    original = existing()
    check(sorted(original) == (["60-cloudimg-settings.conf", "sshd_config"] if PRIMARY else
                                ["60-cloudimg-settings.conf", "90-ocic.conf", "sshd_config"]))
    (R / "before.json").write_text(json.dumps({"absent": str(DEST), "unchanged": original}))
    src = R / "baseline.conf"
    src.write_text(BASE)
    inc = "Include /etc/ssh/sshd_config.d/*.conf"
    main = MAIN.read_text()
    check(main.splitlines().count(inc) == 1)
    config = R / "candidate"
    config.write_text(main.replace(inc, f"Include {src}\n{inc}"))
    before, candidate = effective(call, MAIN), effective(call, config)
    for u in USERS:
        validate(u, before[u], candidate[u])
    g["mark"]("preflight")
    if "--check" in sys.argv:
        return
    g["arm"](330)
    with g["lock"]():
        g["active"]()
        check(not os.path.lexists(DEST) and existing() == original and src.read_text() == BASE)
        g["install_file"](src, DEST, 0o644)
    def verify():
        g["active"]()
        check(existing() == original and DEST.read_text() == BASE)
        check(effective(call, MAIN) == candidate)
    verify()
    with g["lock"]():
        g["active"]()
        call("systemctl", "reload", "ssh.service")
    verify()
    check(call("systemctl", "is-active", "ssh.service").strip() == "active")
    g["mark"]("verified")
    end = time.monotonic() + 270
    while time.monotonic() < end:
        g["active"]()
        if (R / "accept").exists():
            verify()
            g["commit"]()
            return
        time.sleep(.5)
    raise TimeoutError("fresh post-reload client checks not confirmed")


if __name__ == "__main__":
    os.umask(0o077)
    if not (os.geteuid() == 0 and re.fullmatch("/run/ocic-tx-[a-f0-9]{16}", str(R))):
        sys.exit(1)
    g = runpy.run_path(str(R / "guard.py"))
    if sys.argv[1:] in (["--stage"], ["--check"], ["--stage","--primary"], ["--check","--primary"]):
        try:
            stage(g)
        except Exception as exc:
            (R / "error").write_text(type(exc).__name__ + " line " +
                str(__import__("traceback").extract_tb(exc.__traceback__)[-1].lineno))
            (R / "abort").touch()
            raise
    elif sys.argv[1:] == ["--launch"]:
        g["call"]("systemd-run", "--quiet", "--collect", "--unit=ocic-hard-" + R.name.split("-")[-1],
                  "/usr/bin/python3", "-IBS", str(R / "server.py"), "--stage")
    else:
        sys.exit(1)
