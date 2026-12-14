"""Root half of a paired first install. Run only from the authenticated installer."""
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import select
import stat
import sys
import tarfile
import tempfile
import time

R = Path(__file__).resolve().parent
g = runpy.run_path(str(R / "guard.py"))
check, call, record, fingerprint = (g[n] for n in ("check", "call", "record", "fingerprint"))
SSH = "/etc/ssh/sshd_config.d/90-ocic.conf"
UNIT = "/etc/systemd/system/ociexit.service"
ETC = "/etc/oci-claude"
LIB = "/usr/local/libexec"
HOME = "/var/lib/ocic-shell"
BINARY = "55cdb8e162d190432696ea54010e0fca2e18d06fa7a7127fd563b9ffd4f22624"
ARCHIVE = "REBUILD_PIN_017"
USERS = ["ocic", "ocic-bridge", "ociexit"]
GROUPS = ["ocic", "oci-bridge"]
DIRS = [ETC, HOME, "/run/oci-claude", "/run/ocic-identity", LIB + "/ocic-assets"]
SOURCES = {
    LIB + "/ocic": ("ocic", 0o755), LIB + "/ociexit": ("ociexit", 0o755),
    LIB + "/ocic-host": ("ocic-host", 0o755), LIB + "/ocic-ssh": ("ocic-ssh", 0o755),
    LIB + "/ocic-assets/claude": ("claude", 0o755),
    ETC + "/authorized_keys": ("public", 0o644), ETC + "/egress.env": ("egress.env", 0o644),
    "/etc/sudoers.d/ocic": ("sudoers.in", 0o440), "/etc/tmpfiles.d/ocic.conf": ("tmpfiles.conf.in", 0o644),
    UNIT: ("ociexit.service", 0o644), SSH: ("sshd.conf.in", 0o644)
}


def effective(user, config=None):
    opts = ["-f", str(config)] if config else []
    return call("/usr/sbin/sshd", "-T", *opts, "-C", "user=" + user + ",host=localhost,addr=127.0.0.1")


def policy(cfg, admin):
    opts = ["-f", str(cfg)] if cfg else []
    call("/usr/sbin/sshd", "-t", *opts)
    check(effective("ubuntu", cfg) == admin, "management SSH would change")
    actual = effective("ocic", cfg).splitlines()
    for line in ["forcecommand /usr/local/libexec/ocic-ssh", "authenticationmethods publickey",
                 "authorizedkeysfile /etc/oci-claude/authorized_keys", "passwordauthentication no",
                 "allowtcpforwarding remote", "permitlisten none", "permitopen none",
                 "allowstreamlocalforwarding remote", "allowagentforwarding no",
                 "clientaliveinterval 10", "clientalivecountmax 2", "permituserrc no", "permittunnel no",
                 "x11forwarding no", "permittty yes", "maxsessions 1"]:
        check(line in actual, "missing restriction " + line)


def absent(fn, name):
    try:
        fn(name)
        return False
    except KeyError:
        return True


TARGET = "example-primary"


def inspect():
    global BINARY
    import grp
    import pwd
    check(os.geteuid() == 0 and os.uname().machine == "aarch64" and os.uname().nodename == TARGET)
    check(len(Path("/proc/swaps").read_text().splitlines()) == 1)
    check(call("findmnt", "-no", "FSTYPE", "-T", "/run").strip() == "tmpfs")
    check(call("systemctl", "is-active", "ssh.service").strip() == "active")
    check(all(absent(pwd.getpwnam, n) for n in USERS) and all(absent(grp.getgrnam, n) for n in GROUPS), "dedicated account already exists")
    paths = DIRS + list(SOURCES) + ["/run/ociexit", "/run/oci-private", "/etc/systemd/system/ociexit.service.d"]
    for path in paths:
        check(not os.path.lexists(path), "exists: " + path)
        for d in Path(path).parents:
            if os.path.lexists(d):
                s = d.lstat()
                check(stat.S_ISDIR(s.st_mode) and s.st_uid == 0 and s.st_mode & 0o022 == 0, "unsafe parent: " + str(d))
    ids = [u for u in range(800, 900) if absent(pwd.getpwuid, u) and absent(grp.getgrgid, u)][:3]
    check(len(ids) == 3)
    (R / "absent.json").write_text(g["json"].dumps({"new": paths, "users": USERS, "groups": GROUPS, "newLib": not os.path.lexists(LIB)}))
    admin = effective("ubuntu")
    (R / "admin.sha256").write_text(hashlib.sha256(admin.encode()).hexdigest())
    config = Path("/etc/ssh/sshd_config").read_text()
    needle = "Include /etc/ssh/sshd_config.d/*.conf"
    check(config.count(needle) == 1)
    (R / "candidate").write_text(config.replace(needle, needle + "\nInclude " + str(R / "sshd.conf.in")))
    policy(R / "candidate", admin)
    call("/usr/sbin/visudo", "-c", "-f", str(R / "sudoers.in"))
    call("/usr/sbin/visudo", "-c")
    check(re.fullmatch(rb"ssh-ed25519 [A-Za-z0-9+/=]+ ocic-mac\n", (R/"public").read_bytes()))
    call("ssh-keygen", "-l", "-f", str(R/"public"))
    for name in ["ocic", "ociexit", "ocic-host", "ocic-ssh"]:
        (R / name).chmod(0o755)
    call("/bin/sh", "-n", str(R/"ocic-ssh"))
    compile((R/"ocic-host").read_bytes(), "ocic-host", "exec")
    verify = R / "verify"
    verify.mkdir()
    unit = verify / "ociexit.service"
    # /run is noexec on this Ubuntu image. Check the real candidate on the
    # destination filesystem, without publishing a command or changing mounts.
    with tempfile.TemporaryDirectory(prefix=".ocic-check-", dir="/usr/local") as scratch:
        candidate = Path(scratch) / "ociexit"
        candidate.write_bytes((R / "ociexit").read_bytes())
        candidate.chmod(0o755)
        unit.write_text((R/"ociexit.service").read_text().replace(LIB + "/ociexit", str(candidate)))
        call("systemd-analyze", "verify", "--man=no", str(unit))
    check(re.fullmatch("/run/ocic-prep-[a-f0-9]{16}", sys.argv[1]))
    stage = Path(sys.argv[1])
    check(stage.lstat().st_uid == 0 and stage.lstat().st_mode & 0o077 == 0 and not stage.is_symlink())
    (R / "egress.env").write_text(f"EXPECTED_IPV4=198.51.100.20\nBRIDGE_UID={ids[1]}\n")
    if TARGET == "example-primary":
        BINARY = runpy.run_path(str(R/"paired.py"))["prepare"](stage, g, DIRS, SOURCES)
    else:
        data = (stage/"cli.tgz").read_bytes()
        check(hashlib.sha256(data).hexdigest() == ARCHIVE, "archive hash")
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as f:
            m = f.getmember("package/claude")
            check(m.isfile() and m.size == 328459544)
            cli = f.extractfile(m).read()
            check(hashlib.sha256(cli).hexdigest() == BINARY, "binary hash")
            (R/"claude").write_bytes(cli)
    print("validated: package, dedicated host, first-install paths, sshd, sudoers and unit", flush=True)
    return admin, ids


mkdir = g["install_dir"]


def install(admin, ids):
    import pwd
    for name, gid in zip(GROUPS, ids):
        record("group", name, gid)
        call("groupadd", "-r", "-g", str(gid), name)
    for name, uid in zip(USERS, ids):
        home, shell, gid = (HOME, "/bin/sh", ids[0]) if name == "ocic" else ("/nonexistent", "/usr/sbin/nologin", ids[1])
        record("user", name, uid, gid, R.name, home, shell)
        call("useradd", "-r", "-M", "-N", "--no-log-init", "-u", str(uid), "-g", str(gid), "-c", R.name, "-s", shell, "-d", home, name)
        check(pwd.getpwnam(name).pw_uid == uid and set(os.getgrouplist(name, gid)) == {gid})
    if not os.path.lexists(LIB):
        mkdir(LIB)
    for d in DIRS:
        if d.startswith("/run/"):
            mkdir(d, 0o700, ids[0])
        else:
            mkdir(d, 0o700 if d.endswith("ocic-assets") or "/ocic-assets/signed-" in d else 0o755)
    key = ETC + "/authorized_keys"
    for path, (name, mode) in SOURCES.items():
        if path != key:
            g["install_file"](R/name, path, mode)
    record("drain", "ocic-session.scope", ids[0])
    g["install_file"](R/"public", key, 0o644)
    check(hashlib.sha256(Path(LIB + "/ocic-assets/claude").read_bytes()).hexdigest() == BINARY)
    policy(None, admin)
    call("/usr/sbin/visudo", "-c")
    call("systemd-analyze", "verify", "--man=no", UNIT)
    call("systemctl", "daemon-reload")
    if TARGET == "example-primary":
        runpy.run_path(str(R/"paired.py"))["locked"](g)
    call("systemctl", "reload", "ssh.service")
    check(call("systemctl", "show", "-p", "ActiveState", "--value", "ociexit.service").strip() == "inactive")


def main():
    admin, ids = inspect()
    g["arm"](360)
    try:
        with g["lock"]():
            g["active"]()
            if TARGET == "example-primary":
                (R/"pending").write_text(R.name)
                g["install_file"](R/"pending","/run/ocic-installing",0o600)
                marker = fingerprint("/run/ocic-installing")
            install(admin, ids)
        print("installed-pending", flush=True)
        check(select.select([sys.stdin], [], [], 300)[0] and sys.stdin.readline() == "commit\n", "connection closed or aborted")
        policy(None, admin)
        check(not os.path.exists("/run/ociexit/connect.sock"))
        if TARGET == "example-primary":
            with g["lock"]():
                g["active"]()
                check(fingerprint("/run/ocic-installing")==marker)
                runpy.run_path(str(R/"paired.py"))["locked"](g)
                g["mark"]("committed")
                g["finish_pending"]()
                check(not os.path.lexists("/run/ocic-installing"))
        else:
            g["commit"]()
        print("committed-locked", flush=True)
    except BaseException:
        (R / "abort").touch()
        for _ in range(100):
            if (R / "rolled-back").exists() or (R / "review").exists():
                break
            time.sleep(.25)
        print("rollback:", "ok" if (R / "rolled-back").exists() else "inspect", flush=True)
        raise
    finally:
        (R / "claude").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
