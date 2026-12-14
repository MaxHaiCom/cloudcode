"""Independent rollback for a first install. Every published path must be absent."""
import fcntl
import grp
import json
import os
import plistlib
from pathlib import Path
import pwd
import re
import stat
import subprocess as sp
import sys
import time

ROOT = Path(__file__).resolve().parent
LABEL = "ocic-revert-" + ROOT.name.split("-")[-1]
LOG = ROOT / "undo.jsonl"
SERVER = sys.platform == "linux"
SAFE = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C"}


def check(condition, msg="precondition failed"):
    if not condition:
        raise RuntimeError(msg)


def call(*a):
    return sp.check_output(a, env=SAFE, timeout=24, stdin=sp.DEVNULL, text=True)


def mark(name):
    (ROOT / name).touch(mode=0o600, exist_ok=False)


def fingerprint(p):
    s = os.lstat(p)
    return [s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_mtime_ns, s.st_size]


def record(*op):
    with LOG.open("a") as f:
        f.write(json.dumps(op) + "\n")
        f.flush()
        os.fsync(f.fileno())


def publish(src, dest, recover=False):
    # A hard link is atomic, no-replace and pins the inode before publication.
    record("file", str(dest), fingerprint(src), str(src) if recover else "")
    os.link(src, dest, follow_symlinks=False)
    if recover:
        os.unlink(src)


def lock():
    h = (ROOT / "lock").open("a")
    fcntl.flock(h, fcntl.LOCK_EX)
    return h


def swap_mac(a, b):
    import ctypes
    check(sys.platform == "darwin")
    # RENAME_SWAP on the same APFS volume. Neither entry disappears.
    check(ctypes.CDLL(None).renamex_np(os.fsencode(a), os.fsencode(b), 2) == 0)


def upgrade_mac(new, dest):
    old, candidate = fingerprint(dest), fingerprint(new)
    check(old[0] == candidate[0] and old[1] != candidate[1])
    record("swap", str(dest), str(new), old, candidate)
    swap_mac(new, dest)
    check(fingerprint(dest) == candidate and fingerprint(new) == old)


def install_dir(path, mode=0o755, uid=0):
    import ctypes
    # Reserve a transaction-private name, and pin the complete directory
    # before making it visible. Both names belong to root-controlled parents.
    tmp = Path(path).with_name("." + ROOT.name + "-" + os.urandom(10).hex())
    check(not os.path.lexists(tmp))
    record("staging", str(tmp), uid)
    os.mkdir(tmp, 0o700)
    os.chown(tmp, uid, uid)
    os.chmod(tmp, mode)
    record("dir", str(path), fingerprint(tmp)[:5])
    check(ctypes.CDLL(None).renameat2(-100, os.fsencode(tmp), -100, os.fsencode(path), 1) == 0)


def install_file(src, path, mode):
    import ctypes
    # An interrupted copy has no directory entry. The kernel discards it.
    fd = os.open(Path(path).parent, os.O_TMPFILE | os.O_WRONLY, 0o600)
    with os.fdopen(fd, "wb") as out:
        with open(src, "rb") as f:
            while block := f.read(1024 * 1024):
                out.write(block)
        out.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
        s = os.fstat(fd)
        record("file", str(path), [s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode, s.st_mtime_ns, s.st_size], "")
        check(ctypes.CDLL(None).linkat(fd, b"", -100, os.fsencode(path), 0x1000) == 0)


def drain(uid):
    account = pwd.getpwnam("ocic")
    check(account.pw_gecos == ROOT.name and account.pw_uid == uid)
    check(not os.path.lexists("/etc/oci-claude/authorized_keys"))
    group = Path("/sys/fs/cgroup/system.slice/ocic-session.scope")
    if not group.exists():
        return
    # Only a system-owned scope carrying this transaction's unshare command.
    args = b"/usr/local/libexec/ocic-host\x00--inside\x00/usr/local/libexec/ocic _"
    cmdlines = []
    for pid in (group/"cgroup.procs").read_text().split():
        try:
            proc = Path("/proc") / pid
            if proc.stat().st_uid == 0 and (proc/"exe").resolve() == Path("/usr/bin/unshare"):
                cmdlines.append((proc/"cmdline").read_bytes())
        except FileNotFoundError:
            pass
    if group.exists():
        check(any(args in line for line in cmdlines))
        call("systemctl", "stop", "ocic-session.scope")
        check(not group.exists())


def remote_decision():
    check(re.fullmatch("ocic-tx-[0-9a-f]{16}", ROOT.name))
    ssh = ["/usr/bin/ssh", "-T", "-oStrictHostKeyChecking=yes", "-oBatchMode=yes",
           "-oForwardAgent=no", "-oClearAllForwardings=yes", "-oControlPath=none",
           "-oUpdateHostKeys=no", "-oConnectTimeout=5", "cloudcode-primary"]
    cfg = call(*ssh[:-1], "-G", ssh[-1]).splitlines()
    check("hostname 192.0.2.20" in cfg and "user ubuntu" in cfg)
    cmd = ("sudo -n /bin/sh -c 'cd /run/" + ROOT.name + " || exit 1; "
           "for flag in committed rolled-back review; do if test -f \"$flag\"; then echo \"$flag\"; exit 0; fi; done; echo pending'")
    return call(*ssh, cmd).strip()


def reconcile(query=remote_decision):
    # Called only after the operator explicitly confirmed all real checks.
    for _ in range(3):
        try:
            decision = query()
            if decision == "committed":
                mark("committed")
                return True
            if decision == "rolled-back":
                return False
        except (OSError, RuntimeError, sp.SubprocessError):
            pass
        time.sleep(1)
    # No proof: restore local absence, keep the dedicated key in private
    # staging and flag the paired transaction for a fresh administrative check.
    mark("decision-unknown")
    return False


def stop_lease(name, invocation):
    check(SERVER and name == "ocic-order.service" and re.fullmatch("[0-9a-f]{32}",invocation))
    observed = call("systemctl","show",name,"--value","-p","InvocationID").strip()
    if not observed:
        return
    check(observed == invocation, "later lease preserved")
    call("systemctl","stop",name)
    for p in ("/run/ociexit/connect.sock","/run/oci-private/engine-client.json","/run/oci-approval"):
        check(not os.path.lexists(p))
    for unit in ("ociexit.service","ociengine.service"):
        check(call("systemctl","show",unit,"--value","-p","MainPID").strip()=="0")
        if call("systemctl","show",unit,"--value","-p","ActiveState").strip()=="failed":
            call("systemctl","reset-failed",unit)

def undo():
    failed = []
    reload_ssh = reload_units = False
    for kind, path, *fields in reversed([json.loads(line) for line in LOG.read_text().splitlines()]):
        try:
            if kind == "swap":
                backup, old, candidate = fields
                if fingerprint(path) == old and fingerprint(backup) == candidate:
                    continue
                check(fingerprint(path) == candidate and fingerprint(backup) == old)
                swap_mac(path, backup)
                check(fingerprint(path) == old and fingerprint(backup) == candidate)
            elif kind == "job":
                expected,label = fields
                check(not SERVER and re.fullmatch(r"com\.example\.ocic-primary\.stable(?:\.trial-[0-9a-f]{16})?",label))
                check(Path(path) == Path.home()/"Library/LaunchAgents"/(label+".plist"))
                if not os.path.lexists(path):
                    continue
                check(fingerprint(path)==expected)
                target = "gui/"+str(os.getuid())+"/"+label
                def loaded():
                    r=sp.run(["/bin/launchctl","print",target],stdin=sp.DEVNULL,
                             stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=10,text=True,env=SAFE)
                    check(r.returncode in (0,113))
                    if r.returncode==0:
                        check(("path = "+path) in [x.strip() for x in r.stdout.splitlines()])
                    return r.returncode==0
                if loaded():
                    call("/bin/launchctl","bootout",target)
                    for _ in range(40):
                        if not loaded():
                            break
                        time.sleep(.25)
                    else:
                        raise RuntimeError("job did not stop")
                check(fingerprint(path)==expected)
                os.unlink(path)
            elif kind == "lease":
                stop_lease(path,fields[0])
            elif kind == "file":
                if not os.path.lexists(path):
                    continue
                expected, recover = fields
                check(fingerprint(path) == expected)
                if recover and not os.path.lexists(recover):
                    os.link(path, recover, follow_symlinks=False)
                os.unlink(path)
                reload_ssh |= path in ("/etc/ssh/sshd_config.d/90-ocic.conf",
                                       "/etc/ssh/sshd_config.d/00-ocic-baseline.conf")
                reload_units |= path.startswith("/etc/systemd/system/")
            elif kind == "drain":
                drain(fields[0])
            elif kind == "staging":
                if os.path.lexists(path):
                    s = os.lstat(path)
                    check(Path(path).name.startswith("." + ROOT.name + "-") and
                          stat.S_ISDIR(s.st_mode) and s.st_uid in (0, fields[0]))
                    os.rmdir(path)
            elif kind == "dir":
                if not os.path.lexists(path):
                    continue
                if path == "/run/ocic-identity" and os.path.ismount(path):
                    check(call("findmnt", "-no", "SOURCE", "-M", path).strip() == "ocic-profile")
                    check(not os.listdir(path))
                    call("umount", path)
                check(fingerprint(path)[:5] == fields[0])
                os.rmdir(path)
            elif kind == "user":
                try:
                    account = pwd.getpwnam(path)
                except KeyError:
                    continue
                check([account.pw_uid, account.pw_gid, account.pw_gecos, account.pw_dir, account.pw_shell] == fields)
                check(not os.getgrouplist(path, account.pw_gid) or set(os.getgrouplist(path, account.pw_gid)) == {account.pw_gid})
                # PAM may keep the per-user systemd manager alive briefly.
                # Do not force-delete an active user or kill other sessions.
                for attempt in range(21):
                    try:
                        call("userdel", path)
                        break
                    except sp.CalledProcessError as e:
                        if e.returncode != 8 or attempt == 20:
                            raise
                        time.sleep(1)
                        check(pwd.getpwnam(path) == account)
            elif kind == "group":
                try:
                    group = grp.getgrnam(path)
                except KeyError:
                    continue
                check(group.gr_gid == fields[0] and not group.gr_mem)
                call("groupdel", path)
            else:
                raise RuntimeError("unknown record")
        except Exception:
            failed.append(path)
            if kind == "lease":
                # Do not take away the active supervisor's cleanup code.
                break
    if reload_ssh:
        call("/usr/sbin/sshd", "-t")
        call("systemctl", "reload", "ssh.service")
    if reload_units:
        call("systemctl", "daemon-reload")
    (ROOT / "preserved.json").write_text(json.dumps(failed))
    mark("review" if failed else "rolled-back")


def finish_pending():
    marker=Path("/run/ocic-installing")
    if SERVER and (ROOT/"pending").is_file() and marker.is_file():
        for kind,path,*fields in map(json.loads,LOG.read_text().splitlines()):
            if kind=="file" and path==str(marker) and fingerprint(marker)==fields[0] and marker.read_text()==ROOT.name:
                marker.unlink()
                return

def watch(pid, seconds):
    end = time.monotonic() + seconds
    mark("ready")
    while True:
        with lock():
            if (ROOT / "committed").exists():
                finish_pending()
                return
            try:
                os.kill(pid, 0)
                dead = False
            except ProcessLookupError:
                dead = True
            if dead or (ROOT / "abort").exists() or time.monotonic() > end:
                if not SERVER and (ROOT / "commit-sent").exists() and reconcile():
                    return
                mark("rolling-back")
                undo()
                return
            (ROOT / "alive").touch()
        time.sleep(0.25)


def active():
    check(not (ROOT / "rolling-back").exists() and not (ROOT / "abort").exists())
    check(abs(time.time() - (ROOT / "alive").stat().st_mtime) < 4, "rollback watcher stale")


def arm(seconds=360):
    check(ROOT.stat().st_uid == os.geteuid() and ROOT.stat().st_mode & 0o077 == 0)
    mark("undo.jsonl")
    cmd = ["/usr/bin/python3", "-IBS", str(ROOT / "guard.py"), "watch", str(os.getpid()), str(seconds)]
    if SERVER:
        call("systemd-run", "--quiet", "--collect", "--unit=" + LABEL, *cmd)
    else:
        job = ROOT / "guard.plist"
        job.write_bytes(plistlib.dumps({"Label": LABEL, "ProgramArguments": cmd,
                                        "RunAtLoad": True, "KeepAlive": False,
                                        "StandardErrorPath": str(ROOT / "guard-error")}))
        call("/bin/launchctl", "bootstrap", "gui/" + str(os.getuid()), str(job))
    for _ in range(100):
        if (ROOT / "alive").exists():
            active()
            return
        time.sleep(0.1)
    raise RuntimeError("watcher did not start")


def commit():
    with lock():
        active()
        mark("committed")


def trial(timeout):
    # A prior file stays intact, a newly published file must disappear.
    (ROOT / "baseline").write_text("before")
    (ROOT / "source").write_text("temporary")
    arm(3 if timeout else 60)
    with lock():
        active()
        publish(ROOT / "source", ROOT / "candidate")
        check((ROOT / "candidate").read_text() == "temporary")
        if SERVER:
            install_dir(ROOT / "unpublished")
            install_file(ROOT / "source", ROOT / "unpublished/file", 0o600)
        else:
            (ROOT / "replacement").write_text("after")
            upgrade_mac(ROOT / "replacement", ROOT / "baseline")
            check((ROOT / "baseline").read_text() == "after")
    if timeout:
        time.sleep(5)
    os._exit(27)


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "watch":
        watch(int(sys.argv[2]), int(sys.argv[3]))
        if not SERVER:
            # Terminal state is already on disk. Unload the ephemeral job.
            call("/bin/launchctl", "bootout", "gui/" + str(os.getuid()) + "/" + LABEL)
    elif sys.argv[1] in ("death", "timeout"):
        trial(sys.argv[1] == "timeout")
    else:
        sys.exit(1)
