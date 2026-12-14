"""First install using launchd and systemd. No secret or token in the bundle."""
import concurrent.futures
import hashlib
import io
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import subprocess as sp
import sys
import tarfile
import tempfile
import time

HERE = Path(__file__).resolve().parent
ADMIN = ["/usr/bin/ssh", "-T", "-o", "StrictHostKeyChecking=yes", "-o", "ForwardAgent=no",
         "-o", "ClearAllForwardings=yes", "-o", "UpdateHostKeys=no", "-o", "BatchMode=yes",
         "-o", "ConnectTimeout=12", "-o", "ServerAliveInterval=8", "-o", "ServerAliveCountMax=2",
         "-o", "ControlMaster=no", "-o", "ControlPath=none", "cloudcode-primary"]
PREPARE = r'''
import os,sys,hashlib,tarfile,io,re
from pathlib import Path
os.umask(0o077)
b=sys.stdin.buffer.read(int(sys.argv[2]))
if len(b)>32000000 or hashlib.sha256(b).hexdigest()!=sys.argv[1]:
    sys.exit("bundle digest mismatch")
root=Path(sys.argv[3])
if not re.fullmatch("/run/ocic-tx-[a-f0-9]{16}",str(root)):
    sys.exit(1)
root.mkdir(mode=0o700)
with tarfile.open(fileobj=io.BytesIO(b),mode="r:") as tf:
    for m in tf:
        if not m.isfile() or not re.fullmatch("[a-zA-Z0-9.][a-zA-Z0-9.-]*",m.name) or m.name in (".",".."):
            sys.exit(1)
        with (root/m.name).open("xb") as f:
            f.write(tf.extractfile(m).read())
os.execv("/usr/bin/python3",["python3","-IBS",str(root/"server.py")]+sys.argv[4:])
'''
REMOTE_TRIAL = r'''
import subprocess,sys,time,os
from pathlib import Path
root=Path(__file__).resolve().parent
p=subprocess.run(["/usr/bin/python3","-IBS",str(root/"guard.py"),sys.argv[1]])
for _ in range(60):
    if (root/"rolled-back").exists():
        break
    time.sleep(.2)
if p.returncode!=27 or not (root/"rolled-back").exists() or (root/"candidate").exists() or (root/"unpublished").exists() or (root/"baseline").read_text()!="before":
    sys.exit("independent rollback test failed")
print("rollback verified:",sys.platform,sys.argv[1],flush=True)
'''


def require(b, msg):
    if not b:
        raise RuntimeError(msg)


def send(root, data, args):
    stream = io.BytesIO()
    with tarfile.open(mode="w", fileobj=stream) as tf:
        for name, buf in data.items():
            m = tarfile.TarInfo(name)
            m.size = len(buf)
            tf.addfile(m, io.BytesIO(buf))
    b = stream.getvalue()
    cmd = ["sudo", "-n", "/usr/bin/python3", "-IBS", "-c", PREPARE, hashlib.sha256(b).hexdigest(),
           str(len(b)), "/run/" + root.name] + args
    p = sp.Popen(ADMIN + [shlex.join(cmd)], stdin=sp.PIPE, stdout=sp.PIPE)
    p.stdin.write(b)
    p.stdin.flush()
    return p


def make_root(base):
    root = base / ("ocic-tx-" + os.urandom(8).hex())
    root.mkdir(mode=0o700)
    shutil.copyfile(HERE / "guard.py", root / "guard.py")
    return root


def trial(base, where, how):
    root = make_root(base)
    if where == "mac":
        (root / "server.py").write_text(REMOTE_TRIAL)
        sp.run(["/usr/bin/python3", "-IBS", str(root / "server.py"), how], check=True, timeout=36)
    else:
        with send(root, {"guard.py": (root / "guard.py").read_bytes(),
                         "server.py": REMOTE_TRIAL.encode()}, [how]) as p:
            out = p.communicate(timeout=60)[0]
            require(p.returncode == 0 and b"rollback verified: linux" in out, "server rollback trial failed")
            print(out.decode().strip(), flush=True)


def check_admin():
    actual = sp.check_output(ADMIN[:-1] + ["-G", ADMIN[-1]], text=True).splitlines()
    require("hostname 192.0.2.20" in actual and "user ubuntu" in actual, "wrong Secondary admin host")


def test_rollback(base):
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(trial, base, machine, how) for machine in ("mac", "remote") for how in ("death", "timeout")]
        for job in jobs:
            job.result()
    (base / "rollback-ok").write_text(hashlib.sha256((HERE / "guard.py").read_bytes()).hexdigest())



def output(cmd, cwd, rc=0, contains=None):
    r = sp.run(cmd, cwd=cwd, stdin=sp.DEVNULL, stdout=sp.PIPE, stderr=sp.STDOUT, text=True, timeout=60)
    print(r.stdout.strip(), flush=True)
    require(r.returncode == rc and (not contains or contains in r.stdout), "acceptance failed, rc=" + str(r.returncode))
    return r.stdout


def accept(binary, key, root):
    require(shutil.which("ocic-primary") and os.path.samefile(shutil.which("ocic-primary"), binary), "ocic not on PATH")
    for option in ["--version", "doctor", "demo", "probe"]:
        output([str(binary), option], root, contains="官方 CLI 已连接 Mac MCP" if option == "probe" else None)
    ssh = ["/usr/bin/ssh", "-tt", "-F", "/dev/null", "-i", str(key), "-o", "BatchMode=yes",
           "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no",
           "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ExitOnForwardFailure=yes",
           "-o", "ConnectTimeout=12", "-l", "ocic"]
    host = "192.0.2.20"
    output(ssh + [host, "/bin/true"], root, 126)
    output(ssh + ["-R", "127.0.0.1:0:127.0.0.1:1", host, "/bin/true"], root, 255, "remote port forwarding failed")
    sock = "/run/oci-claude/" + os.urandom(16).hex() + ".sock"
    output(ssh + ["-R", sock + ":/dev/null", host, "/usr/local/libexec/ocic", "_guest", sock],
           root, 1, "受控出口或目标证书不可用，未启动 Claude")
    output(ADMIN + ["""set -eu
test "$(id -un)" = ubuntu
sudo -n /usr/sbin/sshd -t
sudo -n systemctl is-active ssh.service ssh.socket fail2ban.service
test "$(sudo -n systemctl show -p ActiveState --value ociexit.service)" = inactive
sudo -n test ! -e /run/ociexit/connect.sock
sudo -n test -z "$(sudo -n find /run/oci-claude /run/ocic-identity -mindepth 1 -print -quit)"
sudo -n findmnt -n -o SOURCE,FSTYPE,SIZE,OPTIONS -M /run/ocic-identity
test -z "$(command -v claude || :)"
echo ADMIN_AND_LOCK_OK"""], root, contains="ADMIN_AND_LOCK_OK")


def apply(base):
    require((base / "rollback-ok").read_text() == hashlib.sha256((HERE / "guard.py").read_bytes()).hexdigest(), "run rollback trials first")
    root = make_root(base)
    print("transaction", root.name, flush=True)
    g = runpy.run_path(str(root / "guard.py"))
    home = Path.home()
    key = home / ".ssh/cloudcode-primary"
    binary = home / ".local/bin/ocic-primary"
    pairs = [(base/"id", key), (base/"id.pub", key.with_suffix(".pub")), (base/"mac-ocic", binary)]
    for src, dest in pairs:
        require(not os.path.lexists(dest) and not src.is_symlink() and src.is_file(), "not a first install")
        s = dest.parent.lstat()
        require(s.st_uid == os.getuid() and s.st_mode & 0o022 == 0 and not dest.parent.is_symlink()
                and s.st_dev == src.stat().st_dev, "cannot safely publish to destination")
    (root / "absent").write_text("".join(str(d) + "\n" for _, d in pairs))
    bundle = {name: (HERE.parent / "host" / name).read_bytes() for name in
              ("ocic-host", "ocic-ssh", "sshd.conf.in", "tmpfiles.conf.in", "sudoers.in")}
    bundle.update({name: (base / name).read_bytes() for name in ("ocic", "ociexit")})
    bundle.update({"server.py": (HERE/"server.py").read_bytes(), "guard.py": (root/"guard.py").read_bytes(),
                   "public": (base/"id.pub").read_bytes(), "ociexit.service": (HERE.parent/"ociexit.service.in").read_bytes()})
    if ADMIN[-1] == "cloudcode-primary":
        for name in ("ociengine", "oci-order", "release.gpg", "manifest.json", "manifest.sig", "trust.py"):
            bundle[name] = (base/name).read_bytes()
        bundle["paired.py"] = (HERE/"paired.py").read_bytes()
        bundle["ociengine.service"] = (HERE.parent/"ociengine.service.in").read_bytes()
        bundle["10-ociengine.conf"] = (HERE.parent/"ociexit-engine.conf").read_bytes()
        require(hashlib.sha256((base/"mac-ocic").read_bytes()).hexdigest() ==
                (base/"verified-client").read_text().strip(), "untested candidate")
    p = send(root, bundle, [(base / "rootstage").read_text().strip()])
    try:
        for line in p.stdout:
            print(line.decode().strip(), flush=True)
            if line == b"installed-pending\n":
                break
        else:
            raise RuntimeError("no server installation acknowledgement")
        g["arm"](330)
        with g["lock"]():
            g["active"]()
            for src, dest in pairs:
                g["publish"](src, dest, True)
        accept(binary, key, root)
        if ADMIN[-1] == "cloudcode-primary":
            output([str(binary), "privacy"],root,contains="主节点隐私预检通过")
            output([str(binary), "status"],root,contains="主节点 Claude Code")
            output([str(HERE.parent/"security-check")],root,contains="主节点只读巡检完成")
        print("REAL_CHECKS_OK awaiting explicit local commit", flush=True)
        for _ in range(300):
            if (root/"confirm").is_file():
                break
            time.sleep(0.5)
        require((root/"confirm").read_text().strip() == root.name, "not confirmed")
        with g["lock"]():
            g["active"]()
            g["mark"]("commit-sent")
        p.stdin.write(b"commit\n")
        p.stdin.flush()
        require(p.stdout.readline() == b"committed-locked\n", "server commit not confirmed")
        g["commit"]()
        print("COMMITTED_LOCKED", flush=True)
    finally:
        if (root/"ready").exists() and not (root/"committed").exists():
            (root / "abort").touch()
        if p.poll() is None:
            p.stdin.close()
        print(p.stdout.read().decode().strip(), flush=True)
        p.wait(timeout=60)


if __name__ == "__main__":
    os.umask(0o077)
    check_admin()
    base = Path(sys.argv[2]).resolve()
    require(base.stat().st_uid == os.getuid() and base.stat().st_mode & 0o077 == 0, "private staging dir required")
    if sys.argv[1] == "trial":
        test_rollback(base)
    elif sys.argv[1] == "install":
        apply(base)
    else:
        sys.exit(2)
