"""Install root-owned binaries. Verify the ephemeral lease independently before commit."""
import gzip
import hashlib
import json
import os
import re
from pathlib import Path
import runpy
import select
import stat
import subprocess as sp
import sys
import tarfile
import tempfile
import time

R = Path(__file__).resolve().parent
g = runpy.run_path(str(R/"guard.py"))
check, call = g["check"], g["call"]
LIB = Path("/usr/local/libexec")
UNITS = Path("/etc/systemd/system")
GATE = UNITS/"ociexit.service"
DROP = UNITS/"ociexit.service.d"
PENDING = Path("/run/ocic-installing")
SOURCES = {"oci-sing-box": (LIB/"oci-sing-box", 0o755),
           "oci-order": (LIB/"oci-order", 0o700),
           "ociengine": (LIB/"ociengine", 0o755),
           "ociengine.service": (UNITS/"ociengine.service", 0o644),
           "10-ociengine.conf": (DROP/"10-ociengine.conf", 0o644)}
ARCHIVE = "REBUILD_PIN_015"
CORE = "REBUILD_PIN_010"
BASE = "REBUILD_PIN_006"
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def prop(name, key):
    return call("systemctl","show",name+".service","--value","-p",key).strip()

def locked():
    check(sha(GATE)==BASE and not GATE.is_symlink())
    check(all(not os.path.lexists(p) for p in ("/etc/oci-claude/uplink.env","/run/oci-approval",
              "/run/oci-private","/run/ociexit")))
    check(prop("ociexit","ActiveState")=="inactive" and prop("ssh","ActiveState")=="active")
    check(call("findmnt","-no","FSTYPE","-T","/run").strip()=="tmpfs")
    check(len(Path("/proc/swaps").read_text().splitlines())==1)

def intact():
    locked()
    for src,(dest,mode) in SOURCES.items():
        st=dest.lstat()
        check(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==0 and stat.S_IMODE(st.st_mode)==mode)
        check(sha(dest)==sha(R/src))
    check(prop("ociengine","ActiveState")=="inactive" and prop("ociengine","UnitFileState")=="static")
    check(prop("ociengine","DropInPaths")=="" and prop("ociengine","StopWhenUnneeded")=="yes")
    check(prop("ociexit","DropInPaths")==str(DROP/"10-ociengine.conf"))
    for field in ("BindsTo","After"):
        check("ociengine.service" in prop("ociexit",field).split())

def prepare():
    check(os.geteuid()==0 and os.uname().machine=="aarch64" and os.uname().nodename=="example-secondary")
    locked()
    check(prop("ociexit","DropInPaths")=="" and prop("ociengine","LoadState")=="not-found")
    paths = [DROP,PENDING]+[p for p,_ in SOURCES.values()]
    for p in paths:
        check(not os.path.lexists(p))
        for d in p.parents:
            if d==DROP: continue
            s=d.lstat()
            check(stat.S_ISDIR(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    binary=R/"linux.tgz"
    if not binary.exists():
        binary=Path("/run/ocic-cache-4b5430e10694.tgz")
    st=binary.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode&0o077==0 and sha(binary)==ARCHIVE)
    with tarfile.open(binary,mode="r:gz") as a:
        (R/"oci-sing-box").write_bytes(a.extractfile("sing-box-1.14.9-linux-arm64/sing-box").read())
    check(sha(R/"oci-sing-box")==CORE)
    (R/"ociengine").write_bytes(gzip.decompress((R/"engine.gz").read_bytes()))
    check(sha(R/"ociengine")==sys.argv[1])
    (R/"preimage.json").write_text(json.dumps(dict(absent=list(map(str,paths)),base=BASE,
         restore="Only remove owned inodes and matching hashes. Do not touch the base gateway. Reload systemd.")))
    # /run is noexec. Verify the candidate root with the actual supervisor
    # executable staged in a private, non-writable directory.
    with tempfile.TemporaryDirectory(dir="/var/lib",prefix="oci-validate-") as tmp:
        d=Path(tmp)
        (d/"ociengine").write_bytes((R/"ociengine").read_bytes())
        (d/"ociengine").chmod(0o755)
        (d/"ociengine.service").write_text((R/"ociengine.service").read_text().replace(str(LIB/"ociengine"),str(d/"ociengine")))
        (d/"ociexit.service").write_bytes(GATE.read_bytes())
        (d/DROP.name).mkdir()
        (d/DROP.name/"10-ociengine.conf").write_bytes((R/"10-ociengine.conf").read_bytes())
        call("systemd-analyze","verify","--man=no",str(d/"ociengine.service"),str(d/"ociexit.service"))

def main():
    prepare()
    g["arm"](420)
    try:
        with g["lock"]():
            g["active"]()
            locked()
            (R/"pending").write_text(R.name)
            g["install_file"](R/"pending",PENDING,0o600)
            marker=g["fingerprint"](PENDING)
            g["install_dir"](DROP)
            for src,(dest,mode) in SOURCES.items():
                g["install_file"](R/src,dest,mode)
            call("systemd-analyze","verify","--man=no",str(GATE),str(UNITS/"ociengine.service"))
            call("systemctl","daemon-reload")
        intact()
        result=sp.check_output(["/usr/bin/unshare","--net","--","/usr/bin/python3","-IBS",
            str(R/"verify.py"),"--installed",sys.argv[1]],stdin=sp.DEVNULL,timeout=75,env=g["SAFE"],text=True)
        for proof in ["SERVICE_DIRECT_BLOCK_OK","SERVICE_SIGKILL_OK","SERVICE_SESSION_END_OK","LIFECYCLE_TMPFS_CLEAN"]:
            check(proof in result)
        intact()
        print("INSTALLED_CLOSED_TESTED",flush=True)
        if sys.argv[2:]==["--staged"]:
            g["mark"]("verified")
            for _ in range(1340):
                if (R/"abort").exists() or (R/"accept").exists():break
                time.sleep(.22)
            check((R/"accept").exists() and not (R/"abort").exists())
            action="commit\n"
        else:
            check(select.select([sys.stdin],[],[],290)[0])
            action=sys.stdin.readline()
        if action=="trial-death\n":
            check((R/"undo.jsonl").read_text().splitlines()[-1].startswith('["lease",'))
            check(Path("/run/ociexit/connect.sock").is_socket())
            for item in ("oci-sing-box","ociengine","linux.tgz","engine.gz"):
                (R/item).unlink(missing_ok=True)
            os._exit(27)
        check(action=="commit\n")
        intact()
        with g["lock"]():
            g["active"]()
            check(g["fingerprint"](PENDING)==marker and PENDING.read_text()==R.name)
            check(not Path("/run/oci-approval").exists())
            g["mark"]("committed")
            g["finish_pending"]()
            check(not PENDING.exists())
        print("COMMITTED_CLOSED",flush=True)
    except BaseException:
        (R/"abort").touch()
        for _ in range(90):
            if (R/"rolled-back").exists() or (R/"review").exists():break
            time.sleep(.25)
        print("REVERTED" if (R/"rolled-back").exists() else "INSPECT",flush=True)
        raise

if __name__=="__main__":
    if sys.argv[2:]==["--detach"]:
        # No credentials or project content in the staged package. The supervisor
        # and its rollback process run independently of any admin SSH socket.
        check(re.fullmatch("ocic-tx-[0-9a-f]{16}",R.name))
        call("systemd-run","--collect","--quiet","--unit=ocic-stage-"+R.name[-16:],
             "-p","RuntimeMaxSec=450","/usr/bin/python3","-IBS",str(R/"server.py"),sys.argv[1],"--staged")
        print("STAGED",flush=True)
        sys.exit(0)
    try:
        main()
    finally:
        for name in ["oci-sing-box","ociengine","linux.tgz","engine.gz"]:
            (R/name).unlink(missing_ok=True)
