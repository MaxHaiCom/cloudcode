#!/usr/bin/python3 -IBS
"""Fixed Primary entry point. The caller authenticates the hash before use."""
import fcntl, grp, hashlib, os, pwd, stat, subprocess as sp, sys, time
from pathlib import Path

ROOT=Path("/opt/ocic-browser-013")
GATE=Path("/run/ociwebgate")
DESK="ocic-web-desktop"
EXIT="ocic-web-gate"
EXPECTED="198.51.100.20"

def check(ok):
    if not ok:raise ValueError("closed")

def active(name):
    return sp.run(["/usr/bin/systemctl","is-active","--quiet",name],stdin=sp.DEVNULL).returncode==0

def launch(name, props, args, pipe=False):
    cmd=["/usr/bin/systemd-run","--quiet","--collect","--unit="+name]
    if pipe:cmd+=["--pipe","--wait"]
    common=["PrivateDevices=yes","PrivateTmp=yes","ProtectSystem=strict","ProtectProc=invisible",
            "ProtectControlGroups=yes","ProtectKernelTunables=yes","ProtectKernelModules=yes",
            "RuntimeMaxSec=3600","TimeoutStopSec=9s","LimitCORE=0","MemorySwapMax=0",
            "UMask=0077","Restart=no","After=ociexit.service","Requisite=ociexit.service",
            "PartOf=ociexit.service","KillMode=control-group"]
    for prop in common+props:cmd+=["-p",prop]
    sp.run(cmd+args,check=True,stdin=None if pipe else sp.DEVNULL)

def backup():
    # Only cold bookmarks, kept on the same server. No login storage or profile archive.
    import shutil
    src=ROOT/"profile/data/Default/Bookmarks"
    if not src.exists():
        print("WEB_EMPTY");return
    check(src.resolve()==src)
    st=src.lstat()
    check(stat.S_ISREG(st.st_mode) and st.st_uid==828 and st.st_nlink==1 and st.st_size<=8388608)
    import tempfile
    with tempfile.NamedTemporaryFile(dir=ROOT,prefix=".bookmarks-",delete=False) as w:
        temp=Path(w.name)
        try:
            with open(src,"rb") as r:shutil.copyfileobj(r,w)
            w.flush();os.fsync(w.fileno())
            os.replace(temp,ROOT/"bookmarks.bak")
        finally:temp.unlink(missing_ok=True)
    print("WEB_BACKUP")

def main(mode):
    os.umask(0o077)
    check(os.getuid()==0 and os.uname().nodename=="example-primary" and os.uname().machine=="aarch64")
    check(mode in ("check","view","login","status","backup"))
    if mode=="status":
        print("WEB_ACTIVE" if active(DESK) or active(EXIT) else "WEB_IDLE")
        return
    fd=os.open(ROOT/"lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    fcntl.flock(fd,fcntl.LOCK_NB|fcntl.LOCK_EX)
    check(not active(DESK) and not active(EXIT))
    for uid in (828,829):
        for f in (pwd.getpwuid,grp.getgrgid):
            try:f(uid)
            except KeyError:continue
            raise ValueError()
    for p in (ROOT,ROOT/"os",ROOT/"control.py",ROOT/"webgate",ROOT/"os/opt/desktop.py"):
        check(p.resolve()==p and p.stat().st_uid==0 and not p.stat().st_mode&0o022)
    for name, sha in PINS.items():
        check(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==sha)
    profile=ROOT/"profile"
    st=profile.lstat()
    check(stat.S_ISDIR(st.st_mode) and st.st_uid==828 and st.st_gid==828 and stat.S_IMODE(st.st_mode)==0o700)
    if mode=="backup":
        backup();return
    check(active("ociexit") and active("ociengine"))
    if GATE.exists():
        for unit in (DESK,EXIT):
            state=sp.check_output(["systemctl","show",unit,"-p","ActiveState","--value"],text=True).strip()
            check(state in ("inactive","failed"))
        gs=GATE.lstat()
        check(stat.S_ISDIR(gs.st_mode))
        if gs.st_uid==0:
            check(gs.st_gid==0 and stat.S_IMODE(gs.st_mode) in (0o700,0o750) and not any(GATE.iterdir()))
        else:check(gs.st_uid==829 and gs.st_gid==828 and stat.S_IMODE(gs.st_mode)==0o750)
        stale=GATE/"connect.sock"
        if stale.exists():
            ss=stale.lstat()
            check(stat.S_ISSOCK(ss.st_mode) and ss.st_uid==829)
            stale.unlink()
        GATE.rmdir()
    check(not Path("/run/ocic-installing").exists())
    GATE.mkdir(mode=0o750);os.chmod(GATE,0o750);os.chown(GATE,829,828)
    try:
        launch(EXIT,["MemoryMax=128M","TasksMax=96","NoNewPrivileges=yes","ProtectHome=yes",
             "RestrictNamespaces=yes","RestrictAddressFamilies=AF_UNIX AF_INET",
             "CapabilityBoundingSet=CAP_SETUID CAP_SETGID","ReadWritePaths="+str(GATE),
             "IPAddressDeny=any","IPAddressAllow=127.0.0.1/32",
             "StandardInput=file:/run/oci-private/engine-client.json"],
             ["/usr/bin/setpriv","--reuid=829","--regid=828","--clear-groups",str(ROOT/"webgate"),
              "serve","--proxy","127.0.0.1:28443","--expected",EXPECTED,"--bridge-uid","828"])
        until=time.monotonic()+25
        while not (GATE/"connect.sock").is_socket():
            check(time.monotonic()<until and active(EXIT));time.sleep(.12)
        props=["MemoryMax=2G","TasksMax=300","CPUQuota=200%","PrivateNetwork=yes",
               "RootDirectory="+str(ROOT/"os"),"MountAPIVFS=yes","BindReadOnlyPaths="+str(GATE),
               "BindsTo="+EXIT+".service","After="+EXIT+".service","TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=640M,mode=1777",
               "CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SYS_RESOURCE CAP_DAC_OVERRIDE"]
        if mode in ("view","login"):props+=["BindPaths="+str(profile)+":/home/browser"]
        launch(DESK,props,["/usr/bin/unshare","--pid","--fork","--mount-proc","/usr/bin/setpriv","--reuid=828",
               "--regid=828","--clear-groups","/usr/bin/python3","-IBS","/opt/desktop.py",mode,EXPECTED],True)
    finally:
        sp.run(["/usr/bin/systemctl","stop",DESK+".service",EXIT+".service"],stdin=sp.DEVNULL,stderr=sp.DEVNULL,timeout=25)
        (GATE/"connect.sock").unlink(missing_ok=True)
        GATE.rmdir()

# Filled by the build step. The control digest is embedded in the Mac executable.
PINS=None
if __name__=="__main__":
    try:main(*sys.argv[1:])
    except Exception:
        print("WEB_STOPPED",file=sys.stderr)
        sys.exit(1)
