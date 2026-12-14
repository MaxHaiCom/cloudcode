#!/usr/bin/python3 -IBS
"""One disposable preview. No mounted login profile, egress proxy, or project disk."""
from pathlib import Path
import hashlib, os, sys, subprocess as sp, pwd, grp
root=Path("/opt/ocic-browser-013/os")

def main():
    if os.uname().nodename!="example-primary" or os.getuid()!=0: return 1
    for lookup in (pwd.getpwuid,grp.getgrgid):
        try:lookup(830)
        except KeyError:continue
        return 1
    worker=root/"opt/worker.js"
    if worker.resolve()!=worker or worker.stat().st_uid!=0 or worker.stat().st_mode&0o022:return 1
    if hashlib.sha256(worker.read_bytes()).hexdigest()!="WORKER_PIN":return 1
    data=sys.stdin.buffer.read(524289)
    if not 1<=len(data)<=524288:return 1
    cmd=["/usr/bin/systemd-run","--quiet","--wait","--pipe","--collect","--unit=ocic-preview-primary"]
    for p in ["RootDirectory="+str(root),"MountAPIVFS=yes","PrivateNetwork=yes","PrivateDevices=yes",
              "PrivateTmp=yes","ProtectHome=yes","ProtectSystem=strict","ProtectProc=invisible",
              "ProtectKernelTunables=yes","ProtectKernelModules=yes","ProtectControlGroups=yes",
              "TemporaryFileSystem=/tmp:rw,nosuid,nodev,size=256M,mode=1777","MemoryMax=1G","CPUQuota=150%",
              "MemorySwapMax=0","TasksMax=180","RuntimeMaxSec=27","TimeoutStopSec=3","KillMode=control-group",
              "LimitCORE=0","UMask=0077","CapabilityBoundingSet=CAP_SETUID CAP_SETGID CAP_SYS_ADMIN CAP_SYS_CHROOT CAP_SYS_RESOURCE CAP_DAC_OVERRIDE"]:
        cmd+=["-p",p]
    return sp.run(cmd+["/usr/bin/unshare","--pid","--fork","--mount-proc","/usr/bin/setpriv","--reuid=830","--regid=830",
                  "--clear-groups","/usr/bin/env","-i","PATH=/usr/bin:/bin","HOME=/tmp","LANG=C.UTF-8",
                  "/usr/bin/node","/opt/worker.js"],input=data,timeout=35).returncode

if __name__=="__main__":
    try:sys.exit(main())
    except Exception:sys.exit(1)
