#!/usr/bin/python3 -IBS
"""Root-only, one transient service per Mac session. No credential on disk."""
import hashlib
import fcntl
import json
import re
import os
from pathlib import Path
import pwd
import select
import socket
import ssl
import stat
import struct
import subprocess as sp
import sys
import time

R=Path("/run/oci-approval")
PENDING=Path("/run/ocic-installing")
GATE=Path("/run/ociexit/connect.sock")
IDENTITY=Path("/run/oci-private/engine-client.json")
PINS={
    "/usr/local/libexec/ociexit":"REBUILD_PIN_004",
    "/etc/oci-claude/egress.env":"REBUILD_PIN_005",
    "/etc/systemd/system/ociexit.service":"REBUILD_PIN_006",
    "/etc/systemd/system/ociexit.service.d/10-ociengine.conf":"REBUILD_PIN_007",
    "/etc/systemd/system/ociengine.service":"REBUILD_PIN_008",
    "/usr/local/libexec/ociengine":"REBUILD_PIN_009",
    "/usr/local/libexec/oci-sing-box":"REBUILD_PIN_010"
}
def require(x):
    if not x:raise ValueError()
def control(*args):
    return sp.check_output(["/usr/bin/systemctl",*args],stdin=sp.DEVNULL,stderr=sp.DEVNULL,
                           timeout=14,text=True).strip()
def prop(unit,key):
    return control("show",unit,"--value","-p",key)
def inspect():
    require(os.geteuid()==0 and os.uname().nodename=="example-primary")
    require(os.environ.get("RUNTIME_DIRECTORY")==str(R) and R.stat().st_uid==0 and stat.S_IMODE(R.stat().st_mode)==0o700 and not any(R.iterdir()))
    require(len(Path("/proc/swaps").read_text().splitlines())==1)
    require(sp.check_output(["findmnt","-n","-o","FSTYPE","-T",str(R)],text=True).strip()=="tmpfs")
    for name,digest in PINS.items():
        p=Path(name);s=p.lstat()
        require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and s.st_mode&0o022==0 and hashlib.sha256(p.read_bytes()).hexdigest()==digest)
    for name in ("ociexit","ociengine"):
        require(prop(name,"ActiveState") in ("inactive","failed") and prop(name,"NeedDaemonReload")=="no")
        require(prop(name,"FragmentPath")=="/etc/systemd/system/"+name+".service")
        require(prop(name,"DropInPaths")==("/etc/systemd/system/ociexit.service.d/10-ociengine.conf" if name=="ociexit" else ""))
    require(not GATE.exists() and not IDENTITY.exists())

def bridge_tls():
    # Drop all root privileges before traversing the real UID-checked gateway.
    bridge=pwd.getpwnam("ocic-bridge")
    os.setgroups([]);os.setgid(bridge.pw_gid);os.setuid(bridge.pw_uid)
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(11);s.connect(str(GATE))
        s.sendall(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n")
        header=b""
        while not header.endswith(b"\r\n\r\n"):
            b=s.recv(1)
            require(b and len(header)<4096)
            header+=b
        require(header.startswith(b"HTTP/1.1 200 "))
        with ssl.create_default_context().wrap_socket(s,server_hostname="api.anthropic.com") as tls:
            require(tls.getpeercert())
            # Never send login data, an HTTP request, or account identifiers.
    return 0

def register():
    # Serialize registration with undo. No connection is opened until the
    # independent watcher knows this exact transient service invocation.
    invocation=os.environ.get("INVOCATION_ID","")
    require(re.fullmatch("[a-f0-9]{32}",invocation))
    require(prop("ocic-order","InvocationID")==invocation)
    if PENDING.exists():
        name=PENDING.read_text()
        require(re.fullmatch("ocic-tx-[a-f0-9]{16}",name))
        tx=Path("/run")/name
        with (tx/"lock").open("a") as lock:
            fcntl.flock(lock,fcntl.LOCK_EX)
            require(not any((tx/n).exists() for n in ("rolling-back","committed","abort")))
            require(PENDING.read_text()==name and abs(time.time()-(tx/"alive").stat().st_mtime)<4)
            with (tx/"undo.jsonl").open("a") as log:
                log.write(json.dumps(["lease","ocic-order.service",invocation])+"\n")
                log.flush();os.fsync(log.fileno())
    (R/"owner").write_text(invocation)

def release():
    if (R/"owner").exists():
        require((R/"owner").read_text()==os.environ["INVOCATION_ID"])
        control("stop","ociexit.service","ociengine.service")
        require(not GATE.exists() and not IDENTITY.exists())
        for unit in ("ociexit.service","ociengine.service"):
            require(prop(unit,"MainPID")=="0")
            if prop(unit,"ActiveState")=="failed":
                control("reset-failed",unit)
        (R/"owner").unlink()

def frame():
    end=time.monotonic()+12
    b=bytearray()
    while len(b)<8192:
        remaining=end-time.monotonic()
        require(remaining>0 and select.select([0],[],[],remaining)[0])
        piece=os.read(0,8192-len(b))
        require(piece)
        b.extend(piece)
        if b"\n" in b:
            require(b.count(b"\n")==1 and b.endswith(b"\n") and len(b)>1)
            return b
    raise ValueError()

def start():
    feed=R/"provider.sock"
    with socket.socket(socket.AF_UNIX) as listener:
        listener.bind(str(feed));listener.listen(1);listener.settimeout(10)
        print("ORDER_READY",flush=True)
        data=frame()
        (R/"uplink.env").write_text("UPLINK_PROTOCOL=fixed-socks5\nUPLINK_ALLOWED_IP=198.51.100.20\nUPLINK_ADDRESS=198.51.100.20:1080\nUPLINK_SERVER_NAME=\n")
        control("start","--no-block","ociexit.service")
        peer,_=listener.accept()
        with peer:
            peer.settimeout(3)
            _,uid,_=struct.unpack("3i",peer.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            require(uid==0)
            peer.sendall(data)
        data[:]=bytes(len(data))
    feed.unlink()
    deadline=time.monotonic()+31
    while not GATE.is_socket():
        require(time.monotonic()<deadline)
        require(prop("ociengine","ActiveState") in ("active","activating"))
        time.sleep(.15)
    identity=IDENTITY.stat().st_ino
    sock=GATE.stat().st_ino
    sp.run(["/usr/bin/python3","-IBS",__file__,"--bridge"],stdin=sp.DEVNULL,stdout=sp.DEVNULL,
           stderr=sp.DEVNULL,check=True,timeout=16)
    require(IDENTITY.stat().st_ino==identity and GATE.stat().st_ino==sock)
    print("ORDER_LIVE",flush=True)
    deadline=time.monotonic()+9
    while time.monotonic()<deadline:
        require(IDENTITY.stat().st_ino==identity and GATE.stat().st_ino==sock)
        if select.select([0],[],[],.35)[0]:
            msg=os.read(0,1)
            if msg==b"q":return
            require(msg==b".")
            deadline=time.monotonic()+9
            print("ALIVE",flush=True)
    raise ValueError()

def main():
    os.umask(0o077)
    if sys.argv[1:]==["--bridge"]:return bridge_tls()
    if sys.argv[1:]==["--stop"]:
        release()
        return 0
    require(not sys.argv[1:])
    inspect()
    register()
    try:
        start()
    finally:
        release()
    require(not GATE.exists() and not IDENTITY.exists())
    print("ORDER_CLOSED",flush=True)
    return 0

if __name__=="__main__":
    try:
        sys.exit(main())
    except Exception:
        print("ORDER_FAILED",flush=True)
        sys.exit(1)
