"""Install an on-demand uplink, test the real lease, leave it closed. No Claude login."""
import gzip
import contextlib
import hashlib
import os
from pathlib import Path
import runpy
import select
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
a = runpy.run_path(str(HERE/"deploy.py"))
require = a["require"]

@contextlib.contextmanager
def transport():
    """One verified admin connection per transaction, no forwarded channels."""
    a["check_admin"]()
    saved=a["ADMIN"][:]
    with tempfile.TemporaryDirectory(dir="/tmp",prefix="ocic-admin-") as tmp:
        socket=str(Path(tmp)/"s")
        args=["/usr/bin/ssh","-F","/dev/null","-T","-S",socket,"-i",str(Path.home()/".ssh/cloudcode_admin"),
              "-o","IdentityAgent=none","-o","IdentitiesOnly=yes","-o","BatchMode=yes","-o","StrictHostKeyChecking=yes",
              "-o","UpdateHostKeys=no","-o","ForwardAgent=no","-o","ClearAllForwardings=yes","-o","ConnectTimeout=18",
              "-o","ServerAliveInterval=6","-o","ServerAliveCountMax=5"]
        host="ubuntu@192.0.2.10"
        master=sp.Popen(args+["-M","-N",host],stdin=sp.DEVNULL,stdout=sp.DEVNULL)
        try:
            for _ in range(270):
                if master.poll() is not None or Path(socket).is_socket():break
                time.sleep(.1)
            require(Path(socket).is_socket() and master.poll() is None,"Secondary admin connection unavailable")
            a["ADMIN"][:]=args+["-o","ControlMaster=no",host]
            yield
        finally:
            a["ADMIN"][:]=saved
            if master.poll() is None:
                master.terminate()
            master.wait(timeout=10)

def trial_death(tx, receipt, p):
    with sp.Popen([str(receipt/"ocic"),"egress"],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,
                  cwd=tx,bufsize=0) as client:
        for phrase in ("正在核验备节点","Anthropic TLS 已验证"):
            require(select.select([client.stdout],[],[],55)[0] and phrase in client.stdout.readline().decode(),"trial not live")
        p.stdin.write(b"trial-death\n");p.stdin.flush()
        require(p.wait(timeout=25)==27,"trial parent survived")
        out=client.communicate(timeout=32)[0].decode()
        require(client.returncode!=0 and "已中断" in out, "lease was not revoked")
    cmd="set -e; sudo -n test -f /run/"+tx.name+"/rolled-back; "
    for path in ("/run/oci-approval","/run/ociexit","/run/oci-private","/run/ocic-installing",
                 "/etc/systemd/system/ociengine.service","/usr/local/libexec/oci-order","/usr/local/libexec/oci-sing-box",
                 "/usr/local/libexec/ociengine","/etc/systemd/system/ociexit.service.d"):
        cmd+="sudo -n test ! -e "+path+"; "
    cmd+='test "$(systemctl show ociexit.service -p ActiveState --value)" = inactive; echo LIVE_INSTALL_DEATH_ROLLBACK_OK'
    a["output"](a["ADMIN"]+[cmd],tx,contains="LIVE_INSTALL_DEATH_ROLLBACK_OK")

def stage_status(tx,signal=""):
    require(signal in ("","accept","abort"),"bad signal")
    d="/run/"+tx.name
    cmd="sudo -n test -d "+d+" || exit 2; "
    if signal:
        cmd+="sudo -n touch "+d+"/"+signal+" || exit 2; "
    cmd+="for s in committed rolled-back review abort rolling-back verified; do if sudo -n test -f "+d+'/$s; then echo "$s";exit; fi;done;echo waiting'
    args=[x for x in a["ADMIN"]]
    # A multiplexing master may be gone, reconnect to the same pinned server.
    for _ in range(3):
        try:
            p=sp.run(args+[cmd],stdout=sp.PIPE,stdin=sp.DEVNULL,timeout=23)
            if p.returncode==0:return p.stdout.strip()
            if p.returncode!=255:break
        except sp.TimeoutExpired:pass
        time.sleep(1)
    raise RuntimeError("could not verify stage status")

def install(archive, exe, receipt, trial=False):
    require(receipt.is_dir() and receipt.resolve()==receipt and receipt.stat().st_uid==os.getuid()
            and not receipt.stat().st_mode & 0o077, "use a private receipt directory")
    digest = hashlib.sha256(exe.read_bytes()).hexdigest()
    data = {"guard.py":(HERE/"guard.py").read_bytes(), "server.py":(HERE/"engine-server.py").read_bytes(),
            "oci-order":(HERE.parent.parent/"cmd/ocic/order_host.py").read_bytes(),
            "verify.py":(HERE.parent/"host/lifecycle-linux.py").read_bytes(),
            "ociengine.service":(HERE.parent/"ociengine.service.in").read_bytes(),
            "10-ociengine.conf":(HERE.parent/"ociexit-engine.conf").read_bytes(),
            "engine.gz":gzip.compress(exe.read_bytes(),mtime=0), "linux.tgz":archive.read_bytes()}
    require(hashlib.sha256(data["linux.tgz"]).hexdigest()=="REBUILD_PIN_015","archive mismatch")
    # Optional root-only RAM cache. The remote also verifies both digests.
    cached=sp.check_output(a["ADMIN"]+["sudo -n test -f /run/ocic-cache-4b5430e10694.tgz && echo present || echo missing"],timeout=24)
    if cached.strip()==b"present":
        del data["linux.tgz"]
    require(sum(map(len,data.values()))+21000<32000000,"bundle exceeds transport limit")
    with tempfile.TemporaryDirectory() as tmp:
        for mode in ("death","timeout"):
            a["trial"](Path(tmp),"remote",mode)
    tx = a["make_root"](receipt)
    (tx/"engine.sha256").write_text(digest+"\n")
    print("RECEIPT",tx.name,flush=True)
    p=a["send"](tx,data,[digest] if trial else [digest,"--detach"])
    confirming=False
    try:
        if trial:
            require(select.select([p.stdout],[],[],155)[0] and p.stdout.readline()==b"INSTALLED_CLOSED_TESTED\n",
                    "installation verification failed")
            trial_death(tx,receipt,p)
            return
        require(p.stdout.readline()==b"STAGED\n" and p.wait(timeout=15)==0,"staging failed")
        time.sleep(8)
        stop=time.monotonic()+155
        while time.monotonic()<stop:
            status=stage_status(tx)
            if status!=b"waiting":break
            time.sleep(2)
        require(status==b"verified","isolated validation failed")
        a["output"]([str(receipt/"ocic"),"probe"],tx,contains="官方 CLI 已连接 Mac MCP")
        a["output"]([str(receipt/"ocic"),"egress"],tx,contains="出口持续检查通过")
        print("ENGINE_TESTED_PENDING",tx.name,flush=True)
        for _ in range(430):
            if (tx/"confirm").exists():break
            time.sleep(.4)
        require((tx/"confirm").read_text().strip()==tx.name, "unconfirmed")
        confirming=True
        state=stage_status(tx,"accept")
        for _ in range(10):
            if state!=b"verified":break
            time.sleep(.6)
            state=stage_status(tx)
        require(state==b"committed","missing receipt")
        (tx/"committed").touch()
        print("ENGINE_COMMITTED_CLOSED",flush=True)
    finally:
        p.stdin.close()
        p.wait(timeout=42)
        p.stdout.close()
        if not trial and not confirming:
            stage_status(tx,"abort")
if __name__=="__main__":
    trial=sys.argv[1:2]==["--trial-live-rollback"]
    if trial:sys.argv.pop(1)
    if sys.platform!="darwin" or len(sys.argv)!=4 or os.geteuid()==0:
        sys.exit("usage: install-engine.py ARCHIVE EXE PRIVATE_RECEIPT_DIR")
    os.umask(0o077)
    with transport():
        install(*(Path(p).resolve() for p in sys.argv[1:]),trial=trial)
