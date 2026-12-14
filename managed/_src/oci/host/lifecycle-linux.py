"""One-shot test body, started only inside a fresh network namespace."""
import base64,hashlib,io,json,os,secrets,socket,ssl,subprocess,sys,tarfile,tempfile,threading,time
from pathlib import Path

ARCHIVE="REBUILD_PIN_015"
CORE="REBUILD_PIN_010"
def run(*args):
    return subprocess.check_output(args,stdin=subprocess.DEVNULL,text=True,timeout=18).strip()

def prop(unit,field):
    return run("systemctl","show","-p",field,"--value",unit+".service")

def eventually(check,seconds=6):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if check():
            return
        time.sleep(.08)
    raise RuntimeError("timed out waiting for isolated unit")

def accept(proxy,context,auth,connected,dropped):
    while True:
        try:
            peer,_=proxy.accept()
        except OSError:
            return
        try:
            peer.settimeout(12)
            with context.wrap_socket(peer,server_side=True) as s:
                b=b""
                while not b.endswith(b"\r\n\r\n"):
                    data=s.recv(1)
                    if not data or len(b)>8192:break
                    b+=data
                if not b.startswith(b"CONNECT "):continue
                if auth not in b:
                    s.sendall(b'HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="test"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
                    continue
                s.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                if s.recv(4)==b"ping":
                    s.sendall(b"pong")
                    connected.set()
                    if not s.recv(1):dropped.set()
        except (ssl.SSLError,ConnectionError):
            if connected.is_set():dropped.set()

CLIENT=r"""
import json,socket,ssl,base64,sys,time
a=json.load(sys.stdin)
ctx=ssl.create_default_context(cadata=a["Certificate"])
s=ctx.wrap_socket(socket.create_connection(("127.0.0.1",28443),5),server_hostname=a["ServerName"])
auth=base64.b64encode((a["Username"]+":"+a["Password"]).encode())
s.sendall(b"CONNECT 1.1.1.1:8443 HTTP/1.1\r\nHost: 1.1.1.1:8443\r\nProxy-Authorization: Basic "+auth+b"\r\n\r\n")
b=b""
while not b.endswith(b"\r\n\r\n"):
    piece=s.recv(1)
    if not piece or len(b)>4096:sys.exit(2)
    b+=piece
assert b" 200 " in b
s.sendall(b"ping")
assert s.recv(4)==b"pong"
sock=socket.socket(socket.AF_UNIX)
sock.bind(sys.argv[1])
sock.listen(1)
time.sleep(28)
"""

def socks_fixture(proxy,user,password,connected,dropped):
    def take(s,n):
        data=s.recv(n,socket.MSG_WAITALL)
        if len(data)!=n:raise ConnectionError
        return data
    while True:
        try:
            peer,_=proxy.accept()
        except OSError:
            return
        try:
            with peer:
                peer.settimeout(10)
                assert take(peer,1)==b"\x05" and 2 in take(peer,take(peer,1)[0])
                peer.sendall(b"\x05\x02")
                assert take(peer,1)==b"\x01"
                assert take(peer,take(peer,1)[0])==user.encode()
                assert take(peer,take(peer,1)[0])==password.encode()
                peer.sendall(b"\x01\x00")
                assert take(peer,10)==b"\x05\x01\x00\x01\x01\x01\x01\x01\x20\xfb"
                peer.sendall(b"\x05\x00\x00\x01"+bytes(6))
                assert take(peer,4)==b"ping"
                peer.sendall(b"pong")
                connected.set()
                if not peer.recv(1):dropped.set()
        except OSError:
            if connected.is_set():dropped.set()

def test(wd,unit,bind,binroot,crash):
    key=wd/"key.pem"
    cert=wd/"cert.pem"
    subprocess.run(["/usr/bin/openssl","req","-x509","-newkey","ec","-pkeyopt","ec_paramgen_curve:P-256",
                    "-nodes","-days","1","-keyout",str(key),"-out",str(cert),"-subj","/CN=provider.invalid",
                    "-addext","subjectAltName=DNS:provider.invalid"],check=True,stderr=subprocess.DEVNULL)
    cert.chmod(0o644)
    ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(cert,key)
    u,p=secrets.token_urlsafe(28),secrets.token_urlsafe(30)
    auth=b"Basic "+base64.b64encode((u+":"+p).encode())
    token=secrets.token_hex(5)
    name,client="ocie-"+token,"ocig-"+token
    private="oci-private-"+token
    cdir="oci-consumer-"+token
    root=Path("/run")/private
    gate=Path("/run")/cdir/"test.sock"
    certfile=root/"engine-client.json"
    ns="NetworkNamespacePath=/proc/"+str(os.getpid())+"/ns/net"
    cred=wd/(token+".sock")
    addr="198.51.100.20"
    env=wd/"uplink.env"
    port=18443 if crash else 1080
    tls="provider.invalid" if crash else ""
    protocol="https-connect" if crash else "fixed-socks5"
    env.write_text("UPLINK_ADDRESS="+addr+":"+str(port)+"\nUPLINK_SERVER_NAME="+tls+"\nUPLINK_PROTOCOL="+protocol+"\nUPLINK_ALLOWED_IP="+addr+"\n")
    assert "StopWhenUnneeded=yes" in unit.split("[Service]")[0].splitlines()
    props=["-p","StopWhenUnneeded=yes"]
    for line in unit.split("[Service]\n")[1].splitlines():
        if not line or line.startswith(("#","Type=","ExecStart=","EnvironmentFile=","LoadCredential=","RuntimeDirectory=")):continue
        props+=["-p",line]
    props+=["-p","RuntimeDirectory="+private, "-p","EnvironmentFile="+str(env),
            "-p","LoadCredential=provider:"+str(cred),
            "-p","BindReadOnlyPaths="+str(cert)+":/etc/ssl/certs/ca-certificates.crt"]
    base=["systemd-run","--collect","-p",ns,"-p","RuntimeMaxSec=40"]
    connected,dropped=threading.Event(),threading.Event()
    def deliver(ls):
        peer,_=ls.accept()
        with peer:
            peer.sendall(json.dumps(dict(Address=addr+":"+str(port),TLSName=tls,Username=u,Password=p),
                                    separators=(",",":")).encode())
    with socket.socket(socket.AF_UNIX) as feed,socket.socket() as proxy:
        feed.bind(str(cred));cred.chmod(0o600);feed.listen(1)
        proxy.bind((addr,port));proxy.listen(8)
        threading.Thread(target=deliver,args=(feed,),daemon=True).start()
        target,args=(accept,(proxy,ctx,auth)) if crash else (socks_fixture,(proxy,u,p))
        threading.Thread(target=target,args=(*args,connected,dropped),daemon=True).start()
        try:
            # Register a transient unit without starting it. Only BindsTo
            # pulls the engine in. No persistent files or enablement.
            run(*base,"--on-active=2min","--unit="+name,"--service-type=notify",*props,str(binroot/"ociengine"))
            assert prop(name,"ActiveState")=="inactive" and not certfile.exists()
            read=["-p","User=ociexit","-p","RuntimeDirectory="+cdir,"-p","RuntimeDirectoryMode=0700",
                  "-p","StandardInput=file:"+str(certfile)]
            for rule in bind.splitlines():
                if rule.startswith(("After=","BindsTo=")):
                    read+=["-p",rule.replace("ociengine.service",name+".service")]
            run(*base,"--unit="+client,*read,"/usr/bin/python3","-IBS","-c",CLIENT,str(gate))
            eventually(gate.is_socket)
            assert prop(name,"ActiveState")=="active" and certfile.is_file() and prop(name,"StopWhenUnneeded")=="yes"
            pid=int(prop(name,"MainPID"))
            assert pid>1
            cg=Path("/sys/fs/cgroup")/prop(name,"ControlGroup").lstrip("/")
            pids={int(x) for x in (cg/"cgroup.procs").read_text().split()}
            assert len(pids)==2 and pid in pids
            assert connected.is_set() and prop(client,"ActiveState")=="active"
            assert prop(name,"MainPID")==str(pid) and prop(name,"KillMode")=="control-group"
            print("SERVICE_TLS_STREAM_OK private_client=true dynamic_user=true",protocol,flush=True)
            if crash:
                run("systemctl","kill","--kill-whom=main","--signal=KILL",name+".service")
            else:
                run("systemctl","stop",client+".service")
            assert dropped.wait(5)
            eventually(lambda: not cg.exists() and not root.exists() and not gate.parent.exists())
            assert not any(Path("/proc",str(n)).exists() for n in pids)
            with socket.socket() as probe:
                assert probe.connect_ex(("127.0.0.1",28443))!=0
            print("SERVICE_SIGKILL_OK" if crash else "SERVICE_SESSION_END_OK",
                  "streams=closed units=gone identity=gone socket=gone",flush=True)
        except Exception:
            for service in (name,client):
                log=run("journalctl","--no-pager","-o","cat","-u",service+".service")
                for line in log.splitlines():
                    if line.startswith(service+".service:") or line.startswith("CLOSED:"):
                        print(line[:200],flush=True)
            raise
        finally:
            subprocess.run(["systemctl","stop",name+".timer"],stderr=subprocess.DEVNULL,timeout=7)
            for item in (client,name):
                subprocess.run(["systemctl","stop",item+".service"],stderr=subprocess.DEVNULL,timeout=7)

def main():
    if os.geteuid()!=0 or os.stat("/proc/self/ns/net").st_ino==os.stat("/proc/1/ns/net").st_ino or socket.if_nameindex()!=[(1,"lo")]:
        sys.exit("expected isolated network")
    os.umask(0o077)
    run("/usr/sbin/ip","link","set","lo","up")
    run("/usr/sbin/ip","addr","add","198.51.100.20/32","dev","lo")
    if sys.argv[1]=="--installed":
        base=Path("/usr/local/libexec")
        assert hashlib.sha256((base/"oci-sing-box").read_bytes()).hexdigest()==CORE
        assert hashlib.sha256((base/"ociengine").read_bytes()).hexdigest()==sys.argv[2]
        with tempfile.TemporaryDirectory(dir="/run",prefix="oci-life-") as tmp:
            wd=Path(tmp);wd.chmod(0o711)
            units=Path("/etc/systemd/system")
            exercise(wd,(units/"ociengine.service").read_text(),(units/"ociexit.service.d/10-ociengine.conf").read_text(),base)
        assert not wd.exists()
        print("LIFECYCLE_TMPFS_CLEAN")
        return
    payload=sys.stdin.buffer.read(40000001)
    if len(payload)>40000000 or hashlib.sha256(payload).hexdigest()!=sys.argv[1]:sys.exit(2)
    with tarfile.open(fileobj=io.BytesIO(payload)) as f:
        archive,exe,unit,bind=[f.extractfile(n).read() for n in ["linux.tgz","ociengine","unit","bind"]]
    assert hashlib.sha256(archive).hexdigest()==ARCHIVE
    with tarfile.open(fileobj=io.BytesIO(archive),mode="r:gz") as f:
        core=f.extractfile("sing-box-1.14.9-linux-arm64/sing-box").read()
    assert hashlib.sha256(core).hexdigest()==CORE
    # PrivateDevices deliberately hides /dev/shm, including any source
    # socket placed there. Exercise the same /run tmpfs as deployment.
    assert run("findmnt","-n","-o","FSTYPE","-T","/run")=="tmpfs"
    with tempfile.TemporaryDirectory(dir="/run",prefix="oci-life-") as folder, \
            tempfile.TemporaryDirectory(dir="/var/lib",prefix="oci-core-") as bindir:
        wd=Path(folder)
        binroot=Path(bindir)
        for name,content in [("oci-sing-box",core),("ociengine",exe)]:
            path=binroot/name
            path.write_bytes(content)
            path.chmod(0o755)
        binroot.chmod(0o711)
        wd.chmod(0o711)
        exercise(wd,unit.decode(),bind.decode(),binroot)
    assert not Path(folder).exists() and not Path(bindir).exists()
    print("LIFECYCLE_TMPFS_CLEAN")

def exercise(wd,unit,bind,binroot):
    if os.stat("/proc/self/ns/net").st_ino!=os.stat("/proc/1/ns/net").st_ino:
        run("/usr/sbin/ip","addr","add","1.1.1.1/32","dev","lo")
        with socket.socket() as canary:
            canary.bind(("1.1.1.1",8443));canary.listen(3)
            with socket.create_connection(canary.getsockname(),1):pass
            canary.accept()[0].close()
            rules=[]
            for line in unit.splitlines():
                if line.startswith(("IPAddressDeny=","IPAddressAllow=")):rules+=["-p",line]
            run("systemd-run","--collect","--wait","-p","NetworkNamespacePath=/proc/"+str(os.getpid())+"/ns/net",
                "-p","DynamicUser=yes",*rules,"/usr/bin/python3","-IBS","-c",
                "import socket,sys;s=socket.socket();s.settimeout(1);sys.exit(0 if s.connect_ex(('1.1.1.1',8443)) else 1)")
            canary.setblocking(False)
            try:canary.accept()
            except BlockingIOError:pass
            else:raise ValueError("canary received a direct connection")
            print("SERVICE_DIRECT_BLOCK_OK",flush=True)
        for crash in (True,False):
            test(wd,unit,bind,binroot,crash)
    else:
        sys.exit("requires private namespace")
main()
