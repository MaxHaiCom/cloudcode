"""Second graphical desktop. Public IP probes use a disposable browser only."""
import os, socket, subprocess as sp, sys, time
from pathlib import Path

def require(ok, what):
    if not ok: raise RuntimeError(what)

def wait(fn, timeout, what):
    end=time.monotonic()+timeout
    while not fn():
        require(time.monotonic()<end,what)
        time.sleep(.15)

def child(*args):
    return sp.Popen(args,stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)

def output(*args,data=None):
    return sp.run(args,input=data if data is not None else b"",stdout=sp.PIPE,
                  stderr=sp.DEVNULL,timeout=4).stdout

def relay():
    p=child("socat","TCP-LISTEN:18790,bind=127.0.0.1,reuseaddr,fork",
            "UNIX-CONNECT:/run/ociwebgate/connect.sock")
    wait(lambda: any("0100007F:4966 " in l and l.split()[3]=="0A" for l in
                     Path("/proc/net/tcp").read_text().splitlines()),4,"bridge")
    return p

def launch(folder,site):
    Path(folder).mkdir(mode=0o700,exist_ok=True)
    p=child("/usr/bin/firefox-esr","--no-remote","--profile",folder,"--width","1440","--height","900",site)
    wait(lambda:p.poll() is None and output("xdotool","search","--onlyvisible","--class","[Ff]irefox"),20,"window")
    return p

def close(p):
    if p.poll() is not None:return
    p.terminate()
    try:p.wait(timeout=7)
    except sp.TimeoutExpired:
        p.kill()
        p.wait(timeout=2)

def probe(expected,idx):
    # X and clipboard are private to this service. There is no viewer attached,
    # personal browser running or account data in these disposable directories.
    sites=["https://api.ipify.org/","https://checkip.amazonaws.com/"]
    sp.run(["xclip","-in","-selection","clipboard"],input=b"pending",stdout=sp.DEVNULL,
           stderr=sp.DEVNULL,check=True,timeout=3)
    p=launch("/tmp/probe-"+str(idx),sites[idx])
    try:
        def match():
            require(p.poll() is None,"probe closed")
            output("xdotool","key","--clearmodifiers","ctrl+a","ctrl+c")
            time.sleep(.15)
            return output("xclip","-selection","clipboard","-o").strip()==expected.encode("ascii")
        wait(match,12,"public echo "+str(idx))
    finally:
        close(p)

stage="DESKTOP"
def main(mode,expected):
    global stage
    test=mode=="check"
    require(mode in ("view","check") and os.getuid()==834 and os.getgid()==834,"identity")
    require({name for _,name in socket.if_nameindex()}=={"lo"},"interfaces")
    os.umask(0o077)
    os.chdir("/tmp")
    Path("runtime").mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin",DISPLAY=":71",LANG="C.UTF-8",HOME="/tmp",
        XAUTHORITY="/tmp/runtime/auth",XDG_RUNTIME_DIR="/tmp/runtime",XDG_CACHE_HOME="/tmp/cache")
    Path("runtime/auth").touch(mode=0o600)
    import secrets
    sp.run(["xauth","-q","-"],input=("add :71 . "+secrets.token_hex(16)+"\n").encode(),
           check=True,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
    screen=child("Xtigervnc",":71","-geometry","1440x900","-depth","24","-auth",os.environ["XAUTHORITY"],
        "-nolisten","tcp","-rfbport","-1","-rfbunixpath","/tmp/runtime/rfb","-rfbunixmode","0600",
        "-SecurityTypes","None","-localhost","yes","-AlwaysShared","-AcceptCutText=0","-SendCutText=0",
        "-AcceptSetDesktopSize=0")
    wait(lambda:Path("runtime/rfb").is_socket() and Path(".X11-unix/X71").is_socket(),10,"display")
    wm=child("openbox","--sm-disable")
    stage="EGRESS"
    proxy=relay()
    for i in range(2):probe(expected,i)
    if test:
        stage="ISOLATION"
        close(proxy)
        with socket.socket() as s:
            s.settimeout(1)
            require(s.connect_ex(("1.1.1.1",443))!=0,"direct")
        with socket.socket() as s:
            s.settimeout(1)
            require(s.connect_ex(("127.0.0.1",18790))!=0,"proxy failure")
        proxy=relay()
    stage="BROWSER"
    folder="/tmp/check" if test else "/home/browser/data"
    if not test:os.environ["HOME"]="/home/browser"
    gui=launch(folder,"https://claude.ai/login")
    try:
        state="WEB_READY"
        if test:
            stage="PAGE"
            start=time.monotonic()
            def page():
                nonlocal state
                title=output("xdotool","search","--onlyvisible","--class","[Ff]irefox","getwindowname","%@")
                if b"Just a moment" in title and time.monotonic()-start>=14:
                    state="WEB_CHALLENGE"
                    return True
                return b"Claude" in title
            wait(page,24,"login page")
        with socket.socket(socket.AF_UNIX) as sock:
            sock.connect("/tmp/runtime/rfb")
            stage=None
            print(state,flush=True)
            import select
            while all(p.poll() is None for p in (gui,proxy,screen,wm)):
                ready,_,_=select.select([0,sock],[],[],.6)
                if 0 in ready:
                    data=os.read(0,65536)
                    if not data:break
                    sock.sendall(data)
                if sock in ready:
                    data=sock.recv(65536)
                    if not data:break
                    sys.stdout.buffer.write(data)
                    sys.stdout.buffer.flush()
    finally:close(gui)

def supervise():
    # PID 1 must reap orphaned renderer processes without consuming Popen
    # statuses from the actual desktop process. No extra capability needed.
    require(os.getpid()==1,"pid namespace")
    worker=os.fork()
    if not worker:
        return
    while True:
        pid,status=os.wait()
        if pid==worker:
            os._exit(0 if os.WIFEXITED(status) and os.WEXITSTATUS(status)==0 else 1)

if __name__=="__main__":
    try:
        supervise()
        main(*sys.argv[1:])
    except (BrokenPipeError,ConnectionResetError):pass
    except Exception as e:
        if stage:
            print("WEB_FAIL_"+("RESOURCE" if isinstance(e,BlockingIOError) else stage),flush=True)
        print("FIREFOX_CLOSED",type(e).__name__,file=sys.stderr)
        sys.exit(1)
