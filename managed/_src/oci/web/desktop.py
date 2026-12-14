#!/usr/bin/python3 -IBS
"""Runs unprivileged in a private PID/mount/network context. No account IPC."""
import os, re, secrets, select, signal, socket, subprocess as sp, sys, time
from pathlib import Path

def require(ok, step):
    if not ok:
        raise RuntimeError(step)

def run(argv, **kwargs):
    return sp.run(argv, stdout=sp.PIPE, stderr=sp.DEVNULL, timeout=35, **kwargs)

def child(argv):
    return sp.Popen(argv, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL)

def wait(fn, secs, label):
    end=time.monotonic()+secs
    while not fn():
        require(time.monotonic()<end, label)
        time.sleep(.12)

def main(mode, expected):
    check=mode=="check"
    require(mode in ("check","view","login") and os.getuid()==828 and os.getgid()==828, "user")
    require({n for _,n in socket.if_nameindex()}=={"lo"},"interfaces")
    os.umask(0o077)
    os.chdir("/tmp")
    Path("runtime").mkdir(mode=0o700)
    os.environ.clear()
    os.environ.update(PATH="/usr/bin:/bin", DISPLAY=":71", LANG="C.UTF-8", HOME="/tmp" if check else "/home/browser",
                      XAUTHORITY="/tmp/runtime/auth", XDG_RUNTIME_DIR="/tmp/runtime", XDG_CACHE_HOME="/tmp/cache")
    Path("runtime/auth").touch(mode=0o600)
    run(["xauth","-q","-"],input=("add :71 . "+secrets.token_hex(16)+"\n").encode()).check_returncode()
    screen=child(["Xtigervnc",":71","-geometry","1440x900","-depth","24","-auth",os.environ["XAUTHORITY"],
                  "-nolisten","tcp","-rfbport","-1","-rfbunixpath","/tmp/runtime/rfb","-rfbunixmode","0600",
                  "-SecurityTypes","None","-localhost","yes","-AlwaysShared","-AcceptCutText=1","-SendCutText=1" if mode=="login" else "-SendCutText=0",
                  "-AcceptSetDesktopSize=0"])
    wait(lambda: Path("runtime/rfb").is_socket() and Path(".X11-unix/X71").is_socket(),10,"display")
    wm=child(["openbox","--sm-disable"])
    proxy=child(["socat","TCP-LISTEN:18790,bind=127.0.0.1,reuseaddr,fork","UNIX-CONNECT:/run/ociwebgate/connect.sock"])
    wait(lambda: any("0100007F:4966 " in l and l.split()[3]=="0A" for l in Path("/proc/net/tcp").read_text().splitlines()),4,"bridge")
    flags=["/usr/lib/chromium/chromium","--no-first-run","--no-default-browser-check","--disable-sync",
           "--disable-background-networking","--disable-extensions","--disable-quic","--disable-gpu",
           "--disk-cache-dir=/tmp/cache/http","--disk-cache-size=67108864","--disable-crash-reporter",
           "--force-webrtc-ip-handling-policy=disable_non_proxied_udp","--proxy-bypass-list=<-loopback>",
           "--proxy-server=http://127.0.0.1:18790"]
    def fresh(name, site):
        extra=["--log-net-log=/tmp/fault.json"] if name=="outage" else []
        r=run(flags+extra+["--headless","--user-data-dir=/tmp/"+name,"--dump-dom",site],stdin=sp.DEVNULL)
        require(r.returncode==0 and len(r.stdout)<1048576,"fresh")
        return r.stdout
    sites=["https://api.ipify.org/","https://checkip.amazonaws.com/"]
    for i,site in enumerate(sites):
        page=fresh("probe"+str(i),site)
        require(re.sub(b"<[^>]+>",b"",page).strip()==expected.encode(),"echo"+str(i))
    if check:
        proxy.terminate()
        proxy.wait(timeout=3)
        failed=fresh("outage",sites[0])
        require(expected.encode() not in failed and re.search(rb'"net_error":\s*-130\b',Path("fault.json").read_bytes()),"proxy fault")
        with socket.socket() as s:
            s.settimeout(1)
            require(s.connect_ex(("1.1.1.1",443))!=0,"direct")
        proxy=child(["socat","TCP-LISTEN:18790,bind=127.0.0.1,reuseaddr,fork","UNIX-CONNECT:/run/ociwebgate/connect.sock"])
        time.sleep(.2)
    profile=("/tmp/canary" if check else "/home/browser/data")
    gui=child(flags+["--user-data-dir="+profile,"--start-maximized","https://claude.ai/login"])
    def visible():
        return gui.poll() is None and run(["xdotool","search","--onlyvisible","--class","[Cc]hromium"],stdin=sp.DEVNULL).returncode==0
    wait(visible,15,"window")
    state="WEB_READY"
    if check:
        def title():
            out=run(["xdotool","search","--onlyvisible","--name","[Cc]laude","getwindowname","%@"],stdin=sp.DEVNULL).stdout
            return b"Claude" in out and b"claude.ai - " not in out
        try:wait(title,14,"login_title")
        except RuntimeError:
            titles=run(["xdotool","search","--onlyvisible","--class","[Cc]hromium","getwindowname","%@"],stdin=sp.DEVNULL).stdout.decode("utf-8","replace")
            if "Just a moment" in titles:state="WEB_CHALLENGE"
            else:raise
    sock=socket.socket(socket.AF_UNIX)
    sock.connect("/tmp/runtime/rfb")
    print(state,flush=True)
    try:
        while all(p.poll() is None for p in (gui,proxy,screen,wm)):
            ready,_,_=select.select([0,sock],[],[],.7)
            if 0 in ready:
                data=os.read(0,65536)
                if not data:break
                sock.sendall(data)
            if sock in ready:
                data=sock.recv(65536)
                if not data:break
                sys.stdout.buffer.write(data)
                sys.stdout.buffer.flush()
    finally:
        if gui.poll() is None:
            gui.terminate()
            gui.wait(timeout=7)
        sock.close()

try:
    main(*sys.argv[1:])
except (BrokenPipeError,ConnectionResetError):
    pass
except Exception as e:
    print("WEB_CLOSED", str(e) if type(e) is RuntimeError else type(e).__name__,file=sys.stderr)
    sys.exit(1)
