import os
import shlex
import shutil
import time
import signal
from contextlib import contextmanager


@contextmanager
def deadline(seconds):
    def expired(*_):
        raise TimeoutError()
    prior = signal.signal(signal.SIGALRM,expired)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM,prior)

SSH = ["/usr/bin/ssh","-T","-F","/dev/null","-i",str(Path.home()/".ssh/cloudcode_admin")]
for opt in ("BatchMode=yes","StrictHostKeyChecking=yes","UpdateHostKeys=no","IdentitiesOnly=yes",
            "IdentityAgent=none","ForwardAgent=no","ForwardX11=no","ProxyCommand=none",
            "ClearAllForwardings=yes","ControlMaster=no","ControlPath=none",
            "ConnectTimeout=18","ServerAliveInterval=8","ServerAliveCountMax=3"):
    SSH += ["-o",opt]
SSH.append("ubuntu@192.0.2.20")
# The stream only contains program source, signed public manifests and releases.
def connect(src,*args):
    code = "import sys;SOURCE=sys.stdin.buffer.read("+str(len(src))+");exec(compile(SOURCE,'<ocic-update>','exec'))"
    cmd = SSH+[shlex.join(["sudo","-n","/usr/bin/python3","-IBS","-c",code,*args])]
    p = sp.Popen(cmd,stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.DEVNULL)
    try:
        p.stdin.write(src)
        p.stdin.flush()
    except BaseException:
        terminate(p)
        raise
    return p


def terminate(p):
    if p.poll() is None:
        p.kill()
    p.wait()
    for f in (p.stdin,p.stdout):
        try:
            f.close()
        except OSError:
            pass


@deadline(1250)
def upload(file,sha):
    size, packed = file.stat().st_size, hashfile(file)
    for attempt in range(3):
        p = connect(UPLOAD,sha,packed,str(size))
        try:
            first = p.stdout.readline(127)
            if not first:
                raise BrokenPipeError()
            start, check = first.decode("ascii").split()
            n = int(start)
            with file.open("rb") as f:
                h = hashlib.sha256()
                while 0 <= n <= size and f.tell()<n:
                    buf = f.read(min(1<<20,n-f.tell()))
                    require(buf)
                    h.update(buf)
                if 0 <= n <= size and h.hexdigest()==check:
                    p.stdin.write(b"R")
                else:
                    f.seek(0)
                    p.stdin.write(b"N")
                shutil.copyfileobj(f,p.stdin,1<<20)
                p.stdin.flush()
            require(p.stdout.readline(40).strip()==b"STORED" and p.wait(timeout=20)==0, "transfer")
            return
        except (BrokenPipeError,RuntimeError):
            if attempt==2:
                raise
            time.sleep(2)
        finally:
            terminate(p)
