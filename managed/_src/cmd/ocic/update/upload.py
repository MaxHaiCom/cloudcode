"""Receive only a compressed public ARM64 distribution, never an executable path."""
import hashlib
import os
import re
import stat
import sys
import fcntl
import signal
import shutil
from pathlib import Path

sha, packed, total = sys.argv[1:]
signal.alarm(1200)
if (os.geteuid() != 0 or os.uname().nodename != "example-primary" or
    not re.fullmatch("[0-9a-f]{64}", sha) or not re.fullmatch("[0-9a-f]{64}", packed)
    or not 0 < int(total) <= 500*1024*1024):
    sys.exit(1)
os.umask(0o077)
p = Path("/run/ocic-dist-" + sha + ".gz")
# One resumable object for the entire host. Never evict an open reader.
guard = os.open("/run/ocic-dist.lock",os.O_NOFOLLOW|os.O_RDWR|os.O_CREAT,0o600)
fcntl.flock(guard,fcntl.LOCK_EX|fcntl.LOCK_NB)
for stale in p.parent.glob("ocic-dist-*.gz"):
    if stale==p or not re.fullmatch(r"ocic-dist-[0-9a-f]{64}\.gz", stale.name):
        continue
    old = os.open(stale,os.O_NOFOLLOW|os.O_RDONLY|os.O_NONBLOCK)
    try:
        fcntl.flock(old,fcntl.LOCK_EX|fcntl.LOCK_NB)
        info = os.fstat(old)
        if (info.st_uid or info.st_nlink!=1 or info.st_mode!=stat.S_IFREG|0o600
            or not os.path.samestat(info,stale.lstat())):
            sys.exit(1)
        stale.unlink()
    finally:
        os.close(old)
if shutil.disk_usage(p.parent).free < int(total)+(512<<20):
    sys.exit(1)
fd = os.open(p, os.O_NOFOLLOW | os.O_RDWR | os.O_CREAT | os.O_NONBLOCK, 0o600)
with os.fdopen(fd, "r+b") as f:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    s = os.fstat(fd)
    if s.st_uid != 0 or s.st_nlink != 1 or s.st_mode != stat.S_IFREG | 0o600:
        sys.exit(1)
    h = hashlib.sha256()
    for data in iter(lambda:f.read(1<<20), b""):
        h.update(data)
    print(f.tell(), h.hexdigest(), flush=True)
    msg = sys.stdin.buffer.read(1)
    if msg == b"N":
        f.seek(0)
        f.truncate()
        h = hashlib.sha256()
    elif msg != b"R":
        sys.exit(1)
    while f.tell() < int(total):
        data = sys.stdin.buffer.read(min(1<<20, int(total)-f.tell()))
        if not data:
            sys.exit(1)
        f.write(data)
        h.update(data)
    f.flush()
    if h.hexdigest() != packed:
        sys.exit(1)
    print("STORED",flush=True)
