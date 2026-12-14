"""One pinned Secondary guest upgrade, staged under the same rollback as Claude."""
from pathlib import Path
import fcntl
import os
import re
import select
import sys
import time

DIR=Path(__file__).resolve().parents[2]/"cmd/ocic/update"
TRUST=(DIR/"trust.py").read_bytes()
HOST_PY=(DIR/"host.py").read_bytes()
KEY=(DIR/"anthropic.gpg").read_bytes()
ops={"__name__":"operator","TRUST":TRUST,"HOST_PY":HOST_PY,"KEY":KEY}
for part in ("trust","transport","client"):
    exec(compile((DIR/(part+".py")).read_bytes(),part,"exec"),ops)
require=ops["require"]
expected=re.search(rb'^NEXT_GUEST = "([0-9a-f]{64})"$',HOST_PY,re.M).group(1).decode()
exe=Path.home()/".local/bin/ocic-primary"


@ops["deadline"](390)
def stage(binary,tag,trial):
    p=ops["connect"](ops["host_source"](),"guest",tag,str(len(binary)))
    try:
        require(ops["line"](p)==b"RECEIVE","guest not admitted")
        p.stdin.write(binary)
        p.stdin.flush()
        check=ops["line"](p)
        require(check==b"PENDING","candidate validation failed "+repr(check[:72]))
        print("GUEST_PENDING",tag,flush=True)
        if trial:
            # An abrupt loss of the controlling SSH stream must restore
            # both the original guest and the underlying profile mount.
            return
        ops["test"](exe,"probe",["官方 CLI 已连接 Mac MCP","隔离网络和空白登录状态检查通过"])
        ops["test"](exe,"egress",["Anthropic TLS 已验证","出口持续检查通过"])
        require(ops["remote_confirm"](tag),"management")
        print("TESTED_PENDING",tag,flush=True)
        require(select.select([0],[],[],65)[0] and sys.stdin.readline().strip()==tag,"operator")
        p.stdin.write(("confirm "+tag+"\n").encode())
        p.stdin.flush()
        require(ops["line"](p)==b"COMMITTED" and p.wait(timeout=15)==0,"check remote receipt")
    finally:
        ops["terminate"](p)


def main():
    require(len(sys.argv)==4 and sys.argv[1] in ("--rollback-test","--install") and
            sys.platform=="darwin" and os.getuid()!=0,"usage: upgrade-guest.py --rollback-test|--install BINARY MAC_SHA")
    os.umask(0o077)
    trial=sys.argv[1]=="--rollback-test"
    candidate=Path(sys.argv[2])
    require(0<candidate.stat().st_size<16<<20)
    binary=candidate.read_bytes()
    require(ops["hashlib"].sha256(binary).hexdigest()==expected and binary.startswith(b"\x7fELF"),"guest hash")
    require(exe.resolve()==exe and ops["hashfile"](exe)==sys.argv[3],"Mac hash")
    tag=ops["nonce"]()
    with (ops["private"](ops["UPDATES"])/"stable.lock").open("a") as lock,exe.open("rb") as gate:
        for f in (lock,gate):
            fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(ops["remote"]("idle")=="IDLE","busy")
        ops["trial"]()
        print("TRIALS_OK",tag,flush=True)
        require(os.path.samestat(os.fstat(gate.fileno()),exe.stat()) and ops["hashfile"](exe)==sys.argv[3])
        try:
            stage(binary,tag,trial)
        except Exception as exc:
            # Never resend the install or confirmation on a lost acknowledgement.
            print("VERIFY_RECEIPT",tag,type(exc).__name__,flush=True)
            try:
                state=ops["remote"]("result",tag)
            except Exception:
                raise RuntimeError("receipt unavailable "+tag) from exc
            if trial or state not in ("pending","committed"):
                raise
        want="rolled-back" if trial else "committed"
        for _ in range(6):
            state=ops["remote"]("result",tag)
            if state==want:
                require(ops["remote"]("idle")=="IDLE")
                print("GUEST_VERIFIED",want,tag,flush=True)
                return
            require(state=="pending","unexpected result "+state+" "+tag)
            time.sleep(1)
        raise RuntimeError("check remote receipt "+tag)


if __name__=="__main__":
    main()
