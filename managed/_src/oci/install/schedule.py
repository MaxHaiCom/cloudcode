"""Install one per-user launchd stable-channel check, without changing other jobs."""
import json
import os
from pathlib import Path
import plistlib
import re
import runpy
import subprocess as sp
import sys
import time

HERE = Path(__file__).resolve().parent
H = runpy.run_path(str(HERE/"deploy.py"))
check = H["require"]
HOME = Path.home()
BASE = HOME/".local/share/ocic-primary-updates"
AGENTS = HOME/"Library/LaunchAgents"
EXE = HOME/".local/bin/ocic-primary"
NAME = "org.example.ocic-primary.stable"
DOMAIN = "gui/"+str(os.getuid())
FLEET = False
if FLEET:
    BASE = HOME/".local/share/ocic-fleet"
    EXE = HOME/".local/bin/ocic-fleet"
    NAME = "org.example.ocic.fleet"
    del sys.argv[1]
INTERVAL = 86400 if FLEET else 43200


def details(label):
    p = sp.run(["/bin/launchctl","print",DOMAIN+"/"+label],stdout=sp.PIPE,stderr=sp.DEVNULL,
               stdin=sp.DEVNULL,text=True,timeout=10)
    check(p.returncode in (0,113),"launchd query failed")
    return {row.strip() for row in p.stdout.splitlines()} if not p.returncode else set()


def setup(tx, trial):
    guard = runpy.run_path(str(tx/"guard.py"))
    label = NAME+(".trial-"+tx.name[-16:] if trial else "")
    args = ["/usr/bin/true"] if trial else [str(EXE),"_daily" if FLEET else "_auto"]
    target = AGENTS/(label+".plist")
    source = tx/"job.plist"
    job = dict(Label=label,ProgramArguments=args,RunAtLoad=True,
        StartInterval=INTERVAL,ProcessType="Background",StandardOutPath="/dev/null",StandardErrorPath="/dev/null")
    if FLEET:
        # A bounded, once-a-day CLI refresh for the user's local status view.
        # The default and Background limits both exhausted the query window
        # importing OCI modules on the Mac. This job never stays resident.
        job["ProcessType"] = "Interactive"
        job["LowPriorityIO"] = False
        # launchd does not load the interactive shell. Scope only this
        # read-only OCI management task to the existing Mac system listener.
        proxy = "http://127.0.0.1:10808"
        check(os.getenv("HTTPS_PROXY")==proxy and os.getenv("HTTP_PROXY")==proxy,
              "management route differs from tested Mac environment")
        job["EnvironmentVariables"] = dict(HTTP_PROXY=proxy,HTTPS_PROXY=proxy,NO_PROXY="localhost,127.0.0.1,::1",
                                           PATH="/opt/homebrew/bin:/usr/bin:/bin:/usr/sbin:/sbin",LANG="en_US.UTF-8")
    source.write_bytes(plistlib.dumps(job))
    sp.run(["/usr/bin/plutil","-lint",str(source)],check=True,stdout=sp.DEVNULL,timeout=8)
    check(not os.path.lexists(target) and not details(label),"job already exists")
    guard["arm"](55 if trial else (480 if FLEET else 300))
    try:
        with guard["lock"]() as lock:
            guard["active"]()
            identity=guard["fingerprint"](source)
            guard["record"]("job",str(target),identity,label)
            os.link(source,target,follow_symlinks=False)
            source.unlink()
            started=int(time.time())
            cmd=["/bin/launchctl","bootstrap",DOMAIN,str(target)]
            opts=dict(env=guard["SAFE"],pass_fds=(lock.fileno(),),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)
            if trial=="early":
                # Exercise death after spawn but before launchd registers the agent.
                sp.Popen(["/usr/bin/python3","-IBS","-c",
                          "import subprocess,sys,time,pathlib; time.sleep(1); subprocess.run(sys.argv[2:],check=True,timeout=10); pathlib.Path(sys.argv[1]).touch()",
                          str(tx/"tested"),*cmd],**opts)
                os._exit(27)
            sp.run(cmd,check=True,timeout=24,**opts)
        for _ in range(40 if trial else (640 if FLEET else 260)):
            state = details(label)
            if "last exit code = 0" in state and "state = not running" in state:
                break
            if any(re.fullmatch("last exit code = [1-9][0-9]*",row) for row in state):
                raise RuntimeError("automatic check failed")
            time.sleep(.5)
        else:
            raise RuntimeError("no successful launchd result")
        check("path = "+str(target) in state and "program = "+args[0] in state,"unexpected agent")
        check(f"run interval = {INTERVAL} seconds" in state,"interval")
        if trial:
            (tx/"tested").touch()
            os._exit(27)
        if FLEET:
            check((BASE/"latest.txt").stat().st_mtime>=started,"stale report")
            H["output"]([str(EXE),"--last"],tx,contains="两个独立租户")
        else:
            receipt = json.loads((BASE/"release.json").read_text())
            check(receipt["time"]>=started and receipt["current"]==receipt["candidate"] and
                  receipt["result"] in ("无需升级","更新成功"),"unverified check")
            H["output"]([str(EXE),"status"],tx,contains="已加载，每 12 小时")
        print("INSTALLED_TESTED_PENDING",flush=True)
        for _ in range(250):
            if (tx/"confirm").is_file():
                break
            time.sleep(.4)
        check((tx/"confirm").read_text().strip()==tx.name,"unconfirmed")
        check("path = "+str(target) in details(label) and guard["fingerprint"](target)==identity,"job changed")
        guard["commit"]()
        print("SCHEDULE_COMMITTED",flush=True)
    finally:
        if not (tx/"committed").exists():
            (tx/"abort").touch()


def canary(mode):
    tx = H["make_root"](BASE)
    p = sp.run(["/usr/bin/python3","-IBS",str(Path(__file__).resolve()),*(["--fleet"] if FLEET else []),"_trial",tx.name,mode],timeout=50)
    check(p.returncode==27,"canary failed")
    for _ in range(75):
        if (tx/"rolled-back").is_file():
            break
        time.sleep(.2)
    label = NAME+".trial-"+tx.name[-16:]
    check((tx/"tested").exists() and (tx/"rolled-back").is_file() and not os.path.lexists(AGENTS/(label+".plist"))
          and not details(label),"canary did not roll back")
    print("launchd trial rollback verified",mode,flush=True)


def trial():
    for mode in ("early","completed"):
        canary(mode)


if __name__=="__main__":
    os.umask(0o077)
    check(sys.platform=="darwin" and os.geteuid()!=0,"Mac user required")
    for parent in (BASE, AGENTS):
        check(parent.resolve()==parent and parent.stat().st_uid==os.getuid() and
              not parent.stat().st_mode&0o022,"unsafe parent")
    if len(sys.argv)==4 and sys.argv[1]=="_trial" and re.fullmatch("ocic-tx-[0-9a-f]{16}",sys.argv[2]) and sys.argv[3] in ("early","completed"):
        setup(BASE/sys.argv[2],sys.argv[3])
    elif sys.argv[1:]==["--trial"]:
        trial()
    elif len(sys.argv)==2 and re.fullmatch("[0-9a-f]{64}",sys.argv[1]):
        trial()
        verify = runpy.run_path(str(HERE/"upgrade-mac.py"))["verify"]
        verify(EXE,sys.argv[1])
        if FLEET:
            H["output"]([str(EXE),"--last"],BASE,contains="两个独立租户")
        else:
            H["output"]([str(EXE),"--version"],BASE,contains="ocic-primary 0.20.0")
            H["output"]([str(EXE),"update","--check"],BASE,contains="无需升级")
        tx = H["make_root"](BASE)
        print("Pending receipt",tx,flush=True)
        setup(tx,False)
    else:
        sys.exit("usage: schedule.py --trial | CURRENT_OCIC_SHA256")
