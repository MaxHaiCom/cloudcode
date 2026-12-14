"""Secondary updater. No permanent listener, no guest network, no account access."""
import fcntl
import gzip
import os
import stat
import time
import shutil
import select
import signal

LIB = Path("/usr/local/libexec")
ROOT = LIB/"ocic-assets"
CLI = ROOT/"claude"
HOST = LIB/"ocic-host"
GUEST = LIB/"ocic"
PRIOR_GUEST = "REBUILD_PIN_011"
NEXT_GUEST = "REBUILD_PIN_012"
SAFE = {"LANG":"C","PATH":"/usr/sbin:/usr/bin:/sbin:/bin"}


def call(*args, timeout=24):
    return sp.check_output(args, env=SAFE, stdin=sp.DEVNULL, stderr=sp.DEVNULL, timeout=timeout).strip()


def fileid(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid==0 and not s.st_mode&0o022)
    return [s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_mode]


def exclusive(p, block=False):
    f = p.open("rb")
    try:
        fcntl.flock(f, fcntl.LOCK_EX | (0 if block else fcntl.LOCK_NB))
        return f
    except Exception:
        f.close()
        raise


def fsyncdir(p):
    fd = os.open(p,os.O_DIRECTORY|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def check_host():
    require(os.getuid()==0 and os.uname().nodename=="example-primary" and
            os.uname().machine=="aarch64" and ROOT.resolve()==ROOT and ROOT.stat().st_uid==0
            and stat.S_IMODE(ROOT.stat().st_mode)==0o700)
    fileid(HOST)
    require(hashfile(HOST)=="REBUILD_PIN_013")
    fileid(GUEST)
    require(hashfile(GUEST) in (PRIOR_GUEST,NEXT_GUEST))


def current():
    fileid(CLI)
    sha = hashfile(CLI)
    if sha==ORIGINAL:
        return ORIGINAL_VERSION, sha
    receipt = ROOT/("signed-"+sha)
    require(receipt.resolve()==receipt and receipt.stat().st_uid==0 and
            stat.S_IMODE(receipt.stat().st_mode)==0o700, "receipt")
    raw = (receipt/"manifest.json").read_bytes()
    sig = (receipt/"manifest.sig").read_bytes()
    v,want,n = signed(KEY,raw,sig)
    require(want==sha and n==CLI.stat().st_size, "installed-digest")
    return v,sha


def record(sha,raw,sig):
    d = ROOT/("signed-"+sha)
    if not d.exists():
        tmp = Path(tempfile.mkdtemp(dir=ROOT,prefix=".signed-"))
        for name,data in (("manifest.json",raw),("manifest.sig",sig),("release.gpg",KEY)):
            with (tmp/name).open("xb") as f:
                f.write(data); f.flush(); os.fsync(f.fileno())
        fsyncdir(tmp)
        os.rename(tmp,d)
        fsyncdir(ROOT)
    require(d.resolve()==d and (d/"manifest.json").read_bytes()==raw and
            (d/"manifest.sig").read_bytes()==sig and (d/"release.gpg").read_bytes()==KEY)


def expand(src, candidate, n, want):
    fileid(src)
    with exclusive(src) as packed, gzip.GzipFile(fileobj=packed) as z, candidate.open("xb") as out:
        while out.tell()<n:
            b = z.read(min(1<<20,n-out.tell()))
            require(b,"short-candidate")
            out.write(b)
        require(not z.read(1),"candidate-size")
        out.flush()
        os.fchmod(out.fileno(),0o755)
        os.fsync(out.fileno())
    require(hashfile(candidate)==want, "candidate-digest")


def privacy_env():
    return ["HOME=/tmp","CLAUDE_CONFIG_DIR=/tmp/config","PATH=/usr/bin:/bin",
            "DISABLE_AUTOUPDATER=1","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
            "CLAUDE_CODE_PROXY_RESOLVES_HOSTS=1","HTTP_PROXY=http://127.0.0.1:18080",
            "HTTPS_PROXY=http://127.0.0.1:18080"]


def guarded_command(env):
    # Check the actual child environment, inside the same networkless unit.
    # Exactly eight assignments, no user- or project-controlled arguments.
    expected={"HOME":"/tmp","CLAUDE_CONFIG_DIR":"/tmp/config","PATH":"/usr/bin:/bin",
              "DISABLE_AUTOUPDATER":"1","CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC":"1",
              "CLAUDE_CODE_PROXY_RESOLVES_HOSTS":"1","HTTP_PROXY":"http://127.0.0.1:18080",
              "HTTPS_PROXY":"http://127.0.0.1:18080"}
    require(len(env)==len(expected) and set(env)=={k+"="+v for k,v in expected.items()},"privacy-env")
    checks=" && ".join('test "$'+k+'" = "'+v+'"' for k,v in expected.items())
    return ["/usr/bin/env","-i",*env,"/bin/sh","-c",
            checks+' && exec /tmp/ocic-candidate "$@"',"ocic-private"]


def dry(candidate,v):
    # Validate the native binary on this OS with no routes, no project and a blank HOME.
    args = ["systemd-run","--wait","--pipe","--quiet","--collect"]
    for prop in ("DynamicUser=yes","NoNewPrivileges=yes","PrivateNetwork=yes","PrivateTmp=yes",
                 "PrivateDevices=yes","ProtectSystem=strict","ProtectHome=yes","LimitCORE=0",
                 "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6","IPAddressDeny=any",
                 "MemoryMax=2G","TasksMax=120","RuntimeMaxSec=24s","WorkingDirectory=/tmp",
                 "BindReadOnlyPaths="+str(candidate)+":/tmp/ocic-candidate"):
        args.extend(["-p",prop])
    args += guarded_command(privacy_env())
    require(call(*args,"--version",timeout=30)==(v+" (Claude Code)").encode(),"version-probe")
    flags = call(*args,"--help",timeout=30)
    for flag in (b"--resume",b"--continue",b"--mcp-config",b"--strict-mcp-config",b"--tools"):
        require(flag in flags,"missing-flag")
    require(b"--claudeai" in call(*args,"auth","login","--help",timeout=30),"login-flag")
    probe = args + ["--restricted","--strict-mcp-config","--mcp-config",'{"mcpServers":{}}',
                    "--tools","AskUserQuestion,TaskCreate,TaskUpdate,TaskList,TaskGet,Skill,Agent",
                    "--append-system-prompt","offline check","auth","status","--json"]
    p = sp.run(probe,env=SAFE,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=30)
    require(p.returncode in (0,1) and json.loads(p.stdout).get("loggedIn") is False,"cli-options")


def mounted(dst):
    return any(row.split()[4]==str(dst) for row in Path("/proc/self/mountinfo").read_text().splitlines())


def mount_id(path):
    fd = os.open(path,os.O_PATH|os.O_NOFOLLOW)
    try:
        info = Path("/proc/self/fdinfo",str(fd)).read_text()
        return int(re.search(r"^mnt_id:\s*(\d+)$",info,re.M).group(1))
    finally:
        os.close(fd)


def directory(path):
    info = path.lstat()
    require(stat.S_ISDIR(info.st_mode) and stat.S_IMODE(info.st_mode)==0o700)
    return [info.st_dev,info.st_ino,info.st_uid,info.st_gid,info.st_mode,mount_id(path)]


def overlay(tx,source,dest,label,lock):
    # Retain the lock across the mount syscall even if the supervisor dies.
    sp.run(["mount","-i","--bind",str(source),str(dest)],check=True,timeout=12,
           pass_fds=(lock.fileno(),),env=SAFE,stdin=sp.DEVNULL,stderr=sp.DEVNULL)
    p = tx/(label+".tmp")
    p.write_text(str(mount_id(dest)))
    os.replace(p,tx/label)


def detach(tx,path,label,lock,interrupt=False):
    # Death between mount and recording the ID is covered by the independently
    # recorded source inode. Never remove a subsequent overmount.
    record = tx/label
    require(not record.exists() or int(record.read_text())==mount_id(path),"preserve-mount")
    args = ["/usr/bin/umount","-i","--",str(path)]
    if interrupt:
        require(path==tx/"mock-profile")
        # Kill only the test supervisor while its child still holds the lock.
        sp.Popen(["/usr/bin/python3","-IBS","-c",
                  "import os,sys,time; time.sleep(1); os.execv(sys.argv[1],sys.argv[1:])",*args],
                 pass_fds=(lock.fileno(),),stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL,env=SAFE)
        os._exit(27)
    sp.run(args,check=True,timeout=12,pass_fds=(lock.fileno(),),env=SAFE,
           stdin=sp.DEVNULL,stdout=sp.DEVNULL,stderr=sp.DEVNULL)


def unmask(tx,meta,lock):
    path = Path(meta["profile"])
    if directory(path)!=meta["profile_before"]:
        require(directory(path)[:-1]==meta["mask"][:-1] and directory(tx/"mask")==meta["mask"])
        detach(tx,path,"profile-id",lock)
        require(directory(path)==meta["profile_before"])


def process_id(pid):
    try:
        return Path("/proc",str(pid),"stat").read_text().rsplit(")",1)[-1].split()[19]
    except (FileNotFoundError,ProcessLookupError):
        return ""


def revert(tx,lock):
    # The backing inode stays intact until the Mac has confirmed every check.
    meta = json.loads((tx/"journal").read_text())
    target, candidate = Path(meta["target"]),Path(meta["candidate"])
    if mounted(target):
        require(fileid(target)==meta["new"] and fileid(candidate)==meta["new"],"preserve-change")
        detach(tx,target,"cli-id",lock)
    if fileid(target)==meta["new"] and (tx/"authorized").is_file() and not candidate.exists():
        unmask(tx,meta,lock)
        (tx/"committed").touch()
        return
    require(fileid(target)==meta["old"] and hashfile(target)==meta["before"],"preserve-change")
    unmask(tx,meta,lock)
    if candidate.exists():
        require(fileid(candidate)==meta["new"])
        candidate.unlink()
    (tx/"rolled-back").touch()


def watch(tx,pid,birth,seconds):
    deadline = time.monotonic()+seconds
    while True:
        with exclusive(tx/"lock",True) as lock:
            if (tx/"committed").exists():
                return
            if process_id(pid)!=birth or time.monotonic()>deadline or (tx/"abort").exists():
                (tx/"reverting").touch()
                for _ in range(4):
                    try:
                        revert(tx,lock)
                        return
                    except sp.SubprocessError:
                        time.sleep(.5)
                raise RuntimeError("restore failed")
            (tx/"alive").touch()
        time.sleep(.25)


def active(tx):
    require(not any((tx/f).exists() for f in ("abort","reverting","committed")) and
            abs((tx/"alive").stat().st_mtime-time.time())<4, "guard")


def arm(tx, dst, src, seconds, fault=""):
    require(not mounted(dst) and not dst.is_symlink() and not src.is_symlink())
    before = fileid(dst)
    profile = Path("/run/ocic-identity") if dst in (CLI,GUEST) else tx/"mock-profile"
    if dst not in (CLI,GUEST):
        profile.mkdir(0o700)
        if fault=="death-unmask":
            lower = tx/"test-account"
            lower.mkdir(0o700)
            (lower/"marker").write_bytes(b"still-mounted")
            call("mount","-i","--bind",str(lower),str(profile))
    else:
        import pwd
        require(directory(profile)[2]==pwd.getpwnam("ocic").pw_uid)
    (tx/"mask").mkdir(0o700)
    meta = {"target":str(dst),"candidate":str(src),"old":before,"new":fileid(src),"before":hashfile(dst)}
    meta.update(profile=str(profile),profile_before=directory(profile),mask=directory(tx/"mask"))
    (tx/"journal").write_text(json.dumps(meta))
    (tx/"watch.py").write_bytes(SOURCE)
    (tx/"lock").touch(exist_ok=False)
    pid = os.getpid()
    call("systemd-run","--quiet","--collect","--unit=ocic-revert-"+tx.name,
         "/usr/bin/python3","-IBS",str(tx/"watch.py"),"watch",str(pid),process_id(pid),str(seconds))
    for _ in range(80):
        if (tx/"alive").is_file():
            break
        time.sleep(.1)
    with exclusive(tx/"lock",True) as lock:
        active(tx)
        require(not mounted(dst) and fileid(dst)==before and fileid(src)==meta["new"])
        require(directory(profile)==meta["profile_before"])
        # ocic-host requires an ocic-owned login directory for _login/_guest.
        # A root-only empty overlay blocks those modes without reading the directory.
        overlay(tx,tx/"mask",profile,"profile-id",lock)
        require(directory(profile)[:-1]==meta["mask"][:-1])
        if fault=="death-mask":
            os._exit(27)
        overlay(tx,src,dst,"cli-id",lock)
        require(mounted(dst) and fileid(dst)==meta["new"])
        if fault in ("death-detach","death-unmask"):
            detach(tx,dst,"cli-id",lock)
            if fault=="death-unmask":
                detach(tx,profile,"profile-id",lock,True)
            os._exit(27)
    return meta


def idle():
    require(not (Path("/run/ocic-installing").exists() or mounted(CLI) or mounted(GUEST)), "busy")
    require(shutil.disk_usage("/run").free > 512<<20,"space")
    for unit in ("ocic-order.service","ociexit.service","ociengine.service","ocic-session.scope"):
        require(call("systemctl","show","--value","-p","ActiveState",unit)==b"inactive","busy")


def trial(tx, mode):
    target = tx/"baseline"
    target.write_bytes(b"previous")
    candidate = tx/"candidate"
    candidate.write_bytes(b"new")
    arm(tx,target,candidate,3 if mode=="timeout" else 25,mode)
    require(target.read_bytes()==b"new")
    if mode=="death":
        os._exit(27)
    time.sleep(5)
    require((tx/"rolled-back").is_file() and target.read_bytes()==b"previous" and not mounted(target))
    print("TIMEOUT_OK",flush=True)


def promote(tx,dst,tmp,old,want,meta):
    require(dst in (GUEST,CLI))
    backup=ROOT/(dst.name+".previous")
    scratch=ROOT/("."+tx.name+".backup")
    before=fileid(backup) if os.path.lexists(backup) else None
    def verified():
        require(hashfile(dst)==want and (dst!=CLI or current()==(VERSION,want)))
    verified()
    print("PENDING",flush=True)
    require(select.select([0],[],[],195)[0],"confirmation-timeout")
    require(sys.stdin.buffer.readline(96)==("confirm "+tx.name+"\n").encode(),"confirmation")
    with exclusive(HOST):
        verified()
        require((fileid(backup) if os.path.lexists(backup) else None)==before)
        with exclusive(tx/"lock",True) as lock:
            active(tx)
            require(mounted(dst) and fileid(dst)==meta["new"] and fileid(tmp)==meta["new"])
            (tx/"authorized").touch(exist_ok=False)
            detach(tx,dst,"cli-id",lock)
            require(fileid(dst)==meta["old"] and not mounted(dst) and hashfile(dst)==old)
            if before is None or not os.path.samefile(backup,dst):
                os.link(dst,scratch)
                os.replace(scratch,backup)
            require(fileid(backup)==meta["old"])
            fsyncdir(ROOT)
            unmask(tx,meta,lock)
            os.replace(tmp,dst)
            (tx/"committed").touch()
            fsyncdir(dst.parent)


def stage_guest(tx):
    # Operator-only bridge update. The ordinary automatic path cannot
    # choose filenames, hashes, or the executable used as the release.
    tmp=ROOT/("."+tx.name+".guest")
    n=int(sys.argv[3])
    require(0<n<16<<20 and GUEST.stat().st_dev==ROOT.stat().st_dev)
    with exclusive(HOST):
        idle()
        require(hashfile(GUEST)==PRIOR_GUEST and shutil.disk_usage(ROOT).free>1<<30)
    try:
        print("RECEIVE",flush=True)
        signal.alarm(100)
        with tmp.open("xb") as f:
            while f.tell()<n:
                block=sys.stdin.buffer.read(min(n-f.tell(),1<<20))
                require(block,"unexpected-eof")
                f.write(block)
            f.flush()
            os.fchmod(f.fileno(),0o755)
            os.fsync(f.fileno())
        signal.alarm(0)
        require(hashfile(tmp)==NEXT_GUEST)
        version=call("systemd-run","--wait","--pipe","--quiet","--collect",
            "-p","DynamicUser=yes","-p","PrivateNetwork=yes","-p","PrivateTmp=yes",
            "-p","PrivateDevices=yes","-p","NoNewPrivileges=yes","-p","ProtectHome=yes",
            "-p","ProtectSystem=strict","-p","RuntimeMaxSec=12s","-p","LimitCORE=0",
            "-p","BindReadOnlyPaths="+str(tmp)+":/tmp/ocic-test",
            "/usr/bin/env","-i","HOME=/tmp","PATH=/usr/bin:/bin","/tmp/ocic-test","--version")
        require(version==b"ocic-primary 0.20.0 (protocol 2)")
        with exclusive(HOST):
            idle()
            require(hashfile(GUEST)==PRIOR_GUEST and hashfile(tmp)==NEXT_GUEST)
            meta=arm(tx,GUEST,tmp,240)
        promote(tx,GUEST,tmp,PRIOR_GUEST,NEXT_GUEST,meta)
        print("COMMITTED",flush=True)
    finally:
        if not (tx/"journal").exists():
            tmp.unlink(missing_ok=True)
        elif not (tx/"committed").exists():
            (tx/"abort").touch()


def stage(tx, dry_only):
    version,sha,n = signed(KEY,RAW,SIG,VERSION)
    src = Path("/run/ocic-dist-"+sha+".gz")
    tmp = ROOT/("."+tx.name+".candidate")
    with exclusive(HOST):
        idle()
        prev,old = current()
        require(number(version)>number(prev),"upgrade-only")
        require(shutil.disk_usage(ROOT).free>n+1_500_000_000,"space")
    print("CANDIDATE",flush=True)
    try:
        expand(src,tmp,n,sha)
        dry(tmp,version)
        if dry_only:
            print("PREFLIGHT_OK",flush=True)
            return
        with exclusive(HOST):
            idle()
            require(current()==(prev,old))
            record(sha,RAW,SIG)
            meta=arm(tx,CLI,tmp,240)
        promote(tx,CLI,tmp,old,sha,meta)
        if src.is_file():
            src.unlink()
        print("COMMITTED",flush=True)
    finally:
        if not (tx/"journal").exists():
            tmp.unlink(missing_ok=True)
        elif not (tx/"committed").exists():
            (tx/"abort").touch()


def inactive_result(tx):
    # An old updater could leave just an empty directory before arm().
    # A new uploader holds the directory lock through all staging work.
    # Never infer a commit/rollback from age or from a missing SSH reply.
    if not (tx/"journal").exists():
        fd=os.open(tx,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if time.time()-os.fstat(fd).st_mtime>3600 and not any(tx.iterdir()):
                with exclusive(HOST):
                    idle()
                    if not any(tx.iterdir()):
                        return "missing"
        finally:
            os.close(fd)
    return "unknown"


def classify_account(data):
    if not isinstance(data,dict) or type(data.get("loggedIn")) is not bool:
        return "unknown"
    if data["loggedIn"] is False:
        return "out"
    if data.get("apiKeySource") or data.get("authMethod")!="claude.ai" or data.get("apiProvider")!="firstParty":
        return "provider"
    plan=data.get("subscriptionType")
    return plan.lower() if isinstance(plan,str) and plan.lower() in ("pro","max","ultra","free") else "unknown"


def account_status():
    # Have the official binary inspect its own state, on a read-only mount
    # and without any network route. Only a short enum leaves this process.
    import pwd
    with exclusive(HOST):
        idle()
        profile=Path("/run/ocic-identity")
        if not mounted(profile):
            return "out"
        uid=pwd.getpwnam("ocic").pw_uid
        require(directory(profile)[2]==uid and uid>0)
        require(any(line.split()[4]==str(profile) and line.split()[-3:-1]==["tmpfs","ocic-profile"]
                    for line in Path("/proc/self/mountinfo").read_text().splitlines()))
        current()
        args=["systemd-run","--wait","--pipe","--quiet","--collect"]
        for prop in ("User=ocic","UMask=0077","NoNewPrivileges=yes","PrivateNetwork=yes","PrivateTmp=yes",
                     "PrivateDevices=yes","ProtectSystem=strict","ProtectHome=yes","LimitCORE=0",
                     "RestrictAddressFamilies=AF_UNIX","IPAddressDeny=any","MemoryMax=2G","TasksMax=120",
                     "RuntimeMaxSec=18s","WorkingDirectory=/tmp","ReadOnlyPaths="+str(profile),
                     "BindReadOnlyPaths="+str(CLI)+":/tmp/ocic-candidate"):
            args+=["-p",prop]
        args+=["/usr/bin/env","-i","HOME=/tmp","PATH=/usr/bin:/bin","LANG=C.UTF-8","DISABLE_AUTOUPDATER=1",
               "CLAUDE_CONFIG_DIR="+str(profile),"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
               "/tmp/ocic-candidate","auth","status","--json"]
        proc=sp.run(args,env=SAFE,stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.DEVNULL,timeout=24)
        require(proc.returncode in (0,1) and len(proc.stdout)<=65536)
        state=classify_account(json.loads(proc.stdout))
        require(state=="out" or proc.returncode==0)
        return state


def main():
    os.umask(0o077)
    if sys.argv[1]=="watch":
        require(os.getuid()==0 and re.fullmatch("/run/ocic-up-[0-9a-f]{24}/watch.py",__file__))
        watch(Path(__file__).parent,int(sys.argv[2]),sys.argv[3],int(sys.argv[4]))
        return
    check_host()
    action = sys.argv[1]
    if action=="account":
        print(account_status())
        return
    if action=="idle":
        try:
            with exclusive(HOST):
                idle()
        except (RuntimeError, BlockingIOError) as e:
            if not isinstance(e,BlockingIOError) and str(e)!="busy":
                raise
            print("BUSY")
        else:
            print("IDLE")
        return
    if action=="privacy":
        require(not mounted(CLI) and not mounted(GUEST),"in-progress")
        bridge=hashfile(GUEST)
        require(bridge in (PRIOR_GUEST,NEXT_GUEST),"privacy-bridge")
        v,h=current()
        dry(CLI,v)
        require(not mounted(CLI) and not mounted(GUEST) and hashfile(GUEST)==bridge
                and current()==(v,h),"privacy-changed")
        print(v,h,"PRIVACY_OK",flush=True)
        return
    if action=="current":
        require(not mounted(CLI),"in-progress")
        print(*current(),flush=True)
        return
    tag = sys.argv[2]
    require(re.fullmatch("ocic-up-[0-9a-f]{24}",tag))
    tx = Path("/run")/tag
    if action=="ready":
        active(tx)
        meta = json.loads((tx/"journal").read_text())
        dst=Path(meta["target"])
        require(dst in (CLI,GUEST) and mounted(dst) and fileid(dst)==meta["new"])
        require(mount_id(dst)==int((tx/"cli-id").read_text()))
        require(directory(Path(meta["profile"]))[:-1]==meta["mask"][:-1])
        require(call("systemctl","is-active","ssh.service")==b"active")
        print("READY")
        return
    if action=="result":
        if not os.path.lexists(tx):
            # /run is volatile. No record after a reboot is not a rollback.
            print("missing")
            return
        require(tx.is_dir() and tx.stat().st_uid==0)
        for marker in ("committed","rolled-back","rejected"):
            if (tx/marker).exists():
                if marker=="rolled-back" and (tx/"baseline").exists():
                    meta = json.loads((tx/"journal").read_text())
                    profile = tx/"mock-profile"
                    if (tx/"test-account").is_dir():
                        with exclusive(tx/"lock",True) as lock:
                            if not (tx/"verified-lower").exists():
                                require(directory(profile)==meta["profile_before"] and mounted(profile))
                                require((profile/"marker").read_bytes()==b"still-mounted")
                                detach(tx,profile,"test-id",lock)
                                require(not mounted(profile))
                                (tx/"verified-lower").touch()
                    else:
                        require(directory(profile)==meta["profile_before"])
                    require(not mounted(tx/"baseline") and (tx/"baseline").read_bytes()==b"previous")
                print(marker)
                return
        try:
            require((tx/"journal").is_file())
            active(tx)
        except (OSError,RuntimeError):
            print(inactive_result(tx))
        else:
            print("pending")
        return
    tx.mkdir(mode=0o700)
    if action in ("timeout","death","death-mask","death-detach","death-unmask"):
        trial(tx,action)
    elif action=="guest":
        stage_guest(tx)
    elif action in ("prepare","apply"):
        fd=os.open(tx,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            stage(tx,action=="prepare")
        except BaseException:
            if not (tx/"journal").exists():
                (tx/"rejected").touch(exist_ok=False)
            raise
        finally:
            os.close(fd)
    else:
        sys.exit(1)


try:
    main()
except BlockingIOError:
    print("BUSY",flush=True)
    sys.exit(1)
except BaseException as exc:
    import traceback
    cause = str(exc) if type(exc) is RuntimeError and re.fullmatch("[a-z-]{1,32}",str(exc)) else type(exc).__name__
    print("STOP",cause,traceback.extract_tb(exc.__traceback__)[-1].lineno,flush=True)
    sys.exit(1)
