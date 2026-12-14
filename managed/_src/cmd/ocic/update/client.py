"""Unattended stable channel. Run only on the Mac, outside the Claude session."""
import gzip
import fcntl
import secrets
import stat
import select
import zlib
import contextlib

PROXY = "http://127.0.0.1:1081"
BASE = "https://downloads.claude.ai/claude-code-releases/"
UPDATES = Path.home()/".local/share/ocic-primary-updates"
EXE = Path(sys.argv[1]) if len(sys.argv)>1 else Path.home()/".local/bin/ocic-primary"
MODE = sys.argv[2] if len(sys.argv)>2 else "local-status"
phase = "启动"
known = ""
stable = ""
transaction = ""
outcome = ""
RESULTS = {"committed":"已提交","rolled-back":"已自动撤回","pending":"仍待确认","unknown":"无法核实","rejected":"安装前终止"}
RESULTS["missing"]="主节点无有效事务记录，结果未核实"
FINAL={"committed","rolled-back","rejected"}


def private(path):
    path.mkdir(mode=0o700,exist_ok=True)
    st = path.lstat()
    require(path.resolve()==path and stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid()
            and not st.st_mode & 0o077)
    return path


GOOD = {"无需升级","更新成功","保留已安装的较新版本","有新版，仅检查"}


def receipt():
    p = UPDATES/"release.json"
    try:
        st = p.lstat()
    except FileNotFoundError:
        return {}
    require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid()
            and not st.st_mode&0o077 and st.st_size<4096)
    with os.fdopen(os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as f:
        require(os.path.samestat(os.fstat(f.fileno()),st))
        r = json.loads(f.read(4096))
    require(r["channel"]=="stable" and type(r["time"]) is int and
            re.fullmatch("[a-zA-Z0-9 一-龥·，、]{1,64}",r["result"]))
    if "transaction" in r:
        require(re.fullmatch("ocic-up-[0-9a-f]{24}",r["transaction"]) and r["outcome"] in RESULTS)
    if r["result"] in GOOD:
        r["success"],r["version"]=r["time"],r["current"]
    if r.get("success"):
        number(r["version"])
        require(type(r["success"]) is int)
    return r


@contextlib.contextmanager
def locked(name,wait=False):
    path=UPDATES/name
    fd=os.open(path,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
    with os.fdopen(fd,"rb+") as f:
        st=os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and
                st.st_nlink==1 and not st.st_mode & 0o077)
        fcntl.flock(f,fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        require(os.path.samestat(st,path.lstat()))
        yield


def persist(state,archive=None):
    tmp=None
    try:
        with tempfile.NamedTemporaryFile(dir=UPDATES,mode="w",delete=False) as f:
            tmp=Path(f.name)
            json.dump(state,f)
            f.flush()
            os.fsync(f.fileno())
        if archive is None:
            os.replace(tmp,UPDATES/"release.json")
            tmp=None
        else:
            os.link(tmp,archive,follow_symlinks=False)
        d=os.open(UPDATES,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            os.fsync(d)
        finally:
            os.close(d)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)


def event(label):
    # Stable writers hold stable.lock, including their exception paths.
    # A read-only status process may have resolved the same tag meanwhile.
    with locked("receipt.lock",True):
        old=receipt()
        state=dict(time=int(time.time()),result=label,current=known,channel="stable",candidate=stable)
        if transaction:
            require(re.fullmatch("ocic-up-[0-9a-f]{24}",transaction) and outcome in RESULTS)
            if old.get("transaction")==transaction and old["outcome"] in FINAL:
                require(outcome not in FINAL or outcome==old["outcome"])
                state.update(transaction=transaction,outcome=old["outcome"])
            else:
                require(old.get("transaction") in (None,transaction) or old["outcome"] in FINAL or old["outcome"]=="missing","unresolved")
                if old.get("outcome")=="missing" and old["transaction"]!=transaction:
                    archive=UPDATES/(old["transaction"]+".unverified.json")
                    if not archive.exists():
                        persist(old,archive)
                state.update(transaction=transaction,outcome=outcome)
        elif "transaction" in old:
            state.update(transaction=old["transaction"],outcome=old["outcome"])
        if label in GOOD:
            state.update(success=state["time"],version=known)
        elif old.get("success"):
            state.update(success=old["success"],version=old["version"])
        persist(state)


def refresh():
    # Never hold a lock across SSH. Resolve only the exact observed tag.
    r=receipt()
    if r.get("outcome") not in ("pending","unknown","missing"):
        return r
    tag=r["transaction"]
    result=recovery(tag)
    with locked("receipt.lock",True):
        latest=receipt()
        if latest.get("transaction")==tag and latest["outcome"] not in FINAL:
            if latest["outcome"]!=result:
                latest["outcome"]=result
                if latest["result"]=="正在核验候选版本" and result in FINAL:
                    latest["result"]=RESULTS[result]+" · 已核实事务"
                persist(latest)
        return latest


def schedule():
    label="org.example.ocic-primary.stable"
    job="gui/"+str(os.getuid())+"/"+label
    check=sp.run(["/bin/launchctl","print",job],stdout=sp.PIPE,stderr=sp.DEVNULL,text=True,timeout=6)
    if check.returncode:
        return "未加载" if check.returncode==113 else "无法核实"
    rows=[r.strip() for r in check.stdout.splitlines()]
    program=str(Path.home()/".local/bin/ocic-primary")
    required={"program = "+program,"path = "+str(Path.home()/"Library/LaunchAgents"/(label+".plist")),
              "run interval = 43200 seconds"}
    if not required.issubset(rows) or "arguments = {" not in rows:
        return "入口或调度间隔不符，请检查 launchd"
    i=rows.index("arguments = {")
    if rows[i+1:i+4]!=[program,"_auto","}"]:
        return "调度参数不符，请检查 launchd"
    msg="已加载，每 12 小时检查 stable"
    state=next((x for x in rows if x.startswith("state = ")),"")
    if state=="state = running":
        return msg+" · 正在检查"
    code=next((x.split()[-1] for x in rows if re.fullmatch("last exit code = [0-9]+",x)),"")
    return msg+(" · 上次任务退出码 "+code if code else " · 尚无正常退出记录")


def local_status():
    try:
        print("自动更新 ·",schedule(),flush=True)
    except (OSError,sp.SubprocessError,UnicodeError):
        print("自动更新 · 无法读取本机调度状态",flush=True)
    try:
        r=receipt()
        def stamp(t):
            return time.strftime("%Y-%m-%d %H:%M",time.localtime(t))
        if not r:
            print("本机暂无检查记录",flush=True)
            return
        print("上次检查",stamp(r["time"]),"·",r["result"],flush=True)
        if "transaction" in r:
            print("事务记录",r["transaction"],"·",RESULTS[r["outcome"]],flush=True)
        if r.get("success"):
            print("上次核实",stamp(r["success"]),"· 主节点版本记录",r["version"],flush=True)
            if time.time()-r["success"]>86400:
                print("超过 24 小时未成功核实，请运行 ocic-primary update --check",flush=True)
    except Exception:
        print("本机记录无法核实，请运行 ocic-primary update --check",flush=True)


def fetch(url,limit,seconds=22,dest=None):
    cmd = ["/usr/bin/curl","-q","--proto","=https","--noproxy","","-x",PROXY,
           "--fail","--silent","--connect-timeout","12","--max-time",str(seconds),
           "--max-filesize",str(limit)]
    with tempfile.TemporaryFile() if dest is None else contextlib.nullcontext(dest) as f:
        sp.run(cmd+[url],check=True,stdin=sp.DEVNULL,stdout=f,stderr=sp.DEVNULL,timeout=seconds+5)
        require(0<f.tell()<=limit)
        if dest is None:
            f.seek(0)
            return f.read(limit+1)


def route():
    for url in ("https://api.ipify.org/","https://checkip.amazonaws.com/"):
        require(fetch(url,80).strip()==APPROVED,"route")


def host_source(raw=b"",sig=b""):
    return (TRUST+b"\nKEY="+repr(KEY).encode()+b"\nRAW="+repr(raw).encode()+b"\nSIG="+repr(sig).encode()+
            b"\nVERSION="+repr(stable).encode()+b"\n"+HOST_PY)


@deadline(84)
def remote(action,tag="",code=0):
    # Retry only an empty SSH transport failure for a read-only version
    # lookup. Never retry an authorization, state change or malformed result.
    for attempt in range(2):
        p=None
        try:
            p=connect(host_source(),action,tag)
            reply=p.communicate(timeout=70)[0]
            if not (action=="current" and not tag and not code and attempt==0 and p.returncode==255 and not reply):
                require(p.returncode==code and len(reply)<=512,"management")
                return reply.decode().strip()
        except BrokenPipeError:
            if action!="current" or tag or code or attempt:
                raise
        finally:
            if p is not None:
                terminate(p)
        time.sleep(1)
    raise RuntimeError("management")


def privacy():
    global phase
    phase="主节点隐私预检"
    ver,sha,marker=remote("privacy").split()
    number(ver)
    require(re.fullmatch("[a-f0-9]{64}",sha) and marker=="PRIVACY_OK","privacy")
    print("主节点隐私预检通过 ·",ver,"· 已核对桥接摘要、隔离环境变量、空白身份与官方 CLI。未检查个人账号设置或实际遥测。",flush=True)
    return ver,sha


def inspect():
    ver,sha = remote("current").split()
    number(ver)
    require(re.fullmatch("[a-f0-9]{64}",sha))
    return ver,sha


def recovery(tag):
    # Never repeat activation or send another confirmation on a lost reply.
    require(re.fullmatch("ocic-up-[0-9a-f]{24}",tag))
    try:
        result=remote("result",tag)
        if result in RESULTS:
            return result
    except Exception:
        pass
    return "unknown"


def pack(version,n,sha):
    cache = private(UPDATES/"stable")
    packed = cache/(sha+".gz")
    for old in cache.glob("*.gz"):
        if old!=packed and re.fullmatch("[0-9a-f]{64}[.]gz",old.name):
            s = old.lstat()
            require(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid())
            old.unlink()
    if os.path.lexists(packed):
        st = packed.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_nlink==1 and st.st_uid==os.getuid() and not st.st_mode&0o077)
        valid = False
        try:
            h = hashlib.sha256()
            total = 0
            with os.fdopen(os.open(packed,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK),"rb") as raw, gzip.GzipFile(fileobj=raw) as f:
                require(os.path.samestat(st,os.fstat(raw.fileno())))
                for block in iter(lambda:f.read(1<<20),b""):
                    total += len(block)
                    if total>n:
                        break
                    h.update(block)
            valid = total==n and h.hexdigest()==sha
        except (gzip.BadGzipFile,EOFError,zlib.error):
            pass
        require(os.path.samestat(st,packed.lstat()))
        if valid:
            return packed
        packed.unlink()
    # Unlinked download. A crash during compression leaves at most one
    # digest-named object, revalidated under stable.lock before any transfer.
    require(shutil.disk_usage(cache).free>2*n+(512<<20),"space")
    with tempfile.TemporaryFile(dir=cache) as src:
        fetch(BASE+version+"/linux-arm64/claude",n,900,src)
        require(src.tell()==n,"size")
        src.seek(0)
        h=hashlib.sha256()
        for block in iter(lambda:src.read(1<<20),b""):
            h.update(block)
        require(h.hexdigest()==sha,"digest")
        src.seek(0)
        with os.fdopen(os.open(packed,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:
            with gzip.GzipFile(filename="",fileobj=f,mode="wb",compresslevel=2,mtime=0) as z:
                shutil.copyfileobj(src,z,1<<20)
            f.flush()
            os.fsync(f.fileno())
    return packed


def nonce():
    return "ocic-up-"+secrets.token_hex(12)


def trial():
    tag = nonce()
    remote("death",tag,27)
    for _ in range(4):
        time.sleep(1)
        if remote("result",tag)=="rolled-back":
            break
    else:
        raise RuntimeError("watchdog")
    require(remote("timeout",nonce())=="TIMEOUT_OK","watchdog")


def test(exe,cmd,words):
    p = sp.run([str(exe),cmd],stdin=sp.DEVNULL,stdout=sp.PIPE,stderr=sp.STDOUT,timeout=88)
    require(p.returncode==0 and all(w.encode() in p.stdout for w in words),"verification")


def line(p):
    result = p.stdout.readline(190).strip()
    if result==b"BUSY" or result.startswith(b"STOP busy "):
        raise BlockingIOError()
    return result


@deadline(350)
def activate(src,tag):
    global phase
    p = connect(src,"apply",tag)
    try:
        if line(p)!=b"CANDIDATE":
            raise RuntimeError("preflight")
        phase = "隔离候选校验"
        require(line(p)==b"PENDING","pending")
        print("候选通过断网自检，正在核验正式 PTY、Mac MCP 和受控出口",tag,flush=True)
        phase = "正式入口和 MCP"
        test(EXE,"probe",[stable+" (Claude Code)","官方 CLI 已连接 Mac MCP"])
        phase = "固定出口和 TLS"
        test(EXE,"egress",["Anthropic TLS 已验证","出口持续检查通过"])
        phase = "管理链路确认"
        require(remote_confirm(tag),"communication")
        if MODE=="_stage-update":
            print("TESTED_PENDING",tag,flush=True)
            require(select.select([0],[],[],75)[0] and sys.stdin.readline().strip()==tag,"operator")
        p.stdin.write(("confirm "+tag+"\n").encode())
        p.stdin.flush()
        require(line(p)==b"COMMITTED" and p.wait(timeout=20)==0,"commit")
    finally:
        terminate(p)


def remote_confirm(tag):
    p = connect(host_source(),"ready",tag)
    try:
        out = p.communicate(timeout=28)[0]
        return p.returncode==0 and out.strip()==b"READY"
    finally:
        terminate(p)


def run():
    global known,stable,phase,transaction,outcome
    require(sys.platform=="darwin" and os.getuid()!=0 and EXE.resolve()==EXE)
    st = EXE.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode & 0o022)
    if MODE=="account":
        state=remote("account")
        result={"out":"尚未登录或内存身份已失效","provider":"非 Claude.ai 个人订阅或存在 API Key，已拒绝",
                "unknown":"官方返回的订阅状态未识别","free":"Free，未满足订阅条件",
                "pro":"Claude.ai Pro","max":"Claude.ai Max","ultra":"Claude.ai Ultra"}
        require(state in result)
        print("主节点 CLI · "+result[state]+" · 只读离线核对，未核验有效额度或额外付费开关", flush=True)
        if state not in ("pro","max","ultra"):
            print("请由本人使用 ocic-primary login --browser 完成官方授权。网页登录与 CLI 分开。",flush=True)
            sys.exit(3)
        return
    if MODE=="privacy":
        privacy()
        return
    private(UPDATES)
    if MODE in ("status","local-status"):
        if MODE=="status":
            try:
                refresh()
            except Exception:
                print("无法刷新本机事务记录",flush=True)
        local_status()
        if MODE=="local-status":
            print("仅显示本机记录，未连接主节点",flush=True)
            return
        known,_=inspect()
        print("主节点 Claude Code",known,"· 当前程序摘要已核对",flush=True)
        return
    with locked("stable.lock"):
        try:
            update(st)
        except BlockingIOError:
            if stable and MODE in ("_auto","update","_stage-update"):
                event("有活跃会话或更新任务，本次推迟")
            raise
        except Exception:
            if MODE!="--check":
                try:
                    event(failure())
                except Exception:
                    print("未能保存新回执，已保留既有记录",flush=True)
            raise


def failure():
    return (RESULTS[outcome] if transaction else "未确认更新")+" · "+phase


def update(st):
    global known,stable,phase,transaction,outcome
    phase = "主节点版本与签名"
    known,old=privacy()
    print("主节点 Claude Code",known,"· 当前程序摘要已核对",flush=True)
    phase = "Mac 固定出口检查"
    route()
    phase = "官方稳定版清单"
    v = fetch(BASE+"stable",48).decode("ascii").strip()
    number(v)
    raw = fetch(BASE+v+"/manifest.json",65535)
    sig = fetch(BASE+v+"/manifest.json.sig",8191)
    phase = "官方签名检查"
    stable,sha,n = signed(KEY,raw,sig,v)
    print("官方 stable",stable,"· 发布签名通过",flush=True)
    if number(v)<=number(known):
        require(v!=known or sha==old,"digest")
        event("无需升级" if v==known else "保留已安装的较新版本")
        print("无需升级，未改变当前版本")
        return
    if MODE=="--check":
        event("有新版，仅检查")
        print("有新版，仅检查，未安装")
        return
    if MODE=="_auto":
        require(EXE==Path.home()/".local/bin/ocic-primary")
    phase = "核对上次更新事务"
    require(refresh().get("outcome") not in ("pending","unknown"),"unresolved")
    phase = "检查空闲窗口"
    with EXE.open("rb") as gate:
        fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if remote("idle")!="IDLE":
            raise BlockingIOError()
    phase = "下载和摘要校验"
    packed = pack(v,n,sha)
    phase = "SSH 传送签名版本"
    upload(packed,sha)
    phase = "回滚守护试验"
    trial()
    with EXE.open("rb") as gate:
        fcntl.flock(gate,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(os.path.samestat(st,EXE.stat()))
        phase = "空闲与准入检查"
        tag = nonce()
        transaction,outcome=tag,"pending"
        event("正在核验候选版本")
        try:
            activate(host_source(raw,sig),tag)
        except BlockingIOError:
            outcome=recovery(tag)
            raise
        except Exception:
            time.sleep(2)
            outcome=recovery(tag)
            require(outcome=="committed","recovery")
        outcome="committed"
        phase = "核对已确认版本"
        require(inspect()==(stable,sha),"version")
        known = stable
        event("更新成功")
        packed.unlink(missing_ok=True)
        print("主节点更新成功",known,"· 上一版已保留",flush=True)


if __name__=="__main__":
    try:
        os.umask(0o077)
        run()
    except BlockingIOError:
        print("当前有活跃会话或更新任务，本次推迟",flush=True)
        sys.exit(0 if MODE=="_auto" else 1)
    except Exception:
        if MODE=="account":
            print("无法安全读取 CLI 授权状态。请核对 SSH、会话占用或官方状态格式。",flush=True)
            sys.exit(1)
        if MODE=="privacy":
            print("主节点隐私预检未通过。请检查 SSH、桥接版本或升级状态，未登录或改动配置。",flush=True)
            sys.exit(1)
        if MODE in ("status","local-status"):
            print("未能核实当前状态，请检查本机记录、主节点 SSH 或是否正在升级。未修改云端。",flush=True)
            sys.exit(1)
        print(failure()+"。请用 ocic-primary status 核对主节点当前版本。",flush=True)
        sys.exit(1)
