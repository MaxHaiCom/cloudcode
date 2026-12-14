"""Generate a pinned one-window service. Reuse the audited Chromium gate and image."""
from pathlib import Path
import hashlib
import json

HERE=Path(__file__).resolve().parent
WEB=HERE.parent/"web"
BASE="/opt/ocic-app-015"
DIRECT="/opt/ocic-direct-018"
GATEWAY="/opt/ocic-direct-017/webgate"
MANAGED="/etc/chromium/policies/managed/restrict.json"
# Never silently replace an updated baseline. Review it before repinning.
BASE_POLICY="REBUILD_PIN_018"
BROWSER_GATE="REBUILD_PIN_019"

def one(text, before, after):
    if text.count(before)!=1:raise RuntimeError("review map integration: "+before)
    return text.replace(before,after)

def emit(path, text):
    compile(text,str(path),"exec")
    path.write_text(text)
    return hashlib.sha256(text.encode()).hexdigest()

def build(out):
    policy=(HERE/"restrict.json").read_bytes()
    json.loads(policy)
    digest=hashlib.sha256(policy).hexdigest()
    (out/"map-restrict.json").write_bytes(policy)
    privacy=one((HERE/"privacy.in").read_text(),"POLICY_SHA",digest)
    desktop=(WEB/"desktop.py").read_text()
    desktop=one(desktop,"    def fresh(name, site):",privacy+"\n    def fresh(name, site):")
    a=desktop.index('    screen=child(')
    b=desktop.index('    proxy=child(',a)
    c=desktop.index('    gui=child(',b)
    trailer=desktop[desktop.index("try:\n    main(*sys.argv[1:])"):]
    trailer=one(trailer,"    pass\nexcept Exception as e:",'    if sys.argv[1]=="check":sys.exit(1)\nexcept Exception as e:')
    session=(desktop[:a]+(HERE/"display.in").read_text().rstrip()+"\n"+desktop[b:c]+
             (HERE/"application.in").read_text().rstrip()+"\n"+(HERE/"stream.py").read_text()+"\n"+trailer)
    pins={DIRECT+"/session.py":emit(out/"map-session.py",session),GATEWAY:BROWSER_GATE,
          DIRECT+"/restrict.json":digest,"os"+MANAGED:BASE_POLICY,
          BASE+"/extra/usr/bin/Xvfb":"REBUILD_PIN_020",
          BASE+"/extra/usr/bin/xclip":"REBUILD_PIN_021"}
    src=(WEB/"control.py").read_text()
    src=one(src,'mode in ("check","view","login","status","backup")','mode in ("check","view")')
    src=src[:src.index("def backup():")]+src[src.index("def main(mode):"):]
    src=one(src,'    if mode=="backup":\n        backup();return\n','')
    src=one(src,'if mode in ("view","login"):props','if mode=="view":props')
    src=one(src,'"TasksMax=300"','"TasksMax=768"')
    src=one(src,'"BindReadOnlyPaths="+str(GATE),','"BindReadOnlyPaths="+str(GATE),'+
            '"BindReadOnlyPaths='+BASE+'/extra:/opt/map '+DIRECT+'/session.py:/opt/desktop.py '+
            DIRECT+'/restrict.json:'+MANAGED+'",')
    src=one(src,'    for name, sha in PINS.items():','''    for name, sha in PINS.items():
        path=ROOT/name
        check(path.resolve()==path and path.stat().st_uid==0 and not path.stat().st_mode&0o022)''')
    src=one(src,'str(ROOT/"webgate")',json.dumps(GATEWAY))
    src=one(src,'PINS=None','PINS='+json.dumps(pins))
    return emit(out/"map-control.py",src)
