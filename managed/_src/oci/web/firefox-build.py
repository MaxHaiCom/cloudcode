"""Generate a second, hash-bound browser supervisor from the same transport.
The browser and profile have their own UID. One host lock and one pair of
transient unit names ensure the original status and teardown cover either.
"""
import hashlib
import json
from pathlib import Path

HERE=Path(__file__).resolve().parent
ROOT="/opt/ocic-firefox-014"
POLICY="os/usr/lib/firefox-esr/distribution/policies.json"

def build(directory, gate_sha):
    def digest(p):
        return hashlib.sha256(p.read_bytes()).hexdigest()
    def change(old,new):
        nonlocal src
        if src.count(old)!=1:raise RuntimeError("review supervisor: "+old)
        src=src.replace(old,new)
    src=(HERE/"control.py").read_text()
    change('ROOT=Path("/opt/ocic-browser-013")','ROOT=Path("'+ROOT+'")')
    change('ROOT/"lock"','Path("/opt/ocic-browser-013/lock")')
    change('mode in ("check","view","login","status","backup")','mode in ("check","view","status")')
    change('for uid in (828,829):','for uid in (828,829,834):')
    change('st.st_uid==828 and st.st_gid==828','st.st_uid==834 and st.st_gid==834')
    change('"--bridge-uid","828"','"--bridge-uid","834"')
    change('"--reuid=828"','"--reuid=834"')
    change('"--regid=828","--clear-groups","/usr/bin/python3"','"--regid=834","--groups=828","--no-new-privs","/usr/bin/python3"')
    change('if mode in ("view","login"):props','if mode=="view":props')
    # Firefox ESR content processes can exceed 300 threads on a single page.
    change('"TasksMax=300"', '"TasksMax=768"')
    src=src[:src.index("def backup():")]+src[src.index("def main(mode):"):]
    change('    if mode=="backup":\n        backup();return\n','')
    session=HERE/"firefox-session.py"
    policy=HERE/"firefox-policy.json"
    json.loads(policy.read_bytes())
    compile(session.read_bytes(),str(session),"exec")
    pins={"os/opt/desktop.py":digest(session),"webgate":gate_sha,POLICY:digest(policy)}
    change("PINS=None","PINS="+json.dumps(pins))
    path=directory/"firefox-control.py"
    compile(src,str(path),"exec")
    path.write_text(src)
    return digest(path)
