"""First installation of the signed CLI, gateway and engine as one rollback unit."""
import gzip
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import stat
import tempfile

R = Path(__file__).resolve().parent
LIB = "/usr/local/libexec/"
UNITS = "/etc/systemd/system/"
DROP = UNITS + "ociexit.service.d"
KEYS = ("manifest.json", "manifest.sig", "release.gpg")
PINS = {
    "ocic": "REBUILD_PIN_012",
    "ocic-host": "REBUILD_PIN_013",
    "ocic-ssh": "REBUILD_PIN_016",
    "ociexit": "REBUILD_PIN_004",
    "oci-sing-box": "REBUILD_PIN_010",
    "ociengine": "REBUILD_PIN_009",
    "ociexit.service": "REBUILD_PIN_006",
    "ociengine.service": "REBUILD_PIN_008",
    "10-ociengine.conf": "REBUILD_PIN_007",
    "egress.env": "REBUILD_PIN_005",
}


def extract(src, dst, limit):
    s = src.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid or s.st_mode & 0o077 or s.st_nlink != 1:
        raise RuntimeError("invalid staged file")
    opener = gzip.open if src.suffix == ".gz" else open
    with opener(src, "rb") as f, dst.open("xb") as out:
        while chunk := f.read(1 << 20):
            if out.tell() + len(chunk) > limit:
                raise RuntimeError("oversized staged file")
            out.write(chunk)


def prepare(stage, g, dirs, sources):
    check, call = g["check"], g["call"]
    trust = runpy.run_path(str(R/"trust.py"))
    version, digest, size = trust["signed"]((R/"release.gpg").read_bytes(),
        (R/"manifest.json").read_bytes(), (R/"manifest.sig").read_bytes(), "2.1.332")
    check(os.uname().nodename == "example-primary")
    check(call("findmnt", "-no", "FSTYPE", "-T", str(stage)).strip() == "tmpfs")
    extract(stage/"cli.gz", R/"claude", size)
    extract(stage/"oci-sing-box", R/"oci-sing-box", 100 << 20)
    check((R/"claude").stat().st_size == size and trust["hashfile"](R/"claude") == digest)
    for name, pin in PINS.items():
        check(trust["hashfile"](R/name) == pin, "unexpected " + name)
    compile((R/"oci-order").read_bytes(), "oci-order", "exec")
    receipt = LIB+"ocic-assets/signed-"+digest
    extra = {LIB+k:(k, 0o755) for k in ("oci-order", "ociengine", "oci-sing-box")}
    extra[UNITS+"ociengine.service"] = ("ociengine.service", 0o644)
    extra[DROP+"/10-ociengine.conf"] = ("10-ociengine.conf", 0o644)
    for name in KEYS:
        extra[receipt+"/"+name] = (name, 0o600)
    for path in [DROP, receipt, *extra, "/etc/systemd/system/ociengine.service.d",
                 "/run/oci-approval", "/run/ocic-installing", "/run/oci-private"]:
        check(not os.path.lexists(path), "destination exists")
    check(call("systemctl","show","ociengine","-p","LoadState","--value").strip()=="not-found")
    with tempfile.TemporaryDirectory(prefix=".ocic-preflight-", dir="/usr/local") as d:
        base = Path(d)
        for name in ("ociexit", "ociengine"):
            shutil.copyfile(R/name, base/name)
            (base/name).chmod(0o755)
            unit = name+".service"
            (base/unit).write_text((R/unit).read_text().replace(LIB+name, str(base/name)))
        (base/"ociexit.service.d").mkdir()
        shutil.copyfile(R/"10-ociengine.conf", base/"ociexit.service.d/10-ociengine.conf")
        call("systemd-analyze","verify","--man=no",str(base/"ociexit.service"),str(base/"ociengine.service"))
    dirs.extend([DROP, receipt])
    sources.update(extra)
    (R/"additional-absent.json").write_text(g["json"].dumps([DROP, receipt, *extra]))
    return digest


def locked(g):
    def prop(unit, key):
        return g["call"]("systemctl","show",unit,"-p",key,"--value").strip()
    for unit in ("ociengine", "ociexit"):
        g["check"](prop(unit,"ActiveState") == "inactive" and prop(unit,"UnitFileState") == "static")
    g["check"](prop("ociengine","StopWhenUnneeded") == "yes" and not prop("ociengine","DropInPaths"))
    g["check"](prop("ociexit","DropInPaths") == DROP+"/10-ociengine.conf")
    for k in ("After","BindsTo"):
        g["check"]("ociengine.service" in prop("ociexit", k).split())
    g["check"](not any(os.path.lexists(p) for p in ("/run/oci-approval","/run/oci-private","/run/ociexit")))
