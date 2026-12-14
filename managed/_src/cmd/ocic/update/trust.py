"""Anthropic's public release key, independently matched to the setup documentation."""
import base64
import hashlib
import json
from pathlib import Path
import re
import subprocess as sp
import sys
import tempfile

FPR = "31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE"
RELEASE_RING_SHA256 = "0e122272125dd4bed96be0034cd95c84e9db07b4cf9bcddbe7c3ae01f3580646"
ORIGINAL = "55cdb8e162d190432696ea54010e0fca2e18d06fa7a7127fd563b9ffd4f22624"
ORIGINAL_VERSION = "2.1.316"


def require(condition, message="validation"):
    if not condition:
        raise RuntimeError(message)


def hashfile(p):
    h = hashlib.sha256()
    with p.open("rb") as f:
        for data in iter(lambda:f.read(1<<20), b""):
            h.update(data)
    return h.hexdigest()


def number(version):
    require(isinstance(version, str) and re.fullmatch(r"[1-9]\d{0,3}\.(0|[1-9]\d{0,3})\.(0|[1-9]\d{0,5})", version), "version")
    return tuple(map(int, version.split(".")))


def signed(key, raw, sig, expected=None):
    require(hashlib.sha256(key).hexdigest()==RELEASE_RING_SHA256, "release-key")
    require(0 < len(raw) < 65536 and 0 < len(sig) < 8192, "manifest-size")
    gpg = "/opt/homebrew/bin/gpgv" if sys.platform=="darwin" else "/usr/bin/gpgv"
    with tempfile.TemporaryDirectory() as d:
        keyring = Path(d)/"release.gpg"
        keyring.write_bytes(key)
        (Path(d)/"manifest.sig").write_bytes(sig)
        (Path(d)/"manifest.json").write_bytes(raw)
        v = sp.run([gpg, "--homedir", d, "--keyring", str(keyring), "--status-fd", "1",
                    "manifest.sig","manifest.json"], cwd=d, stdin=sp.DEVNULL, stdout=sp.PIPE,
                   stderr=sp.DEVNULL, timeout=18, env={"PATH":"/usr/bin:/bin","LANG":"C"})
        valid = [x.split() for x in v.stdout.decode("ascii","replace").splitlines()
                 if x.startswith("[GNUPG:] VALIDSIG ")]
        require(v.returncode==0 and len(valid)==1 and valid[0][2]==FPR
                and valid[0][-1]==FPR and valid[0][9] in ("8","9","10"), "signature")
    m = json.loads(raw)
    version = m["version"]
    number(version)
    require(expected is None or version==expected, "version-mismatch")
    plat = m["platforms"]["linux-arm64"]
    require(plat.get("binary")=="claude" and re.fullmatch("[0-9a-f]{64}", plat["checksum"]) and
            type(plat["size"]) is int and 1<<20 <= plat["size"] <= 600<<20, "manifest")
    return version, plat["checksum"], plat["size"]
