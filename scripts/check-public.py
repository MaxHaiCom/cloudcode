#!/usr/bin/env python3
"""Review the entire index, including previously tracked files. No values in errors."""
import ipaddress
from pathlib import PurePosixPath
import re
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args])


def permitted(name):
    p = PurePosixPath(name)
    if name in {".gitignore", "go.mod", "go.sum", "LICENSE", "NOTICE", "managed/common.txt",
                "managed/_src/oci/map/restrict.json", "managed/_src/oci/web/firefox-policy.json",
                "scripts/verify", "scripts/check-public.py", "managed/_src/oci/ocic-fleet",
                "managed/_src/oci/security-check", "managed/_src/oci/host/ocic-host",
                "managed/_src/oci/host/ocic-ssh"}:
        return True
    if any(piece.startswith(".") for piece in p.parts):
        return False
    if p.suffix == ".md":
        return len(p.parts) == 1 or p.parts[0] in {"docs", "managed"}
    return p.parts[0] in {"cmd", "internal", "managed"} and p.suffix in {
        ".go", ".py", ".js", ".cjs", ".swift", ".conf", ".in", ".sh", ".html"}


def problems(name, data):
    if not permitted(name):
        yield "unreviewed file type"
    if b"\0" in data or len(data) > 512 * 1024:
        yield "binary or oversized"
        return
    try:
        body = data.decode("utf8")
    except UnicodeError:
        yield "non-UTF8"
        return
    for n, line in enumerate((name + "\n" + body).splitlines()):
        for label, pattern in [
            ("personal directory", r"/Users/[\w.-]+/|[a-z]:\\Users\\[\w.-]+\\"),
            ("cloud identifier", r"\bocid1[.][a-z0-9]+[.]"),
            ("private material", r"^-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----"),
            ("ssh identity", r"ssh-(?:rsa|ed25519)\s+AAAA[A-Za-z0-9+/]{30}"),
            ("email", r"[\w.+-]+@[\w.-]+\.(?:com|net|org|edu|io|co|me|cn)\b"),
            ("session link", r"https?://(?:www\.)?claude\.ai/(?:chat|oauth|project)/[\w-]{8,}"),
        ]:
            if re.search(pattern, line, re.I):
                yield f"line {n} {label}"
        for match in re.finditer(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", line):
            try:
                ip = ipaddress.IPv4Address(match[0])
            except ValueError:
                continue
            if ip.is_global and not ip.is_multicast and str(ip) not in {
                "1.1.1.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "192.0.0.9", "192.88.99.0"}:
                yield f"line {n} public IP"


def main():
    records = git("ls-files", "--stage", "-z").rstrip(b"\0").split(b"\0")
    errors = 0
    for record in records:
        meta, raw = record.split(b"\t", 1)
        mode, oid, stage = meta.split()
        if mode not in {b"100644", b"100755"} or stage != b"0":
            raise SystemExit("Refusing non-regular file or unresolved merge")
        name = raw.decode("utf8")
        for reason in problems(name, git("cat-file", "blob", oid)):
            print(f"{name!r} {reason}", file=sys.stderr)
            errors += 1
    print(f"Reviewed {len(records)} staged files, {errors} flags")
    return int(errors != 0)


if __name__ == "__main__":
    sys.exit(main())
