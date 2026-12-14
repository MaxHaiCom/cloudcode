#!/usr/bin/env python3
"""Assemble the managed sources OUTSIDE this checkout. Never reads a live profile."""
from pathlib import Path
import argparse
import hashlib
import os
import re
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent


def prepare(dst):
    dst = dst.resolve()
    if dst == ROOT or ROOT in dst.parents:
        raise ValueError("choose a new directory outside the checkout")
    # mkdir must fail if a directory, file or symlink already exists there.
    dst.mkdir(mode=0o700)
    for name in ["go.mod", "go.sum", "LICENSE", "NOTICE"]:
        shutil.copyfile(ROOT/name, dst/name)
    for base, target in [(ROOT/"internal", dst/"internal"), (HERE/"_src", dst)]:
        for f in sorted(base.rglob("*")):
            if f.is_symlink():
                raise ValueError("symlink in sources")
            if not f.is_file() or "__pycache__" in f.parts:
                continue
            path = target/f.relative_to(base)
            path.parent.mkdir(parents=True, exist_ok=True)
            text = f.read_text()
            # Reproducible *non-live* placeholders exercise the full comparison
            # and length checks. No private site binaries are used to derive them.
            text = re.sub(r"REBUILD_PIN_[0-9]{3}", lambda m: hashlib.sha256(
                ("offline reference/" + m[0]).encode()).hexdigest(), text)
            if base == ROOT/"internal":
                text = legacy_names(text)
            if path.suffix == ".py":
                compile(text, str(path), "exec")
            path.write_text(text)
    client = dst/"cmd/ocic"
    for name in (HERE/"common.txt").read_text().splitlines():
        if not re.fullmatch(r"[a-z0-9_]+[.]go", name):
            raise ValueError("invalid common source name")
        src = ROOT/"cmd/cloudcode"/name.replace("ocic_test.go", "cloudcode_test.go")
        with (client/name).open("x") as f:
            f.write(legacy_names(src.read_text()))
    # No fake key or substitute browser archive. The public build cannot
    # address a live site or start the deployment and updater commands.
    rewrite(client/"release.go", "update/*.py update/anthropic.gpg", "update/*.py")
    rewrite(client/"browser.go", "//go:embed novnc-1.6.0.zip", "// Site build embeds the reviewed viewer here.")
    entry = "func main() {"
    rewrite(client/"main.go", entry, entry+'''
    if len(os.Args)!=2 || (os.Args[1]!="demo" && os.Args[1]!="--help" && os.Args[1]!="--version"){
        fmt.Fprintln(os.Stderr,"managed reference build requires a provisioned site")
        os.Exit(2)
    }''')
    print("Prepared offline managed reference. Live entry points disabled.")


def legacy_names(text):
    return (text.replace("cloudcode", "ocic").replace("CLOUDCODE", "OCIC")
            .replace("MaxHaiCom/ocic/", "MaxHaiCom/cloudcode/"))


def rewrite(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise ValueError("unexpected managed source layout")
    path.write_text(text.replace(old, new))


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    prepare(parser.parse_args().out)
