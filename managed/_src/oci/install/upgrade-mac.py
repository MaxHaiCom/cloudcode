#!/usr/bin/python3 -IBS
"""Upgrade only the Mac ocic-primary executable after real SSH and rollback trials."""
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess as sp
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
helpers = runpy.run_path(str(HERE / "deploy.py"))
require = helpers["require"]


def verify(path, digest):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.getuid()
            and st.st_mode & 0o122 == 0o100 and path.resolve() == path, "unexpected executable")
    require(hashlib.sha256(path.read_bytes()).hexdigest() == digest, "digest changed")


def test(exe, root, version):
    run = helpers["output"]
    run([str(exe), "--version"], root, contains=version)
    run([str(exe), "doctor"], root, contains="专用 SSH 客户端预检通过")
    run([str(exe),"privacy"],root,contains="主节点隐私预检通过")
    run([str(exe),"audit"],root,contains="本项目暂无本机授权记录")
    run([str(exe), "status"], root, contains="主节点 Claude Code")
    run([str(exe), "status", "--local"],root,contains="已加载，每 12 小时检查 stable")
    selection=run([str(exe),"plan","--dev","--scope","feature"],root,contains="feature/main.go")
    require("ignored.go" not in selection and "sample.go" not in selection,"scope or ignore mismatch")
    run([str(exe), "plan", "--dev"], root, contains="开发模式")
    survey=run([str(exe),"plan","--dev","--read-only"],root,contains="只读审阅")
    require("允许写入 0 个" in survey,"read-only plan")
    run([str(exe),"plan","--dev","--read-only","--edit","sample.go"],root,1,"参数不合法")
    run([str(exe),"changes"],root,contains="暂无写入前备份")
    run([str(exe), "demo"], root, contains="临时样例通过")
    run([str(exe), "sessions", "--verify"], root, contains="本项目暂无已保存会话")
    run([str(exe), "sessions", "--previous"], root, 1, "没有可用的本机恢复副本")
    run([str(exe), "sessions", "--capacity"], root, 1, "本项目暂无已保存会话")
    run([str(exe), "check", "sample.json"], root, contains="语法通过")
    run([str(exe), "check", "bad.json"], root, 1, "语法错误")
    run([str(exe), "plan", "--file", "sample.json"], root, contains="只读")
    run([str(exe), "plan", "--tree", ".", "--edit", "sample.go"], root, contains="允许写入 1 个")
    run([str(exe), "plan", "--file", "absent.go"], root, 1, "授权路径缺失")
    run([str(exe), "preview", "sample.html"], root, contains='"viewport":1280')
    run([str(exe), "git", "--file", "sample.go"], root, contains='"worktree":"untracked"')
    run([str(exe), "test", "python", "--file", "test_sample.py"], root, contains='"passed":true')
    run([str(exe), "test", "go", "--file", "sample.go", "--file", "sample_test.go"], root, contains='"passed":true')
    run([str(exe), "save", "unsafe", "--file", "sample.go", "--test", "go"],root,1,"参数不合法")
    run([str(exe), "peer", "--file", "sample.go", "--peer-review", "review.json"], root, contains="独立评审校验通过")
    run([str(exe), "probe"], root, contains="官方 CLI 已连接 Mac MCP")
    run([str(exe), "egress"], root, contains="出口持续检查通过")


def install(source, current, target):
    dest = Path.home() / ".local/bin/ocic-primary"
    helpers["check_admin"]()
    verify(dest, current)
    verify(source, target)
    require(shutil.which("ocic-primary") and os.path.samefile(shutil.which("ocic-primary"), dest), "wrong path")
    require(dest.parent.resolve() == dest.parent and dest.parent.stat().st_uid == os.getuid()
            and not dest.parent.stat().st_mode & 0o022, "unsafe parent")
    version = "ocic-primary 0.20.0 (protocol 2)"
    with tempfile.TemporaryDirectory(prefix="ocic-accept-") as d:
        sample = Path(d).resolve()
        (sample/"sample.json").write_text('{"fixture":true}\n')
        (sample/"bad.json").write_text('{"fixture":}\n')
        (sample/"sample.go").write_text("package main\n")
        (sample/"sample_test.go").write_text('package main\nimport "testing"\nfunc TestSample(t *testing.T){}\n')
        (sample/"test_sample.py").write_text("import unittest\nclass Test(unittest.TestCase):\n def test_sample(self):self.assertTrue(True)\n")
        sp.run(["/Applications/Xcode.app/Contents/Developer/usr/bin/git","init","-q"],cwd=sample,
               env={"PATH":"/usr/bin:/bin","HOME":"/var/empty","GIT_CONFIG_NOSYSTEM":"1","GIT_CONFIG_GLOBAL":"/dev/null"},check=True)
        (sample/"sample.html").write_text("<h1>Offline</h1>")
        (sample/"feature").mkdir(0o700)
        (sample/"feature/main.go").write_text("package feature\n")
        (sample/"feature/ignored.go").write_text("package feature\n")
        (sample/".gitignore").write_text("feature/ignored.go\n")
        (sample/"review.json").write_text(json.dumps({"files":[{"path":"sample.go",
            "sha256":hashlib.sha256((sample/"sample.go").read_bytes()).hexdigest()}],"findings":[]}))
        for mode in ("death", "timeout"):
            helpers["trial"](sample, "mac", mode)
        test(source, sample, version)
        base = Path.home()/".local/share/ocic-primary-updates"
        base.mkdir(0o700, exist_ok=True)
        require(base.resolve() == base and base.stat().st_uid == os.getuid()
                and base.stat().st_mode & 0o077 == 0, "unsafe backup path")
        root = helpers["make_root"](base)
        print("Pending receipt", root, flush=True)
        old = root / "previous"
        shutil.copyfile(source, old)
        old.chmod(0o755)
        verify(old, target)
        # Separate pre-image in addition to the previous inode retained at swap.
        backup = root / "before"
        shutil.copyfile(dest, backup)
        backup.chmod(0o700)
        verify(backup, current)
        (root/"versions.json").write_text(json.dumps({"before": current, "after": target,
            "restore": "Compare both installed and backup digests. Swap only owned inodes."}))
        g = runpy.run_path(str(root/"guard.py"))
        g["arm"](240)
        try:
            with g["lock"]():
                g["active"]()
                verify(dest, current)
                verify(old, target)
                g["upgrade_mac"](old, dest)
            verify(old, current)
            verify(dest, target)
            test(dest, sample, version)
            print("INSTALLED_TESTED_PENDING", flush=True)
            for _ in range(300):
                if (root/"confirm").exists():
                    break
                time.sleep(.4)
            require((root/"confirm").read_text().strip() == root.name, "unconfirmed")
            verify(dest, target)
            verify(old, current)
            g["commit"]()
            print("MAC_COMMITTED", flush=True)
        finally:
            if not (root/"committed").exists():
                (root/"abort").touch()
                for _ in range(50):
                    if (root/"rolled-back").exists():
                        break
                    time.sleep(.2)
                verify(dest, current)


if __name__ == "__main__":
    os.umask(0o077)
    if len(sys.argv) != 4 or sys.platform != "darwin" or os.geteuid() == 0:
        sys.exit("usage: upgrade-mac.py CANDIDATE CURRENT_SHA256 CANDIDATE_SHA256")
    install(Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3])
