package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/jpeg"
	_ "image/png"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
)

var manifests = []string{"package.json", "tsconfig.json", "go.mod", "Cargo.toml", "pyproject.toml", "Package.swift", "README.md"}

func projectContext(root string) ([]string, string) {
	var files []string
	for _, name := range manifests {
		if st, e := os.Lstat(filepath.Join(root, name)); e == nil && st.Mode().IsRegular() {
			files = append(files, name)
		}
	}
	for _, name := range []string{"CLAUDE.md", "AGENTS.md"} {
		if st, e := os.Lstat(filepath.Join(root, name)); e == nil && st.Mode().IsRegular() {
			return files, name
		}
	}
	return files, ""
}
func (o *options) addContext(root string) error {
	if !o.projectContext {
		return nil
	}
	if !o.dev || o.scope != "" && o.scope != "." {
		return errors.New("项目清单在根目录，不能自动加入受限子目录")
	}
	existing := map[string]bool{}
	for _, v := range o.files {
		existing[v] = true
	}
	files, rules := projectContext(root)
	for _, v := range files {
		if !existing[v] {
			o.files = append(o.files, v)
		}
	}
	if o.rules == "" {
		o.rules = rules
	}
	return nil
}
func (o *options) bindExtras(root string) error {
	var caps []string
	if o.action != "" {
		caps = append(caps, "action:"+o.action)
	}
	if o.fileOps {
		caps = append(caps, "lifecycle")
	}
	if o.local.Language != "" {
		caps = append(caps, "tests:"+filepath.Clean(o.local.Dir))
	}
	for _, p := range []string{o.rules, o.review} {
		if p == "" {
			continue
		}
		store, e := ocifiles.Open(root, []string{p})
		if e != nil {
			return e
		}
		b, h, e := store.Read(p)
		store.Close()
		if e != nil || ocifiles.Sensitive(b) || ocifiles.Sensitive(p) {
			return errors.New("规则或评审文件无法安全共享")
		}
		if p == o.rules {
			if len(b) > 32<<10 {
				return errors.New("规则超过 32 KiB")
			}
			o.rulePin = h
		}
		caps = append(caps, p+"@"+h)
	}
	if o.image != "" {
		data, e := projectImage(root, o.scope, o.image)
		if e != nil {
			return e
		}
		o.imageData = data
		caps = append(caps, "image:"+o.image+"@"+digest(data))
	}
	if len(caps) > 0 {
		for i, c := range caps {
			caps[i] = digest([]byte(c))
		}
		o.extraGrant = strings.Join(caps, ",")
	}
	return nil
}

// A one-shot snapshot, never a standing grant to the clipboard or photo library.
func projectImage(root, scope, name string) ([]byte, error) {
	bad := errors.New("只接受范围内无链接的个人 PNG/JPEG，最大 8 MiB 或 1200 万像素")
	ext := strings.ToLower(filepath.Ext(name))
	if ext != ".png" && ext != ".jpg" && ext != ".jpeg" || !fs.ValidPath(name) || scope != "" && scope != "." && !strings.HasPrefix(name, scope+"/") || ocifiles.Sensitive(name) {
		return nil, bad
	}
	store, e := ocifiles.Open(root, []string{name})
	if e != nil {
		return nil, bad
	}
	defer store.Close()
	path := filepath.Join(root, name)
	if real, e := filepath.EvalSymlinks(path); e != nil || real != path {
		return nil, bad
	}
	dir, e := os.OpenRoot(root)
	if e != nil {
		return nil, bad
	}
	defer dir.Close()
	f, e := dir.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, bad
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
		return nil, bad
	}
	b, e := io.ReadAll(io.LimitReader(f, 8<<20+1))
	if e != nil || int64(len(b)) != st.Size() {
		return nil, bad
	}
	cfg, fmtName, e := image.DecodeConfig(bytes.NewReader(b))
	if e != nil || fmtName != "png" && fmtName != "jpeg" || cfg.Height < 1 || cfg.Width < 1 || cfg.Width > 12000000/cfg.Height {
		return nil, bad
	}
	img, _, e := image.Decode(bytes.NewReader(b))
	if e != nil {
		return nil, bad
	}
	var out bytes.Buffer
	if jpeg.Encode(&out, img, &jpeg.Options{Quality: 91}) != nil || out.Len() > 1200<<10 {
		return nil, bad
	}
	return out.Bytes(), nil
}
func workspaceCommand(argv []string) error {
	cmd := argv[0]
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	ctx, stop := macSignals()
	defer stop()
	switch cmd {
	case "health", "ready":
		if len(argv) != 1 {
			return errArgs
		}
		self, e := os.Executable()
		if e != nil {
			return e
		}
		var failed []string
		checks := []string{"doctor", "status", "lease-check", "probe", "account"}
		if cmd == "ready" {
			checks = append(checks, "egress")
		}
		for _, name := range checks {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			fmt.Println("·", name)
			sub := exec.CommandContext(ctx, self, name)
			sub.Stdout = os.Stdout
			sub.Stderr = os.Stderr
			if e := sub.Run(); e != nil {
				failed = append(failed, name)
				if name == "lease-check" || name == "doctor" {
					break
				}
			}
		}
		if cmd == "ready" {
			if err := workspaceCommand([]string{"doctor-project"}); err != nil {
				fmt.Fprintln(os.Stderr, err)
				failed = append(failed, "doctor-project")
			}
		}
		if len(failed) > 0 {
			return fmt.Errorf("尚未就绪，需检查 %s。不会自动登录或重试", strings.Join(failed, "、"))
		}
		return nil
	case "devices":
		if historyScope != "primary" || len(argv) > 2 {
			return errArgs
		}
		return run(append([]string{"arms", "check"}, argv[1:]...))
	case "reconnect":
		if e := checkLease(); e != nil {
			return e
		}
		fmt.Println("已确认上次连接关闭。恢复前请核对 changes 和最后一条消息，未重放请求。")
		return run(append([]string{"resume"}, argv[1:]...))
	}
	root, base, e := currentProject(home)
	if e != nil {
		return e
	}
	id := digest([]byte(root))
	switch cmd {
	case "checkpoint", "checkpoints", "restore":
		return workpointCommand(root, base, argv)
	case "storage":
		if len(argv) != 1 {
			return errArgs
		}
		var files int
		var size int64
		dir := filepath.Join(base, id)
		e := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.Type().IsRegular() {
				st, e := d.Info()
				if e != nil {
					return e
				}
				files++
				size += st.Size()
			}
			return nil
		})
		if e != nil && !os.IsNotExist(e) {
			return e
		}
		fmt.Printf("本项目本机状态共 %d 个文件，%.2f MiB，含加密会话与备份。\n", files, float64(size)/(1<<20))
		heads, e := localHeads(base, id)
		if e != nil {
			return e
		}
		if len(heads) > 0 {
			return projectCommand([]string{"sessions", "--capacity"}, root, base)
		}
		return nil
	case "sync":
		if len(argv) == 1 {
			argv = []string{"sync", "project"}
		}
		if len(argv) != 2 {
			return errArgs
		}
		files, rules := projectContext(root)
		if len(files) == 0 && rules == "" {
			return errors.New("没有可用的项目清单或普通规则文件")
		}
		args := []string{"save", argv[1]}
		for _, p := range files {
			args = append(args, "--file", p)
		}
		if rules != "" {
			args = append(args, "--rules", rules)
		}
		return projectCommand(args, root, base)
	case "init", "doctor-project":
		if len(argv) != 1 {
			return errArgs
		}
		o := options{dev: true, readOnly: true}
		if err := o.resolve(root, base); err != nil {
			return err
		}
		files, rules := projectContext(root)
		fmt.Printf("默认只读扫描 %d 个文件，Git 状态 %t。项目清单 %q，规则 %q。\n", len(o.files), o.local.Git, files, rules)
		fmt.Println("使用 dev --project-context 显式加入清单与规则。隐藏、敏感、忽略或过大的文件可能不在列表中。")
		if cmd == "init" && (len(files) > 0 || rules != "") {
			return workspaceCommand([]string{"sync"})
		}
		return nil
	case "mcp":
		if len(argv) == 1 {
			fmt.Println("内置 mac 文件桥。--mcp 名称=/绝对路径 校验独立程序。最近授权如下。")
			return showGrants(os.Stdout, base, id, nil)
		}
		return projectCommand(append([]string{"plan"}, argv[1:]...), root, base)
	case "run":
		if len(argv) < 2 || !validBuildAction(argv[1]) {
			return errArgs
		}
		var res any
		var e error
		if strings.HasPrefix(argv[1], "xcode-build:") {
			if len(argv) != 3 || argv[2] != "--confirm-local" {
				return errors.New("原生 Xcode 会以本人权限运行项目脚本。仅可信项目可用 --confirm-local，不签名，不授权给云端")
			}
			res, e = executeBuild(ctx, root, argv[1], true)
		} else {
			if len(argv) != 2 {
				return errArgs
			}
			res, e = runBuildAction(ctx, root, argv[1])
		}
		if e != nil {
			return e
		}
		if e = json.NewEncoder(os.Stdout).Encode(res); e != nil {
			return e
		}
		b, _ := json.Marshal(res)
		var status struct {
			Passed  *bool
			Success *bool
		}
		if json.Unmarshal(b, &status) != nil || status.Passed == nil && status.Success == nil || status.Passed != nil && !*status.Passed || status.Success != nil && !*status.Success {
			return errors.New("本机动作未确认成功")
		}
		return nil
	case "files":
		if len(argv) != 3 || argv[1] != "restore" {
			return errArgs
		}
		db, e := ocihistory.Open(filepath.Join(base, id), id)
		if e != nil {
			return e
		}
		defer db.Close()
		store, e := ocifiles.Open(root, nil)
		if e != nil {
			return e
		}
		defer store.Close()
		store.EnableDevelopment(nil)
		store.GuardWrites()
		store.AllowParents()
		store.SetRecovery(filepath.Join(base, id))
		if e := store.RestoreRecycled(ctx, argv[2]); e != nil {
			return e
		}
		fmt.Println("已恢复到原项目路径，未覆盖已有文件。")
		return nil
	case "vcs":
		return localVCS(ctx, root, argv[1:])
	}
	return errArgs
}

// These commands are deliberately unavailable to MCP. Hooks, remotes and
// signing preferences belong to the operator's own local Git environment.
func localVCS(parent context.Context, root string, args []string) error {
	if len(args) == 0 || !ocilocal.GitAvailable(root) {
		return errArgs
	}
	ctx, stop := context.WithTimeout(parent, 120*time.Second)
	defer stop()
	fixed := []string{"--no-pager", "-c", "core.fsmonitor=false"}
	switch {
	case len(args) == 1 && args[0] == "branch":
		fixed = append(fixed, "branch", "--show-current")
	case len(args) == 1 && (args[0] == "diff" || args[0] == "staged"):
		fixed = append(fixed, "diff", "--no-ext-diff", "--no-textconv")
		if args[0] == "staged" {
			fixed = append(fixed, "--cached")
		}
		fixed = append(fixed, "--")
	case len(args) == 3 && args[0] == "commit" && args[1] == "--confirm" && strings.TrimSpace(args[2]) != "":
		fixed = append(fixed, "commit", "-m", args[2])
	case len(args) == 2 && args[0] == "push" && args[1] == "--confirm":
		fixed = append(fixed, "push", "--no-force", "origin", "HEAD")
	default:
		return errors.New("仅本机使用 vcs branch、diff、staged、commit --confirm 提交信息、push --confirm")
	}
	c := exec.CommandContext(ctx, "/usr/bin/git", fixed...)
	c.Dir = root
	c.Stdout = os.Stdout
	c.Stderr = os.Stderr
	c.Stdin = os.Stdin
	return c.Run()
}
