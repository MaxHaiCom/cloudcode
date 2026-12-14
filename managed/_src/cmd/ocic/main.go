// ocic-primary connects a Mac terminal to the isolated, trusted primary guest.
// The guest receives only a fresh private socket, never a Mac shell.
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
)

const usage = `用法
  ocic-primary ready | health | account   检查账号与开发环境、通道健康或仅查 CLI 身份
  ocic-primary init | doctor-project      项目识别、缺失的清单与授权建议
  ocic-primary sync | mcp | devices | storage  校验规则、MCP 授权、设备和本机存储
  ocic-primary resume [UUID] [选项]       在 Mac 选历史，按会话防止扩大授权
  ocic-primary reconnect [UUID] [选项]    核实出口已回收，再从已确认历史恢复
  ocic-primary dev --confirm-grants --resume  仅本次确认变更后的授权，先 plan --dev 检查
  ocic-primary dev --project-context   额外读入项目清单和 CLAUDE.md/AGENTS.md，规则仅选一个
  ocic-primary dev --image 图.png        显式分享项目内单张 PNG/JPEG，移除元数据
  ocic-primary dev --file-ops            允许新建目录、移动和回收可写源码，默认不开
  ocic-primary files restore 令牌        在原项目恢复回收的源码
  ocic-primary run 动作 | dev --action 动作  授权一个本机固定构建动作，信任项目后使用
  支持 npm-test、pnpm-test、bun-test、typecheck、lint、build、simulators
  ocic-primary run xcode-build:方案名 --confirm-local  仅本人在可信项目本地执行，原生 Xcode 可运行项目脚本，不签名
  ocic-primary vcs branch|diff|staged|commit|push  仅本机本人执行，提交和推送需显式确认
  ocic-primary checkpoint --file 路径 | checkpoints | restore 编号 [--apply]  本机加密检查点
  ocic-primary status                 核对主节点官方 CLI 与最近一次更新，不读账号
  ocic-primary status --local         离线核对自动更新任务、上次结果和最近成功记录
  ocic-primary update --check         只检查官方稳定版和签名
  ocic-primary update                 空闲时升级，测试通过才保留新版本
  ocic-primary probe                   隔离自检，零项目授权，不加载账号
  ocic-primary egress [--minutes 1-60] 实测主节点双站固定出口、目标 TLS 和断开清理，不登录
  ocic-primary lease-check            只读检查本节点是否已回收，确认后清除本机未结标记
  ocic-primary arms check [设备]    实测独立浏览器和 MCP
  ocic-primary dev --arm cloud      可重复添加 --arm peer-mac、peer-win 或 workstation
  ocic-primary browser              打开主节点专用桌面，关闭查看器时回收
  ocic-primary browser map          直接显示主节点浏览器，无外层标题栏，⌘W 退出
  ocic-primary browser map check    临时云端样例验证权限、画面和纯文本输入
  ocic-primary browser window       独立 Mac 窗口显示主节点 Chromium
  ocic-primary browser firefox      独立 Mac 窗口显示主节点 Firefox ESR
  ocic-primary browser window check 或 browser firefox check  验证临时桌面和独立窗口
  ocic-primary browser check        空资料检查出口、故障断网和远程画面
  ocic-primary browser status|stop|backup  状态、停止、仅冷备份书签
  ocic-primary login --browser      先关闭独立映射窗口，再启动主节点浏览器，由本人完成授权
  ocic-primary login                  只在隔离环境中调用官方订阅登录
  ocic-primary dev [--scope 子目录] [--resume]   项目源码读写和新建、Git 状态和离线预览
  ocic-primary dev --read-only [--scope 子目录]  只读审阅源码，禁止写入、新建、外部 MCP 和运行测试
  ocic-primary privacy                核对主节点启动程序、隐私选项及隔离自检，不登录
  ocic-primary audit [--files]         仅在本机查看项目授权记录和 MCP，默认隐藏路径
  ocic-primary pause [分钟]            暂停新登录及开发会话，默认 30 分钟
  ocic-primary unpause                 本人核对后解除暂停，不启动 Claude
  ocic-primary changes                列出 Mac 本机最近的写入前备份，不输出正文
  ocic-primary diff 编号              仅在本机显示备份与对应文件之间的差异
  ocic-primary undo 编号              只撤销仍匹配的单次修改，每次撤销也会备份，不删除新建文件
  ocic-primary plan --dev             先离线查看开发模式的完整范围
  ocic-primary doctor                 只检查本地专用 SSH 入口，不连接、不登录
  ocic-primary demo                   临时样例，验证 Mac 文件授权和两次历史同步
  ocic-primary plan [授权选项]         离线预览当前授权
  ocic-primary save 名称 [授权选项]    为当前项目保存文件授权，无正文和凭据
  ocic-primary presets                查看本项目预设名
  ocic-primary sessions               查看本项目的会话 ID、修改时间和大小
  ocic-primary sessions --verify      离线检查会话索引、加密数据和引用的归档分卷
  ocic-primary sessions --previous    核对本机加密恢复副本和它引用的所有分卷
  ocic-primary sessions --recover     只在当前索引缺失时恢复已校验副本，不覆盖现存文件
  ocic-primary sessions --capacity [UUID]    离线查看会话及子日志的同步余量
  ocic-primary usage [会话 UUID]      本机汇总已保存的会话用量，默认最近一次
  ocic-primary check 文件 ...          本机语法检查，不运行项目代码，不连接云端
  ocic-primary git [授权选项]          本地查看授权文件与暂存区、HEAD 的内容差异状态
  ocic-primary test python|go [授权选项]  在隔离副本上运行单元测试，不联网
  ocic-primary preview 页面.html       本机 WebKit 离线检查，不使用浏览器登录态
  ocic-primary peer [授权选项]        输出本机只读评审任务，仅含相对路径和摘要
  ocic-primary [--preset 名称 | --file 只读文件 ... --edit 读写文件 ... --rules 规则文件]
       [--tree 源码目录 ...] [--edit-tree 可写源码目录 ...] [--preview]
       [--git] [--test python|go [--test-dir 相对目录]] [--peer-review 评审.json]
       [--mcp 名称=/绝对路径/独立程序] ... [--continue | --resume [会话 UUID]]
默认不共享文件。--tree 只读，可用 --edit 指定其中要写的文件。最多 128 个文件。
dev 最多 1024 个文件，可用 --file 指定只读、--edit 补充可写文件。支持 --rules、--mcp、--test、--continue 或 --resume。
--write 只与显式 --file 搭配。--preview 仅开放已授权的静态 HTML。
--test 允许执行授权源文件中的测试代码，仅适合信任的项目。只返回汇总和摘要。
--mcp 启动受信任的本机程序，其权限独立于文件列表。`

var alias = regexp.MustCompile("^[a-z][a-z0-9_-]{0,30}$")

func validAlias(s string) bool {
	return alias.MatchString(s) && s != "mac" && s != "state" && s != "state-v2"
}
func validResume(s string) bool { return s == "" || s == "picker" || uuid.MatchString(s) }

var errArgs = errors.New("参数不合法，请查看 ocic-primary --help")

type options struct {
	confirmGrants, fileOps, grantCheck, projectContext bool
	action, image, extraGrant                          string
	imageData                                          []byte
	rulePin                                            string
	dev                                                bool
	readOnly                                           bool
	scope                                              string
	local                                              ocilocal.Plan
	review                                             string
	create                                             map[string]bool
	trees, editTrees                                   []string
	preview                                            bool
	files                                              []string
	edit                                               []string
	preset                                             string
	rules                                              string
	adapters                                           map[string]string
	adapterPins                                        map[string]string
	write, cont                                        bool
	resume                                             string
}

func parse(argv []string) (options, error) {
	o := options{adapters: make(map[string]string)}
	f := flag.NewFlagSet("ocic-primary", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.BoolVar(&o.dev, "dev", false, "")
	f.BoolVar(&o.confirmGrants, "confirm-grants", false, "")
	f.BoolVar(&o.fileOps, "file-ops", false, "")
	f.BoolVar(&o.projectContext, "project-context", false, "")
	f.StringVar(&o.action, "action", "", "")
	f.StringVar(&o.image, "image", "", "")
	f.BoolVar(&o.readOnly, "read-only", false, "")
	f.Func("scope", "", func(name string) error {
		if o.scope != "" || name == "" {
			return errArgs
		}
		o.scope = name
		return nil
	})
	f.BoolVar(&o.write, "write", false, "")
	f.BoolVar(&o.preview, "preview", false, "")
	f.BoolVar(&o.local.Git, "git", false, "")
	f.StringVar(&o.local.Language, "test", "", "")
	f.StringVar(&o.local.Dir, "test-dir", "", "")
	f.StringVar(&o.review, "peer-review", "", "")
	f.Func("tree", "", func(p string) error { o.trees = append(o.trees, p); return nil })
	f.Func("edit-tree", "", func(p string) error { o.editTrees = append(o.editTrees, p); return nil })
	f.BoolVar(&o.cont, "continue", false, "")
	f.StringVar(&o.preset, "preset", "", "")
	f.Func("edit", "", func(p string) error { o.files = append(o.files, p); o.edit = append(o.edit, p); return nil })
	f.StringVar(&o.rules, "rules", "", "")
	f.StringVar(&o.resume, "resume", "", "")
	f.Func("file", "", func(p string) error { o.files = append(o.files, p); return nil })
	f.Func("arm", "", func(t string) error {
		exe, e := os.Executable()
		if e != nil || !armName(t) || o.adapters["arm-"+t] != "" {
			return errArgs
		}
		o.adapters["arm-"+t] = exe
		return nil
	})
	f.Func("mcp", "", func(s string) error {
		n, p, ok := strings.Cut(s, "=")
		if !ok || !validAlias(n) || o.adapters[n] != "" || !filepath.IsAbs(p) || filepath.Clean(p) != p {
			return errArgs
		}
		o.adapters[n] = p
		return nil
	})
	args := append([]string(nil), argv...)
	for i, a := range args {
		if a == "--resume" && (i+1 == len(args) || strings.HasPrefix(args[i+1], "--")) {
			args[i] = "--resume=picker"
		}
	}
	if f.Parse(args) != nil || f.NArg() != 0 || o.write && (len(o.files) == 0 || len(o.edit) > 0) || o.cont && o.resume != "" || !validResume(o.resume) || len(o.adapters) > 8 || len(o.files) > ocifiles.DevelopmentLimit || !o.dev && len(o.files) > 128 {
		return o, errArgs
	}
	if n := len(o.trees) + len(o.editTrees); n > 16 || n > 0 && (o.write || o.preset != "") {
		return o, errArgs
	}
	if !o.dev && o.scope != "" || o.dev && (o.preset != "" || o.write || len(o.trees)+len(o.editTrees) > 0) {
		return o, errArgs
	}
	if o.fileOps && (!o.dev || o.readOnly) || o.confirmGrants && !o.cont && o.resume == "" || o.action != "" && (!o.dev || o.readOnly || !validBuildAction(o.action) || strings.HasPrefix(o.action, "xcode-build:") || o.scope != "" && o.scope != ".") || o.image != "" && !o.dev {
		return o, errArgs
	}
	if o.readOnly && (!o.dev || len(o.edit) > 0 || len(o.adapters) > 0 || o.local.Language != "" || o.local.Dir != "" || o.write) {
		return o, errArgs
	}
	return o, nil
}

func trustedAdapter(path, project string) bool {
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real != path || path == project || strings.HasPrefix(path, project+"/") {
		return false
	}
	// Grant only a dedicated user-owned stdio adapter. No shell, PATH lookup,
	// interpreter flags or remotely supplied command line.
	st, e := os.Lstat(path)
	return e == nil && st.Mode().IsRegular() && st.Mode().Perm()&0122 == 0100 && int(st.Sys().(*syscall.Stat_t).Uid) == os.Getuid() && st.Sys().(*syscall.Stat_t).Nlink == 1
}
func newHost(root, storage string, o options) (*host, error) {
	id := digest([]byte(root))
	h := &host{root: root, pins: map[string]os.FileInfo{}, writable: o.rights(), adapters: o.adapters, info: sessionInfo{Protocol: 2, Project: id, Adapters: names(o.adapters), Continue: o.cont, Resume: o.resume, Write: o.write || len(o.edit) > 0}}
	h.preview = o.preview
	h.action = o.action
	h.image = o.imageData
	h.fileOps = o.fileOps
	h.local = o.local
	h.adapterDigest = make(map[string]string)
	for name, path := range o.adapters {
		st, e := os.Lstat(path)
		if e != nil || !trustedAdapter(path, root) {
			return nil, errors.New("本机 MCP 须为项目外可信的独立可执行文件")
		}
		h.pins[name] = st
		sum, e := adapterHash(path, st)
		if e != nil {
			return nil, e
		}
		if o.adapterPins != nil && o.adapterPins[name] != sum {
			return nil, errors.New("MCP 校验后程序内容有变化，请重新检查授权")
		}
		h.adapterDigest[name] = sum
	}
	if o.rules != "" {
		r, err := ocifiles.Open(root, []string{o.rules})
		if err != nil {
			return nil, err
		}
		rules, _, e := r.Read(o.rules)
		r.Close()
		if e != nil || len(rules) > 32<<10 {
			return nil, errors.New("规则文件不可读或超过 32 KiB")
		}
		if ocifiles.Sensitive(rules) {
			return nil, ocifiles.ErrSensitive
		}
		if o.rulePin != "" && digest([]byte(rules)) != o.rulePin {
			return nil, errors.New("规则文件在授权期间发生变化，请重新核对")
		}
		h.info.Rules = rules
	}
	var err error
	h.files, err = ocifiles.Open(root, o.files)
	if err != nil {
		return nil, err
	}
	h.files.GuardWrites()
	if o.dev && !o.readOnly {
		h.info.Write = true
		h.files.EnableScope(h.writable, o.scope)
		if o.fileOps {
			h.files.AllowParents()
			h.files.SetRecovery(filepath.Join(storage, id))
		}
	}
	if o.review != "" {
		report, e := loadReview(root, o.review, h.files)
		if e != nil {
			h.files.Close()
			return nil, e
		}
		for _, f := range report.Findings {
			if ocifiles.Sensitive(f.Finding) {
				h.files.Close()
				return nil, ocifiles.ErrSensitive
			}
		}
		h.report = &report
	}
	h.history, err = ocihistory.Open(filepath.Join(storage, id), id)
	if err != nil {
		h.files.Close()
		return nil, err
	}
	if h.info.Write {
		h.files.BeforeWrite(checkpointWriter(storage, id, &h.edits))
	}
	{
		b, _, e := h.history.Load()
		if e != nil {
			h.close()
			return nil, e
		}
		all, e := loadCatalog(b)
		if e != nil {
			h.close()
			return nil, e
		}
		view, e := all.selectView(h.history, h.info)
		if e == nil {
			e = safeHistory(view)
		}
		if e != nil {
			h.close()
			return nil, e
		}
	}
	if o.grantCheck {
		// The history lock is held, including across the actual SSH launch.
		if o.cont || o.resume != "" {
			b, _, err := h.history.Load()
			if err != nil {
				h.close()
				return nil, err
			}
			c, err := loadCatalog(b)
			if err != nil {
				h.close()
				return nil, err
			}
			selected := o.resume
			if o.cont {
				heads := c.heads()
				if len(heads) == 0 {
					h.close()
					return nil, errGrantMissing
				}
				selected = heads[0].id
			}
			if err = checkResumeGrant(storage, id, selected, o, o.confirmGrants); err != nil {
				h.close()
				return nil, err
			}
		}
		h.persistGrant = func(sid string) error {
			current := o
			if o.dev && !o.readOnly {
				current.files, current.edit = h.files.LiveGrants()
				current.write = false
			}
			return saveSessionGrant(storage, id, sid, current)
		}
	}
	if e := h.recordGrant(storage, o); e != nil {
		h.close()
		return nil, e
	}
	return h, nil
}
func (h *host) close() { h.files.Close(); h.history.Close() }

const historyScope = "primary" // the original Secondary history root
const targetAddress = "192.0.2.20"
const guestPath = "/usr/local/libexec/ocic"
const runDir = "/run/oci-claude"

var sockPattern = regexp.MustCompile("^" + runDir + "/[0-9a-f]{32}[.]sock$")

func sshArgs(key, remote, local string) []string {
	return []string{"-F", "/dev/null", "-tt", "-i", key, "-l", "ocic",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "BatchMode=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
		"-o", "EnableEscapeCommandline=no", "-o", "ExitOnForwardFailure=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none",
		"-o", "ConnectTimeout=18", "-o", secondaryTransport, "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
		"-R", remote + ":" + local, targetAddress, guestPath, "_guest", remote}
}
func preflight(home string) (string, error) {
	key := filepath.Join(home, ".ssh", "cloudcode-primary")
	st, e := os.Lstat(key)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
		return "", errors.New("专用 SSH 身份 ~/.ssh/cloudcode-primary 尚未就绪，已停止。不会使用管理账号或本机 Claude 代替")
	}
	// -G only evaluates the fixed client configuration, it never connects.
	args := sshArgs(key, runDir+"/00000000000000000000000000000000.sock", "/tmp/example/b")
	if exec.Command("/usr/bin/ssh", append([]string{"-G"}, args...)...).Run() != nil {
		return "", errors.New("SSH 不支持所需隔离参数")
	}
	return key, nil
}

func run(argv []string) error {
	if len(argv) == 2 && argv[0] == "_arm" {
		ctx, cancel := macSignals()
		defer cancel()
		return armServer(ctx, argv[1], os.Stdin, os.Stdout)
	}
	if len(argv) >= 2 && argv[0] == "arms" && argv[1] == "check" {
		return checkArms(argv[2:])
	}
	if len(argv) > 0 && argv[0] == "browser" {
		return webEntry(argv)
	}
	screenLogin := len(argv) == 2 && argv[0] == "login" && argv[1] == "--browser"
	if screenLogin {
		argv = argv[:1]
	}
	narrowResume := len(argv) > 0 && argv[0] == "resume" && (len(argv) == 1 || len(argv) == 2 && !strings.HasPrefix(argv[1], "-"))
	if len(argv) > 0 {
		switch argv[0] {
		case "account":
			if len(argv) != 1 {
				return errArgs
			}
			return release("account")
		case "resume":
			argv = append([]string{"dev", "--resume"}, argv[1:]...)
		case "ready", "health", "init", "sync", "devices", "storage", "mcp", "run", "vcs", "checkpoint", "checkpoints", "restore", "reconnect", "doctor-project", "files":
			return workspaceCommand(argv)
		}
	}
	if len(argv) == 1 && argv[0] == "lease-check" {
		return checkLease()
	}
	if len(argv) > 0 && (argv[0] == "pause" || argv[0] == "unpause") {
		home, e := os.UserHomeDir()
		if e != nil {
			return e
		}
		return pauseCommand(home, argv)
	}
	if len(argv) == 2 && argv[0] == "status" && argv[1] == "--local" {
		return release("local-status")
	}
	duration := 13 * time.Second
	if len(argv) == 3 && argv[0] == "egress" && argv[1] == "--minutes" {
		n, e := strconv.Atoi(argv[2])
		if e != nil || n < 1 || n > 60 {
			return errArgs
		}
		duration = time.Duration(n) * time.Minute
		argv = argv[:1]
	}
	if len(argv) > 0 && argv[0] == "dev" {
		argv = append([]string{"--dev"}, argv[1:]...)
	}
	if len(argv) == 1 && (argv[0] == "status" || argv[0] == "update" || argv[0] == "_stage-update" || argv[0] == "_auto") {
		return release(argv[0])
	}
	if len(argv) == 2 && argv[0] == "update" && argv[1] == "--check" {
		return release("--check")
	}
	if len(argv) == 3 && argv[0] == "_relay" {
		return relay(argv[1], argv[2])
	}
	if len(argv) == 2 && argv[0] == "_probe" {
		return probeGuest(argv[1])
	}
	if len(argv) == 2 && (argv[0] == "_guest" || argv[0] == "_login") {
		return guest(argv[1], argv[0] == "_login")
	}
	if len(argv) == 1 {
		switch argv[0] {
		case "privacy":
			return release("privacy")
		case "egress":
			home, e := os.UserHomeDir()
			if e != nil {
				return e
			}
			ctx, stop := macSignals()
			defer stop()
			return checkOrder(ctx, home, duration)
		case "--version", "version":
			fmt.Println("ocic-primary 0.20.0 (protocol 2)")
			return nil
		case "--help", "-h", "help":
			fmt.Println(usage)
			return nil
		case "demo":
			return demo(nil)
		case "doctor":
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			_, err = preflight(home)
			if err == nil {
				fmt.Println("专用 SSH 客户端预检通过，未检查远端或账号")
			}
			return err
		}
	}
	if len(argv) > 0 {
		switch argv[0] {
		case "save", "plan", "sessions", "presets", "check", "preview", "peer", "git", "test", "usage", "audit", "changes", "undo", "diff":
			home, e := os.UserHomeDir()
			if e != nil {
				return e
			}
			root, base, e := currentProject(home)
			if e != nil {
				return e
			}
			return projectCommand(argv, root, base)
		}
	}
	probe := len(argv) == 1 && argv[0] == "probe"
	login := len(argv) == 1 && argv[0] == "login"
	if login || probe {
		argv = nil
	}
	o, e := parse(argv)
	if e != nil {
		return e
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	if !probe {
		if e := pauseGate(home); e != nil {
			return e
		}
	}
	key, e := preflight(home)
	if e != nil {
		return e
	}
	var nonce [16]byte
	if _, e = rand.Read(nonce[:]); e != nil {
		return e
	}
	remote := runDir + "/" + hex.EncodeToString(nonce[:]) + ".sock"
	if probe {
		ctx, stop := macSignals()
		defer stop()
		check := func() error {
			return probeHost(ctx, func(sock string) error {
				args := sshArgs(key, remote, sock)
				args[len(args)-2] = "_probe"
				return terminal(ctx, args)
			})
		}
		e := check()
		var exit *exec.ExitError
		if errors.As(e, &exit) && exit.ExitCode() == 255 && ctx.Err() == nil {
			if _, e = rand.Read(nonce[:]); e != nil {
				return e
			}
			remote = runDir + "/" + hex.EncodeToString(nonce[:]) + ".sock"
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(1500 * time.Millisecond):
			}
			return check()
		}
		return e
	}
	lock, e := sessionLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	if login {
		ctx, stop := macSignals()
		defer stop()
		args := sshArgs(key, remote, "/dev/null")
		args[len(args)-2] = "_login"
		if screenLogin {
			return browser(ctx, home, "map", args)
		}
		return withOrder(ctx, home, func(live context.Context) error {
			if e := pauseGate(home); e != nil {
				return e
			}
			e := terminal(live, args)
			var ex *exec.ExitError
			if live.Err() == nil && errors.As(e, &ex) && ex.ExitCode() == 1 {
				if fail := pauseFor(home, "login", 5); fail != nil {
					return fail
				}
				return pauseGate(home)
			}
			return e
		})
	}
	root, base, e := currentProject(home)
	if e != nil {
		return e
	}
	if o.resume == "picker" {
		o.resume, e = pickSession(base, digest([]byte(root)), os.Stdin, os.Stdout)
		if e != nil {
			return e
		}
	}
	if narrowResume {
		e = o.resumeFiles(root, base)
		if e == nil {
			fmt.Println("已按上次会话和当前源码清单取交集。规则、构建、图片和额外工具需要重新指定。")
		}
	} else {
		e = o.resolve(root, base)
	}
	if e != nil {
		return e
	}
	o.grantCheck = true
	printPlan(o, false)
	ctx, stop := macSignals()
	defer stop()
	h, e := newHost(root, base, o)
	if e != nil {
		return e
	}
	defer h.close()
	defer func() {
		if h.edits.Load() > 0 {
			fmt.Fprintf(os.Stderr, "\n本机已记录 %d 次写入前备份。用 ocic-primary changes 查看，ocic-primary diff 编号 核对内容。\n", h.edits.Load())
		}
	}()
	protected, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	h.onAccountError = func(kind string) {
		if e := pauseFor(home, kind, 15); e != nil {
			cancel(e)
			return
		}
		cause := pauseGate(home)
		if cause == nil {
			cause = errors.New("已停止本次会话，请先核对官方提示")
		}
		cancel(cause)
	}
	e = withOrder(protected, home, func(live context.Context) error {
		if err := pauseGate(home); err != nil {
			return err
		}
		return h.hostSession(live, func(local string) error {
			if termErr := terminal(live, sshArgs(key, remote, local)); termErr != nil {
				h.mu.Lock()
				started := h.claimed
				h.mu.Unlock()
				if !started {
					var ex *exec.ExitError
					if live.Err() == nil && errors.As(termErr, &ex) && ex.ExitCode() == 1 {
						if fail := pauseFor(home, "startup", 1); fail != nil {
							return fail
						}
						return pauseGate(home)
					}
					return errors.New("尚未进入开发会话，请检查上方的登录、出口或 SSH 提示")
				}
				return errors.New("云端会话异常中断，历史仅恢复到最近一次已确认的写回")
			}
			return nil
		})
	})
	if cause := context.Cause(protected); cause != nil {
		return cause
	}
	return e
}
func terminal(ctx context.Context, args []string) error {
	p := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	p.Stdin = os.Stdin
	p.Stdout = os.Stdout
	p.Stderr = os.Stderr
	p.Cancel = func() error { return p.Process.Signal(syscall.SIGTERM) }
	p.WaitDelay = 2 * time.Second
	return p.Run()
}
func main() {
	if e := run(os.Args[1:]); e != nil {
		fmt.Fprintln(os.Stderr, "ocic-primary:", e)
		os.Exit(1)
	}
}

func macSignals() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGHUP, os.Interrupt)
}
