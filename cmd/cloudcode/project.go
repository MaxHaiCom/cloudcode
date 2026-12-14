package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
	"github.com/MaxHaiCom/cloudcode/internal/ocipreset"
	"github.com/MaxHaiCom/cloudcode/internal/ocirpc"
)

func currentProject(home string) (root, base string, err error) {
	wd, e := os.Getwd()
	if e != nil {
		return "", "", e
	}
	root, e = filepath.EvalSymlinks(wd)
	stores := filepath.Join(home, "Library", "Application Support", "cloudcode")
	scope := historyScope + "-offline"
	if target, e := serverName(home); e == nil {
		scope = historyScope + "-" + digest([]byte(target))[:24]
	}
	base = filepath.Join(stores, scope)
	if e != nil || root == "/" || root == home || within(root, stores) || within(root, filepath.Join(home, ".ssh")) || within(root, filepath.Join(home, ".claude")) || within(root, filepath.Join(home, ".codex")) {
		return "", "", errors.New("请在开发项目目录内运行")
	}
	return root, base, nil
}
func within(p, root string) bool { return p == root || strings.HasPrefix(p, root+"/") }

func (o options) rights() map[string]bool {
	out := make(map[string]bool)
	for _, p := range o.edit {
		out[p] = true
	}
	if o.write {
		for _, p := range o.files {
			out[p] = true
		}
	}
	return out
}
func (o options) grants() ocipreset.Preset {
	p := ocipreset.Preset{Files: append([]string(nil), o.files...), Rules: o.rules}
	for path := range o.rights() {
		p.Writable = append(p.Writable, path)
	}
	sort.Strings(p.Writable)
	return p
}
func (o *options) resolve(root, base string) error {
	if err := o.addContext(root); err != nil {
		return err
	}
	if o.dev {
		marker, git := false, false
		for _, name := range []string{".git", "go.mod", "Package.swift", "package.json", "Cargo.toml", "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts"} {
			f, e := os.Lstat(filepath.Join(root, name))
			if e != nil || f.Mode().Perm()&0022 != 0 || int(f.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
				continue
			}
			if name == ".git" && ocilocal.GitAvailable(root) {
				git = true
				marker = true
			}
			if f.Mode().IsRegular() {
				marker = true
			}
		}
		if !marker {
			return errors.New("请在 Git 仓库或含项目清单的根目录运行 cloudcode dev")
		}
		if o.scope == "" {
			o.scope = "."
		}
		if o.scope != "." {
			for _, p := range append(append([]string(nil), o.files...), o.review, o.rules) {
				if p != "" && !strings.HasPrefix(p, o.scope+"/") {
					return errors.New("显式文件或规则超出 --scope 目录")
				}
			}
		}
		discover := ocifiles.DiscoverScope
		if o.readOnly {
			discover = ocifiles.DiscoverReadOnly
		}
		files, e := discover(root, o.scope)
		if e != nil {
			return e
		}
		explicit := map[string]bool{}
		for _, p := range o.files {
			explicit[p] = true
		}
		for _, p := range files {
			if explicit[p] {
				continue
			}
			o.files = append(o.files, p)
			if p != o.rules && !o.readOnly {
				o.edit = append(o.edit, p)
			}
		}
		if len(o.files) > ocifiles.DevelopmentLimit {
			return errors.New("开发模式合计最多 1024 个文件，请缩小范围")
		}
		o.local.Git = git && len(o.files) > 0
		o.preview = true
	}
	if o.preset != "" {
		if o.write || len(o.files) > 0 || len(o.edit) > 0 || o.rules != "" {
			return errors.New("预设不可与临时文件权限或规则合并，请重新选择一组权限")
		}
		p, e := ocipreset.Load(base, digest([]byte(root)), o.preset)
		if e != nil {
			return e
		}
		o.files, o.edit, o.rules = p.Files, p.Writable, p.Rules
	}
	seen := map[string]bool{}
	for _, p := range o.files {
		if seen[p] {
			return errArgs
		}
		seen[p] = true
	}
	for i, dirs := range [][]string{o.trees, o.editTrees} {
		for _, dir := range dirs {
			names, e := ocifiles.Discover(root, dir)
			if e != nil {
				return e
			}
			for _, p := range names {
				if seen[p] {
					if i == 1 {
						return errors.New("可写目录与已有授权重叠，请明确指定 --edit 文件")
					}
					continue
				}
				seen[p] = true
				o.files = append(o.files, p)
				if len(o.files) > 128 {
					return errors.New("合计最多授权 128 个文件")
				}
				if i == 1 {
					o.edit = append(o.edit, p)
				}
			}
		}
	}
	o.trees, o.editTrees = nil, nil
	if e := o.local.Validate(o.files); e != nil {
		return e
	}
	if o.rules != "" && o.rights()[o.rules] {
		return errors.New("请将本次规则文件保持为只读")
	}
	selected := append([]string(nil), o.files...)
	if o.review != "" {
		if seen[o.review] || o.review == o.rules || !strings.HasSuffix(o.review, ".json") {
			return errArgs
		}
		selected = append(selected, o.review)
	}
	if o.rules != "" && !seen[o.rules] {
		selected = append(selected, o.rules)
	}
	store, e := ocifiles.Open(root, selected)
	if e != nil {
		return e
	}
	if o.fileOps {
		store.AllowParents()
	}
	o.create, e = store.CheckPaths(o.rights())
	store.Close()
	if e != nil {
		return e
	}
	if err := o.bindExtras(root); err != nil {
		return err
	}
	o.adapterPins = make(map[string]string, len(o.adapters))
	for name, exe := range o.adapters {
		if !trustedAdapter(exe, root) {
			return errors.New("本机 MCP 不符合信任条件")
		}
		info, e := os.Lstat(exe)
		if e != nil {
			return e
		}
		sum, e := adapterHash(exe, info)
		if e != nil {
			return e
		}
		o.adapterPins[name] = sum
	}
	return nil
}

func showPlan(o options) {
	printPlan(o, true)
}
func printPlan(o options, full bool) {
	if o.dev {
		if o.readOnly {
			fmt.Printf("开发模式只读审阅 %q · 禁止写入和新建，不开放外部 MCP 或运行测试。历史和会话内容仍可发送到云端。\n", o.scope)
		} else {
			fmt.Printf("开发模式范围 %q，含新建最多 1024 个文件。自动选择遵循项目 .gitignore，显式指定的文件单独授权。\n", o.scope)
		}
		if o.scope != "." {
			fmt.Println("目录只限制本次文件操作，历史仍归本项目。恢复会话可能包含其他目录的旧内容。")
		}
	}
	if o.fileOps {
		fmt.Println("允许新建子目录，以及移动、重命名和回收已授权可写源码")
	}
	if o.action != "" {
		fmt.Printf("显式信任整个项目的固定构建动作 %q，独立于文件列表。\n", o.action)
	}
	if o.image != "" {
		fmt.Printf("单张图片可按请求发往云端 %q，已去除元数据。\n", o.image)
	}
	if o.local.Git {
		fmt.Println("只允许查询授权文件在 Git 中的原始内容状态")
	}
	if o.local.Language != "" {
		fmt.Printf("允许在本机断网沙箱里运行授权源码中的 %s 测试，目录 %q\n", o.local.Language, filepath.Clean(o.local.Dir))
	}
	if o.review != "" {
		fmt.Printf("仅本次提供独立评审意见，启动时核验内容和源码版本  %q\n", o.review)
	}
	if o.preview {
		fmt.Println("允许在 Mac 上离线渲染已授权的 HTML，无脚本、无登录态")
	}
	fmt.Printf("项目内授权 %d 个文件，允许写入 %d 个\n", len(o.files), len(o.rights()))
	rights := o.rights()
	for i, p := range o.files {
		if o.dev && !full && i == 12 {
			fmt.Printf("另有 %d 个源码文件。完整列表见 cloudcode plan --dev\n", len(o.files)-i)
			break
		}
		mode := "只读"
		if rights[p] {
			mode = "读写"
		}
		if o.create[p] {
			mode = "可新建"
		}
		fmt.Printf("  %s  %q\n", mode, p)
	}
	if o.rules != "" {
		fmt.Printf("规则正文将发往云端  %q\n", o.rules)
	}
	for _, key := range names(o.adapters) {
		path := o.adapters[key]
		sum := o.adapterPins[key]
		fmt.Printf("本机独立 MCP，权限不受文件列表约束  %s  %q  SHA256 %s\n", key, path, sum)
	}
	switch {
	case o.cont:
		fmt.Println("仅恢复最近一次会话和它的子会话")
	case o.resume == "picker":
		fmt.Println("在 Mac 选择会话，仅恢复所选会话和它的子会话")
	case o.resume != "":
		fmt.Println("仅恢复指定会话及其子会话", o.resume)
	default:
		fmt.Println("新会话不发送历史")
	}
}

// Project commands are offline. No history is decrypted for plan or presets.
func projectCommand(argv []string, root, base string) error {
	id := digest([]byte(root))
	switch argv[0] {
	case "audit":
		return showGrants(os.Stdout, base, id, argv[1:])
	case "changes", "diff", "undo":
		return changeCommand(root, base, id, argv, os.Stdout)
	case "usage":
		return usageSummary(base, id, argv[1:])
	case "test", "git":
		args := argv[1:]
		var language string
		if argv[0] == "test" {
			if len(args) < 2 || (args[0] != "python" && args[0] != "go") {
				return errArgs
			}
			language, args = args[0], args[1:]
		}
		o, e := parse(args)
		if e != nil || o.dev || o.preset == "" && len(o.rights()) > 0 || o.cont || o.resume != "" || o.preview || len(o.adapters) > 0 || o.review != "" || o.rules != "" || o.local.Language != "" || o.local.Git || len(o.editTrees) > 0 {
			return errArgs
		}
		o.local.Git, o.local.Language = argv[0] == "git", language
		if e = o.resolve(root, base); e != nil {
			return e
		}
		store, e := ocifiles.Open(root, o.files)
		if e != nil {
			return e
		}
		defer store.Close()
		ctx, stop := macSignals()
		defer stop()
		name := "mac_test"
		if o.local.Git {
			name = "mac_git_status"
		}
		res, e := o.local.Run(ctx, root, store, name)
		if e != nil {
			return e
		}
		if e = json.NewEncoder(os.Stdout).Encode(res); e != nil {
			return e
		}
		if r, ok := res.(ocilocal.Results); ok && !r.Passed {
			return errors.New("授权范围内未发现有效单测，或编译、测试失败")
		}
		return nil
	case "preview":
		if len(argv) != 2 {
			return errArgs
		}
		store, e := ocifiles.Open(root, argv[1:])
		if e != nil {
			return e
		}
		defer store.Close()
		b, e := ocirpc.Preview(context.Background(), store, argv[1])
		if e != nil {
			return e
		}
		fmt.Println(string(b))
		return nil
	case "check":
		if len(argv) < 2 || len(argv) > 129 {
			return errArgs
		}
		store, e := ocifiles.Open(root, argv[1:])
		if e != nil {
			return e
		}
		defer store.Close()
		failed := false
		for _, n := range argv[1:] {
			r, e := ocirpc.Check(context.Background(), store, n)
			switch {
			case e != nil:
				fmt.Printf("%q  无法检查，请核对授权、文件格式和本机解析器\n", n)
				failed = true
			case !r.Valid:
				fmt.Printf("%q  %s 语法错误，行 %d，列 %d（0 表示未知）\n", n, r.Format, r.Line, r.Column)
				failed = true
			default:
				fmt.Printf("%q  %s 语法通过\n", n, r.Format)
			}
		}
		if failed {
			return errors.New("有文件未通过语法检查")
		}
		return nil
	case "sessions":
		if len(argv) == 2 && (argv[1] == "--previous" || argv[1] == "--recover") {
			return previousSessions(base, id, argv[1] == "--recover")
		}
		if len(argv) >= 2 && argv[1] == "--capacity" {
			return historySummary(base, id, argv[2:], true)
		}
		if len(argv) == 2 && argv[1] == "--verify" {
			return verifySessions(base, id)
		}
		if len(argv) != 1 {
			return errArgs
		}
		return listSessions(base, id)
	case "presets":
		if len(argv) != 1 {
			return errArgs
		}
		list, e := ocipreset.List(base, id)
		if e != nil {
			return e
		}
		if len(list) == 0 {
			fmt.Println("本项目暂无权限预设")
		}
		for _, n := range list {
			fmt.Println(n)
		}
		return nil
	case "plan", "peer":
		o, e := parse(argv[1:])
		if e != nil {
			return e
		}
		if e = o.resolve(root, base); e != nil {
			return e
		}
		if argv[0] == "peer" {
			if o.dev || o.local != (ocilocal.Plan{}) {
				return errArgs
			}
			return reviewTask(os.Stdout, root, o)
		}
		showPlan(o)
		if o.resume != "" || o.cont {
			if o.resume == "picker" {
				fmt.Println("选定会话后还将校验该会话的历史权限，未确认时禁止扩大。")
				return nil
			}
			heads, e := localHeads(base, id)
			if e != nil {
				return e
			}
			if len(heads) == 0 {
				return errGrantMissing
			}
			selected := o.resume
			if o.cont {
				selected = heads[0].id
			}
			return checkResumeGrant(base, id, selected, o, o.confirmGrants)
		}
		return nil
	case "save":
		if len(argv) < 3 {
			return errArgs
		}
		o, e := parse(argv[2:])
		if e != nil {
			return e
		}
		if o.dev || o.preset != "" || o.cont || o.resume != "" || len(o.adapters) > 0 || o.preview || o.review != "" || o.local != (ocilocal.Plan{}) {
			return errArgs
		}
		if e = o.resolve(root, base); e != nil {
			return e
		}
		if e = ocipreset.Save(base, id, argv[1], o.grants()); e != nil {
			return e
		}
		fmt.Printf("已保存本机权限预设 %s，仅存文件名和读写范围\n", argv[1])
		showPlan(o)
		return nil
	}
	return errArgs
}
