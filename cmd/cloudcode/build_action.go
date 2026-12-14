package main

import (
	"context"
	"crypto/sha256"

	"encoding/json"
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const buildActionOutputLimit = 256 << 10
const buildActionCopyLimit = 512 << 20

var buildSchemeName = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._ -]{0,127}$")
var errBuildAction = errors.New("本机动作未通过安全检查，已阻止执行")

type buildActionOutput struct {
	n    int
	over bool
	data []byte
}

func (w *buildActionOutput) Write(p []byte) (int, error) {
	if len(p) > buildActionOutputLimit-w.n {
		w.over = true
		return 0, errBuildAction
	}
	w.n += len(p)
	w.data = append(w.data, p...)
	return len(p), nil
}

type buildInputEntry struct {
	mode    uint32
	uid     uint32
	gid     uint32
	nlink   uint64
	dev     uint64
	ino     uint64
	size    int64
	modTime int64
	dir     bool
	skipped bool
	digest  [sha256.Size]byte
}

type buildInputSummary map[string]buildInputEntry

func buildInputEntryFor(info os.FileInfo, skipped bool) (buildInputEntry, error) {
	meta, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return buildInputEntry{}, errBuildAction
	}
	return buildInputEntry{
		mode: uint32(info.Mode().Perm()), uid: uint32(meta.Uid), gid: uint32(meta.Gid),
		nlink: uint64(meta.Nlink), dev: uint64(meta.Dev), ino: uint64(meta.Ino),
		size: info.Size(), modTime: info.ModTime().UnixNano(), dir: info.IsDir(), skipped: skipped,
	}, nil
}

// validBuildAction is a closed list. It is shared by the CLI and MCP so a
// remote caller can never supply a command or arguments.
func validBuildAction(action string) bool {
	switch action {
	case "npm-test", "pnpm-test", "bun-test", "typecheck", "lint", "build", "simulators":
		return true
	}
	return strings.HasPrefix(action, "xcode-build:") &&
		buildSchemeName.MatchString(strings.TrimPrefix(action, "xcode-build:"))
}

func trustedBuildExecutable(candidates ...string) (string, error) {
	uid := uint32(os.Getuid())
	for _, candidate := range candidates {
		if !filepath.IsAbs(candidate) || filepath.Clean(candidate) != candidate {
			continue
		}
		resolved, err := filepath.EvalSymlinks(candidate)
		if err != nil || !filepath.IsAbs(resolved) {
			continue
		}
		st, err := os.Lstat(resolved)
		if err != nil || st == nil {
			continue
		}
		meta, ok := st.Sys().(*syscall.Stat_t)
		if !ok || !st.Mode().IsRegular() || meta.Nlink != 1 ||
			st.Mode().Perm()&0022 != 0 || (uint32(meta.Uid) != 0 && uint32(meta.Uid) != uid) {
			continue
		}
		return resolved, nil
	}
	return "", errBuildAction
}

func buildExecutableStamp(path string) (os.FileInfo, error) {
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return nil, errBuildAction
	}
	st, err := os.Lstat(resolved)
	if err != nil {
		return nil, errBuildAction
	}
	return st, nil
}

func safeBuildRoot(root string) (string, os.FileInfo, error) {
	if runtime.GOOS != "darwin" || root == "" || !filepath.IsAbs(root) || filepath.Clean(root) != root {
		return "", nil, errBuildAction
	}
	st, err := os.Lstat(root)
	if err != nil || !st.IsDir() || st.Mode()&os.ModeSymlink != 0 ||
		st.Mode().Perm()&0022 != 0 || uint32(st.Sys().(*syscall.Stat_t).Uid) != uint32(os.Getuid()) {
		return "", nil, errBuildAction
	}
	return root, st, nil
}

func buildActionSkip(name string) bool {
	base := strings.ToLower(filepath.Base(name))
	if isBuildConfig(base) {
		return false
	}
	switch base {
	case "node_modules", "venv", "dist", "build", "out", "coverage", "deriveddata":
		return true
	}
	return strings.HasPrefix(base, ".") || buildPathIsSensitive(base)
}

func isBuildConfig(base string) bool {
	switch strings.ToLower(base) {
	case ".babelrc", ".babelrc.json", ".mocharc", ".mocharc.json", ".mocharc.yaml", ".mocharc.yml":
		return true
	default:
		return false
	}
}

func buildPathIsSensitive(base string) bool {
	if ocifiles.IsProtectedComponent(base) {
		return true
	}
	return strings.Contains(base, "privatekey")
}

func unsupportedConfig(base string) bool {
	return base == ".config" || strings.HasPrefix(base, ".mocharc") || strings.HasPrefix(base, ".babelrc") ||
		strings.HasPrefix(base, ".eslintrc") || strings.HasPrefix(base, ".nycrc") || strings.HasPrefix(base, ".swcrc") ||
		strings.HasPrefix(base, ".jest") || base == ".eslintignore" || base == ".prettierignore" || strings.HasPrefix(base, ".prettierrc")
}

func copyBuildProject(src, dst string) error {
	_, err := copyBuildProjectSnapshot(src, dst)
	return err
}

func copyBuildProjectSnapshot(src, dst string) (buildInputSummary, error) {
	var total int64
	summary := make(buildInputSummary)

	dir, e := os.OpenRoot(src)
	if e != nil {
		return buildInputSummary{}, errBuildAction
	}
	defer dir.Close()
	count := 0
	err := filepath.WalkDir(src, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return errBuildAction
		}
		rel, err := filepath.Rel(src, path)
		if err != nil || rel == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return errBuildAction
		}
		base := strings.ToLower(filepath.Base(rel))
		if buildActionSkip(rel) {
			meta, metaErr := buildInputEntryFor(info, true)
			if metaErr != nil {
				return metaErr
			}
			summary[rel] = meta
			if unsupportedConfig(base) {
				return errors.New("项目含无法安全复制的隐藏构建配置，请在本机运行完整检查")
			}
			if strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || (!strings.HasPrefix(base, ".") && buildPathIsSensitive(base)) {
				return errBuildAction
			}
			if entry.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		target := filepath.Join(dst, rel)
		meta, ok := info.Sys().(*syscall.Stat_t)
		if entry.Type()&os.ModeSymlink != 0 {
			return errBuildAction
		}
		count++
		if !ok || meta.Uid != uint32(os.Getuid()) || info.Mode().Perm()&0022 != 0 || count > 25000 {
			return errBuildAction
		}
		if entry.IsDir() {
			inputMeta, metaErr := buildInputEntryFor(info, false)
			if metaErr != nil {
				return metaErr
			}
			summary[rel] = inputMeta
			if isBuildConfig(base) {
				return errBuildAction
			}
			if dst != "" {
				return os.MkdirAll(target, 0700)
			}
			return nil
		}
		if meta.Nlink != 1 || !info.Mode().IsRegular() || info.Size() < 0 || info.Size() > 16<<20 {
			return errBuildAction
		}
		total += info.Size()
		if total > buildActionCopyLimit {
			return errBuildAction
		}
		inputMeta, metaErr := buildInputEntryFor(info, false)
		if metaErr != nil {
			return metaErr
		}
		in, err := dir.OpenFile(rel, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return errBuildAction
		}
		if current, e := in.Stat(); e != nil || !os.SameFile(info, current) {
			in.Close()
			return errBuildAction
		}
		hasher := sha256.New()
		var out *os.File
		var writer io.Writer = hasher
		if dst != "" {
			mode := os.FileMode(0600) | info.Mode().Perm()&0100
			out, err = os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
			if err != nil {
				in.Close()
				return errBuildAction
			}
			writer = io.MultiWriter(hasher, out)
		}
		n, copyErr := io.Copy(writer, io.LimitReader(in, info.Size()+1))
		after, statErr := in.Stat()
		closeErr := in.Close()
		if out != nil {
			closeErr = errors.Join(closeErr, out.Close())
		}
		if copyErr != nil || closeErr != nil || n != info.Size() || statErr != nil || after.Size() != n || after.ModTime() != info.ModTime() {
			return errBuildAction
		}
		copy(inputMeta.digest[:], hasher.Sum(nil))
		summary[rel] = inputMeta
		return nil
	})
	if err != nil {
		return buildInputSummary{}, err
	}
	return summary, nil
}

func snapshotBuildProject(src string) (buildInputSummary, error) {
	return copyBuildProjectSnapshot(src, "")
}

func sameBuildInput(before, after buildInputSummary) bool { return maps.Equal(before, after) }

const buildActionBaseSandbox = "(version 1)\n" +
	"(deny default)\n" +
	"(allow process-exec (literal (param \"EXE\")))\n" +
	"(allow sysctl-read)\n" +
	"(allow file-read-metadata (literal \"/\") (subpath \"/usr\") (subpath \"/System\") (literal \"/private\") (subpath (param \"ROOT\")) (subpath (param \"TMP\")))\n" +
	"(allow file-read* (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/usr/bin\") (subpath \"/usr/share\") (subpath \"/Library/Apple\") (subpath (param \"TOOLS\")) (literal \"/dev/urandom\") (literal \"/private/var/select/sh\") (literal \"/dev/random\") (literal \"/dev/null\"))\n" +
	"(allow file-read* (subpath (param \"ROOT\")))\n" +
	"(allow file-write* (literal \"/dev/null\"))\n" +
	"(allow file-map-executable (subpath \"/System\") (subpath \"/usr/lib\") (subpath \"/usr/bin\") (subpath (param \"TOOLS\")) (literal (param \"EXE\")))\n" +
	"(allow file-read* (subpath \"/private/preboot/Cryptexes\") (subpath \"/private/var/db/dyld\") (subpath \"/usr/share/icu\") (subpath \"/Library/Preferences/Logging\") (literal \"/\"))\n" +
	"(allow file-ioctl (literal \"/dev/null\"))\n"

const buildActionSandbox = buildActionBaseSandbox +
	"(allow file-read* (literal \"/usr/local/bin/node\") (literal \"/opt/homebrew/bin/node\") (literal (param \"EXE\")) (subpath (param \"DEPS\")) (subpath \"/bin\"))\n" +
	"(allow file-map-executable (literal \"/usr/local/bin/node\") (literal \"/opt/homebrew/bin/node\") (subpath (param \"DEPS\")) (subpath \"/bin\"))\n" +
	"(allow file-write* (subpath (param \"ROOT\")))\n" +
	"(allow process-exec (subpath (param \"DEPS\")))\n" +
	"(allow process-fork)\n" +
	"(allow process-exec (subpath (param \"ROOT\")))\n" +
	"(allow process-exec (literal \"/usr/bin/env\") (literal \"/bin/sh\") (literal \"/bin/bash\") (literal \"/usr/bin/bash\") (literal \"/usr/local/bin/node\") (literal \"/opt/homebrew/bin/node\") (literal \"/usr/bin/xcodebuild\") (literal \"/usr/bin/xcrun\"))\n" +
	"(allow file-read* (subpath (param \"TMP\")))\n" +
	"(allow file-write* (subpath (param \"TMP\")))\n"

func runBuildAction(ctx context.Context, root, action string) (any, error) {
	if strings.HasPrefix(action, "xcode-build:") {
		return nil, errBuildAction
	}
	return executeBuild(ctx, root, action, false)
}
func executeBuild(ctx context.Context, root, action string, localXcode bool) (any, error) {
	if !validBuildAction(action) || strings.HasPrefix(action, "xcode-build:") != localXcode {
		return nil, errBuildAction
	}
	root, rootInfo, err := safeBuildRoot(root)
	if err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if action == "simulators" {
		return simulatorCount(ctx)
	}
	exe, args, err := buildActionCommand(action)
	if err != nil {
		return nil, err
	}
	exeInfo, err := buildExecutableStamp(exe)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "cloudcode-build-action-")
	if err != nil {
		return nil, errBuildAction
	}
	defer os.RemoveAll(tmp)
	tmp, err = filepath.EvalSymlinks(tmp)
	if err != nil {
		return nil, errBuildAction
	}
	work := filepath.Join(tmp, "project")
	if err := os.Mkdir(work, 0700); err != nil {
		return nil, errBuildAction
	}
	inputSummary, err := copyBuildProjectSnapshot(root, work)
	if err != nil {
		return nil, err
	}
	deps := filepath.Join(work, "node_modules")
	originalDeps := filepath.Join(root, "node_modules")
	if st, e := os.Lstat(originalDeps); localXcode { /* no live dependency link */
	} else if e == nil {
		actual, err := filepath.EvalSymlinks(originalDeps)
		if err != nil || actual != originalDeps || !st.IsDir() || st.Mode().Perm()&0022 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
			return nil, errBuildAction
		}
		if os.Symlink(originalDeps, deps) != nil {
			return nil, errBuildAction
		}
		deps = originalDeps
	} else if !os.IsNotExist(e) {
		return nil, errBuildAction
	}
	if !sameBuildRoot(root, rootInfo) {
		return nil, errBuildAction
	}
	cache := filepath.Join(tmp, "cache")
	if err := os.Mkdir(cache, 0700); err != nil {
		return nil, errBuildAction
	}
	timeout := 90 * time.Second
	if strings.HasPrefix(action, "xcode-build:") {
		timeout = 180 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	tools := filepath.Dir(exe)
	// Never grant an entire package prefix or a home directory.
	if strings.Contains(exe, "/node_modules/") {
		tools = filepath.Dir(tools)
	}
	if strings.HasPrefix(action, "xcode-build:") {
		args = append(args, "-derivedDataPath", filepath.Join(cache, "DerivedData"), "-disableAutomaticPackageResolution", "-skipPackageUpdates", "CODE_SIGNING_ALLOWED=NO", "CODE_SIGNING_REQUIRED=NO")
	}
	profile := buildActionSandbox
	var metadata []string
	seen := map[string]bool{}
	for _, path := range []string{tools, work, cache, deps} {
		for parent := filepath.Dir(path); parent != "/"; parent = filepath.Dir(parent) {
			if seen[parent] {
				continue
			}
			seen[parent] = true
			key := "ANCESTOR" + strconv.Itoa(len(seen))
			metadata = append(metadata, "-D", key+"="+parent)
			profile += "(allow file-read-metadata (literal (param \"" + key + "\")))\n"
		}
	}
	launch := append(metadata, "-D", "DEPS="+deps, "-D", "ROOT="+work, "-D", "TMP="+cache, "-D", "EXE="+exe, "-D", "TOOLS="+tools, "-p", profile, exe)
	cmd := exec.CommandContext(runCtx, "/usr/bin/sandbox-exec", launch...)
	cmd.Args = append(cmd.Args, args...)
	if localXcode {
		cmd = exec.CommandContext(runCtx, exe, args...)
	}
	cmd.Dir = work
	cmd.Env = []string{
		"PATH=/usr/bin:/bin:/usr/local/bin:/opt/homebrew/bin",
		"HOME=" + cache, "TMPDIR=" + cache, "CI=1", "NO_COLOR=1",
		"npm_config_cache=" + cache, "npm_config_offline=true", "pnpm_config_verify_deps_before_run=false", "pnpm_config_offline=true",
		"npm_config_update_notifier=false", "GIT_CONFIG_GLOBAL=/dev/null",
		"LANG=en_US.UTF-8",
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = 2 * time.Second
	out := &buildActionOutput{}
	cmd.Stdout, cmd.Stderr = out, out
	start := time.Now()
	runErr := cmd.Run()
	if cmd.Process != nil && syscall.Kill(-cmd.Process.Pid, 0) != syscall.ESRCH {
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		return nil, errors.New("构建结束后仍有子进程，已尝试回收，本次结果未确认")
	}
	currentInputs, inputErr := snapshotBuildProject(root)
	currentExe, exeErr := buildExecutableStamp(exe)
	if inputErr != nil || !sameBuildInput(inputSummary, currentInputs) {
		return nil, errors.New("构建期间项目文件已变化，结果已过期，请重新执行")
	}
	if !sameBuildRoot(root, rootInfo) || exeErr != nil || !os.SameFile(exeInfo, currentExe) ||
		runCtx.Err() != nil || out.over {
		return nil, errBuildAction
	}
	exitCode := 0
	if runErr != nil {
		var exitErr *exec.ExitError
		if !errors.As(runErr, &exitErr) {
			return nil, errBuildAction
		}
		exitCode = exitErr.ExitCode()
	}
	summary := "command failed"
	if runErr == nil {
		summary = "completed"
	}
	result := map[string]any{"action": action, "passed": runErr == nil, "exitCode": exitCode,
		"durationMs": time.Since(start).Milliseconds(), "summary": summary}
	if action == "typecheck" && runErr != nil {
		if code, line, column, ok := parseTypeScriptDiagnostic(out.data); ok {
			result["tsErrorCode"] = code
			result["line"] = line
			result["column"] = column
		}
	}
	return result, nil
}

var tsDiagnosticParen = regexp.MustCompile(`(?m)(?:^|\n)[^\r\n()]*\(([0-9]{1,7}),([0-9]{1,7})\):\s*error\s+TS([0-9]{3,7})\b`)
var tsDiagnosticColon = regexp.MustCompile(`(?m)(?:^|\n)[^\r\n:]+:([0-9]{1,7}):([0-9]{1,7})\s+-\s+error\s+TS([0-9]{3,7})\b`)

func parseTypeScriptDiagnostic(output []byte) (code, line, column int, ok bool) {
	for _, re := range []*regexp.Regexp{tsDiagnosticParen, tsDiagnosticColon} {
		match := re.FindSubmatch(output)
		if len(match) != 4 {
			continue
		}
		line64, lineErr := strconv.ParseInt(string(match[1]), 10, 32)
		column64, columnErr := strconv.ParseInt(string(match[2]), 10, 32)
		code64, codeErr := strconv.ParseInt(string(match[3]), 10, 32)
		if lineErr != nil || columnErr != nil || codeErr != nil || line64 < 1 || column64 < 1 || code64 < 1 {
			continue
		}
		return int(code64), int(line64), int(column64), true
	}
	return 0, 0, 0, false
}

func sameBuildRoot(root string, before os.FileInfo) bool {
	st, err := os.Lstat(root)
	return err == nil && os.SameFile(before, st) && st.Mode().Perm()&0022 == 0
}

func simulatorCount(ctx context.Context) (any, error) {
	live, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(live, "/usr/bin/xcrun", "simctl", "list", "devices", "available", "--json")
	cmd.Dir = "/"
	home, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin"}
	data, e := cmd.Output()
	var result struct{ Devices map[string][]json.RawMessage }
	if e != nil || len(data) > 4<<20 || json.Unmarshal(data, &result) != nil || result.Devices == nil {
		return nil, errBuildAction
	}
	n := 0
	for _, group := range result.Devices {
		n += len(group)
	}
	return map[string]any{"action": "simulators", "available": n, "passed": true}, nil
}
func buildActionCommand(action string) (string, []string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", nil, errBuildAction
	}
	switch action {
	case "npm-test":
		p, e := trustedBuildExecutable("/usr/local/bin/npm", "/opt/homebrew/bin/npm")
		return p, []string{"test"}, e
	case "pnpm-test":
		p, e := trustedBuildExecutable("/usr/local/bin/pnpm", "/opt/homebrew/bin/pnpm", filepath.Join(home, ".npm-global/bin/pnpm"))
		return p, []string{"test"}, e
	case "bun-test":
		p, e := trustedBuildExecutable("/usr/local/bin/bun", "/opt/homebrew/bin/bun", filepath.Join(home, ".bun/bin/bun"))
		return p, []string{"test"}, e
	case "typecheck":
		p, e := trustedBuildExecutable("/usr/local/bin/tsc", "/opt/homebrew/bin/tsc", filepath.Join(home, ".npm-global/lib/node_modules/vercel/node_modules/typescript/bin/tsc"))
		return p, []string{"--noEmit"}, e
	case "lint":
		p, e := trustedBuildExecutable("/usr/local/bin/npm", "/opt/homebrew/bin/npm")
		return p, []string{"run", "lint"}, e
	case "build":
		p, e := trustedBuildExecutable("/usr/local/bin/npm", "/opt/homebrew/bin/npm")
		return p, []string{"run", "build"}, e

	default:
		p, e := trustedBuildExecutable("/Applications/Xcode.app/Contents/Developer/usr/bin/xcodebuild")
		if e != nil {
			return "", nil, e
		}
		return p, []string{"-scheme", strings.TrimPrefix(action, "xcode-build:"), "-destination", "generic/platform=iOS", "build"}, nil
	}
}
