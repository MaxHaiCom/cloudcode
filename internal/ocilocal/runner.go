package ocilocal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The runtime has no project directory, network, shell, writable source,
// developer configuration, inherited environment or writable scratch area.
// The compiler has a private scratch tree and can only run bundled tools.
const profile = `(version 1)
(deny default)
(allow process-exec (literal (param "EXE")))
(allow sysctl-read)
(allow file-read* (subpath "/System") (subpath "/usr/lib") (subpath "/usr/share") (subpath "/Library/Apple") (subpath (param "TOOLS")) (literal "/dev/urandom") (literal "/dev/random") (literal "/dev/null"))
(allow file-read* (subpath (param "ROOT")))
(allow file-write* (literal "/dev/null"))
(allow file-map-executable (subpath "/System") (subpath "/usr/lib") (subpath (param "TOOLS")) (literal (param "EXE")))
(allow file-read* (subpath "/private/preboot/Cryptexes") (subpath "/private/var/db/dyld") (subpath "/usr/share/icu") (subpath "/Library/Preferences/Logging") (literal "/"))
(allow file-ioctl (literal "/dev/null"))
`
const build = `(allow process-fork)
(allow file-write* (subpath (param "ROOT")))
(allow process-exec (subpath (param "TOOLS")))
`
const xcode = "/Applications/Xcode.app/Contents/Developer"

type bounded struct {
	buf    bytes.Buffer
	excess bool
}

func (b *bounded) Write(p []byte) (int, error) {
	if b.buf.Len()+len(p) > 256<<10 {
		b.excess = true
		return 0, denied
	}
	return b.buf.Write(p)
}
func run(parent context.Context, limit time.Duration, work, root, tools, exe, extra string, env []string, args ...string) ([]byte, bool, error) {
	ctx, stop := context.WithTimeout(parent, limit)
	defer stop()
	// Only constant shell source, no interpolation. Limits precede Seatbelt.
	launcher := []string{"-c", `ulimit -c 0 && ulimit -t 40 && ulimit -f 131072 && exec "$@"`,
		"cloudcode", "/usr/bin/sandbox-exec", "-D", "WORK=" + work, "-D", "EXE=" + exe, "-D", "TOOLS=" + tools, "-D", "ROOT=" + root, "-p", profile + extra, exe}
	cmd := exec.CommandContext(ctx, "/bin/sh", append(launcher, args...)...)
	cmd.Dir = work
	cmd.Env = append([]string{"PATH=/usr/bin:/bin", "LANG=C", "HOME=/var/empty", "TMPDIR=" + root + "/temp"}, env...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 2 * time.Second
	out := new(bounded)
	cmd.Stdout = out
	if extra == build {
		cmd.Stderr = out
	}
	e := cmd.Run()
	if ctx.Err() != nil || out.excess {
		return nil, false, denied
	}
	var exit *exec.ExitError
	if e != nil && (!errors.As(e, &exit) || exit.ExitCode() != 1) {
		return nil, false, denied
	}
	return out.buf.Bytes(), e == nil, nil
}

const script = `import sys,os,unittest,io,re,importlib.util,traceback
sys.path.insert(0,os.getcwd())
paths=[p for p in sys.argv[1:] if p.endswith('.py') and (os.path.basename(p).startswith('test') or os.path.basename(p).endswith('_test.py'))]
suite=unittest.TestSuite()
errors=[]
for index,path in enumerate(paths):
 try:
  package=os.path.dirname(path)
  name=("cloudcode_test_%d"%index)
  if package and os.path.isfile(os.path.join(package,"__init__.py")):
   name=os.path.splitext(path)[0].replace(os.sep,".")
  spec=importlib.util.spec_from_file_location(name,path)
  if spec is None or spec.loader is None: raise ImportError("cannot load test")
  module=importlib.util.module_from_spec(spec)
  sys.modules[spec.name]=module
  spec.loader.exec_module(module)
  group=unittest.defaultTestLoader.loadTestsFromModule(module)
  if group.countTestCases()==0: raise ValueError("no unittest cases in selected test module")
  suite.addTests(group)
 except BaseException:
  errors.append((path,traceback.format_exc()))
stream=io.StringIO()
result=unittest.TextTestRunner(stream=stream).run(suite)
for path,description in errors:
 print("CLOUDCODE_LINE "+path+":1:")
 print("CLOUDCODE_IMPORT_ERROR")
n=result.testsRun-len(result.skipped)
for _,description in (result.failures+result.errors):
 for filename,line in re.findall(r'File "([^"\n]+)", line (\d+)',description)[-8:]:
  print("CLOUDCODE_LINE "+os.path.relpath(filename)+":"+line+":")
print("CLOUDCODE_RESULT",n,len(result.failures),len(result.errors)+len(errors))
sys.exit(0 if n>0 and not errors and result.wasSuccessful() else 1)`

type Results struct {
	Locations []Location        `json:"locations,omitempty"`
	Language  string            `json:"language"`
	Passed    bool              `json:"passed"`
	Tests     int               `json:"tests"`
	Phase     string            `json:"phase"`
	Sources   map[string]string `json:"sha256"`
}
type Location struct {
	Path string `json:"path"`
	Line int    `json:"line"`
}

var locPattern = regexp.MustCompile(`(?m)^(?:CLOUDCODE_LINE |[ \t]*)(?:\./)?([^:\r\n]{1,512}\.(?:go|py)):(\d{1,7}):`)

// Never echo arbitrary process output or unapproved file names.
func (r *Results) locate(raw []byte, dir string, sources map[string]string) {
	for _, m := range locPattern.FindAllSubmatch(raw, 32) {
		n := filepath.Join(dir, string(m[1]))
		line, e := strconv.Atoi(string(m[2]))
		if content, ok := sources[n]; ok && e == nil && line > 0 && line <= strings.Count(content, "\n")+1 {
			r.Locations = append(r.Locations, Location{n, line})
			if len(r.Locations) == 12 {
				return
			}
		}
	}
}

func (p Plan) test(ctx context.Context, sources, hashes map[string]string) (Results, error) {
	r := Results{Language: p.Language, Phase: "test", Sources: hashes}
	tmp, e := os.MkdirTemp("", "cloudcode-unit-")
	if e != nil {
		return r, denied
	}
	defer os.RemoveAll(tmp)
	root, e := filepath.EvalSymlinks(tmp)
	if e != nil {
		return r, denied
	}
	work := filepath.Join(root, "src")
	if os.Mkdir(filepath.Join(root, "temp"), 0700) != nil {
		return r, denied
	}
	for n, b := range sources {
		dst := filepath.Join(work, n)
		if os.MkdirAll(filepath.Dir(dst), 0700) != nil {
			return r, denied
		}
		f, e := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0400)
		if e != nil {
			return r, denied
		}
		_, e = f.WriteString(b)
		if f.Close() != nil || e != nil {
			return r, denied
		}
	}
	work = filepath.Join(work, p.Dir)
	if p.Language == "python" {
		bin, e := filepath.EvalSymlinks(xcode + "/usr/bin/python3")
		if e != nil {
			return r, denied
		}
		tools := filepath.Dir(filepath.Dir(bin))
		exe := filepath.Join(tools, "Resources/Python.app/Contents/MacOS/Python")
		args := []string{"-IBS", "-c", script}
		for name := range sources {
			if strings.HasSuffix(name, ".py") && (strings.HasPrefix(filepath.Base(name), "test") || strings.HasSuffix(filepath.Base(name), "_test.py")) {
				rel, err := filepath.Rel(filepath.Clean(p.Dir), name)
				if err != nil || !filepath.IsLocal(rel) {
					return r, denied
				}
				args = append(args, rel)
			}
		}
		sort.Strings(args[3:])
		raw, ok, e := run(ctx, 15*time.Second, work, root, tools, exe, "", nil, args...)
		if e != nil {
			return r, e
		}
		lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
		var failures, errs, scanned int
		if len(lines) == 0 {
			return r, denied
		}
		scanned, e = fmt.Sscanf(lines[len(lines)-1], "CLOUDCODE_RESULT %d %d %d", &r.Tests, &failures, &errs)
		if e != nil || scanned != 3 || r.Tests < 0 {
			return r, denied
		}
		r.Passed = ok && r.Tests > 0 && failures == 0 && errs == 0
		if !r.Passed {
			r.locate(raw, p.Dir, sources)
		}
		return r, nil
	}
	exe, e := filepath.EvalSymlinks("/opt/homebrew/bin/go")
	if e != nil || !strings.HasPrefix(exe, "/opt/homebrew/Cellar/go/") || !strings.HasSuffix(exe, "/libexec/bin/go") {
		return r, denied
	}
	tools := filepath.Dir(filepath.Dir(exe))
	testbin := filepath.Join(root, "tester")
	env := []string{"GOCACHE=" + root + "/temp/cache", "GOROOT=" + tools, "GOENV=off", "GO111MODULE=off", "GOPATH=" + root + "/temp/gopath", "CGO_ENABLED=0", "GOPROXY=off", "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=-buildvcs=false", "GOMAXPROCS=3"}
	log, ok, e := run(ctx, 38*time.Second, work, root, tools, exe, build, env, "test", "-c", "-vet=off", "-o", testbin, ".")
	if e != nil {
		return r, e
	}
	if !ok {
		r.Phase = "compile"
		r.locate(log, p.Dir, sources)
		return r, nil
	}
	if info, e := os.Lstat(testbin); e != nil || !info.Mode().IsRegular() {
		r.Phase = "no-tests"
		return r, nil
	}
	raw, ok, e := run(ctx, 15*time.Second, work, root, "/usr/lib", testbin, "", []string{"GOMAXPROCS=2"}, "-test.v", "-test.timeout=12s")
	if e != nil {
		return r, e
	}
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(l, "--- PASS: ") || strings.HasPrefix(l, "--- FAIL: ") {
			r.Tests++
		}
	}
	r.Passed = ok && r.Tests > 0 && bytes.HasSuffix(raw, []byte("PASS\n"))
	if !r.Passed {
		r.locate(raw, p.Dir, sources)
	}
	return r, nil
}
