package ocirpc

import (
	"context"
	"encoding/json"
	"errors"
	"go/parser"
	"go/scanner"
	"go/token"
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

// Report only structural diagnostics, never source excerpts or stderr.
type Syntax struct {
	Format string `json:"format"`
	Valid  bool   `json:"valid"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	SHA    string `json:"sha256"`
}

var errCheck = errors.New("cannot check this file or parser unavailable")
var checkSlots = make(chan struct{}, 2)
var location = regexp.MustCompile(`(?m)^(?:<stdin>|\[stdin\]):([0-9]+)(?::([0-9]+))?`)
var pyLine = regexp.MustCompile(`(?m)^\s*File "<stdin>", line ([0-9]+)`)

type diagnostic []byte

func (d *diagnostic) Write(b []byte) (int, error) {
	n := len(b)
	if left := 4096 - len(*d); left > 0 {
		*d = append(*d, b[:min(left, n)]...)
	}
	return n, nil
}

func Check(ctx context.Context, s Files, name string) (Syntax, error) {
	var result Syntax
	select {
	case checkSlots <- struct{}{}:
		defer func() { <-checkSlots }()
	case <-ctx.Done():
		return result, errCheck
	default:
		return result, errCheck
	}
	src, hash, e := s.Read(name)
	if e != nil || ctx.Err() != nil || len(src) > 256<<10 || hash != sha(src) {
		return result, errCheck
	}
	result.SHA = hash
	var command []string
	switch strings.ToLower(filepath.Ext(name)) {
	case ".ts", ".tsx", ".mts", ".cts":
		result.Format = "TypeScript"
		return checkTS(ctx, src, strings.ToLower(filepath.Ext(name)), result)
	case ".json":
		result.Format = "JSON"
		var raw json.RawMessage
		e = json.Unmarshal([]byte(src), &raw)
		result.Valid = e == nil
		if x, ok := e.(*json.SyntaxError); ok && x.Offset > 0 && int(x.Offset) <= len(src) {
			prefix := src[:x.Offset-1]
			result.Line = strings.Count(prefix, "\n") + 1
			result.Column = len(prefix) - strings.LastIndex(prefix, "\n")
		}
		return result, nil
	case ".go":
		result.Format = "Go"
		_, e = parser.ParseFile(token.NewFileSet(), "input.go", src, parser.SkipObjectResolution)
		result.Valid = e == nil
		if list, ok := e.(scanner.ErrorList); ok && len(list) > 0 {
			result.Line = list[0].Pos.Line
			result.Column = list[0].Pos.Column
		}
		return result, nil
	case ".py":
		result.Format = "Python"
		command = []string{"/usr/bin/python3", "-IBS", "-c", "import ast,sys; ast.parse(sys.stdin.buffer.read().decode('utf-8'), filename='<stdin>')"}
	case ".swift":
		result.Format = "Swift"
		command = []string{"/usr/bin/swiftc", "-frontend", "-parse", "-"}
	case ".js", ".mjs", ".cjs":
		result.Format = "JavaScript"
		mode := "module"
		if strings.EqualFold(filepath.Ext(name), ".cjs") {
			mode = "commonjs"
		}
		command = []string{"/usr/local/bin/node", "--check", "--input-type=" + mode}
	default:
		return result, errCheck
	}
	if runtime.GOOS != "darwin" {
		return result, errCheck
	}
	st, e := os.Lstat(command[0])
	if e != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return result, errCheck
	}
	d, e := os.MkdirTemp("", "cloudcode-parse-")
	if e != nil {
		return result, errCheck
	}
	defer os.RemoveAll(d)
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	p := exec.CommandContext(ctx, command[0], command[1:]...)
	p.Dir = d
	p.Env = []string{"HOME=" + d, "TMPDIR=" + d, "PATH=/usr/bin:/bin", "LANG=en_US.UTF-8"}
	p.Stdin = strings.NewReader(src)
	var message diagnostic
	p.Stderr = &message
	p.WaitDelay = time.Second
	e = p.Run()
	if ctx.Err() != nil {
		return result, errCheck
	}
	if e == nil {
		result.Valid = true
		return result, nil
	}
	if p.ProcessState == nil || p.ProcessState.ExitCode() != 1 {
		return result, errCheck
	}
	loc := location.FindSubmatch(message)
	if result.Format == "Python" {
		loc = pyLine.FindSubmatch(message)
	}
	if len(loc) < 2 {
		return result, errCheck
	}
	result.Line, _ = strconv.Atoi(string(loc[1]))
	if len(loc) > 2 {
		result.Column, _ = strconv.Atoi(string(loc[2]))
	}
	return result, nil
}
