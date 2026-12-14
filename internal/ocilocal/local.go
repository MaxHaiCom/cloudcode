// Package ocilocal runs only the Mac user's fixed, session-specific actions.
package ocilocal

import (
	"context"
	"errors"
	"io/fs"
	"path"
	"runtime"
	"strings"
	"time"
)

type Files interface {
	Granted() []string
	Read(string) (string, string, error)
}
type Plan struct {
	Git      bool
	Language string
	Dir      string
}

var denied = errors.New("本机动作未获授权、沙箱或工具不可用，或文件已变化")
var busy = make(chan struct{}, 1)

func (p Plan) Validate(names []string) error {
	if p.Git && len(names) == 0 {
		return denied
	}
	if p.Language == "" {
		if p.Dir != "" {
			return denied
		}
		return nil
	}
	if p.Language != "go" && p.Language != "python" {
		return denied
	}
	if p.Dir != "" && (!fs.ValidPath(p.Dir) || strings.ContainsAny(p.Dir, "\\\r\n\x00")) {
		return denied
	}
	for _, n := range names {
		if p.include(n) {
			return nil
		}
	}
	return denied
}
func (p Plan) include(n string) bool {
	d := p.Dir
	if d == "" {
		d = "."
	}
	if p.Language == "go" {
		return path.Dir(n) == d && strings.HasSuffix(n, ".go")
	}
	return strings.HasSuffix(n, ".py") && (d == "." || strings.HasPrefix(n, d+"/"))
}
func (p Plan) Run(ctx context.Context, root string, files Files, action string) (any, error) {
	names := files.Granted()
	if runtime.GOOS != "darwin" || ctx.Err() != nil || p.Validate(names) != nil {
		return nil, denied
	}
	select {
	case busy <- struct{}{}:
		defer func() { <-busy }()
	default:
		return nil, errors.New("另一项本机诊断正在运行")
	}
	ctx, stop := context.WithTimeout(ctx, 55*time.Second)
	defer stop()
	hashes := map[string]string{}
	sources := map[string]string{}
	for _, n := range names {
		if action == "mac_test" && !p.include(n) {
			continue
		}
		b, h, e := files.Read(n)
		if e != nil || !fs.ValidPath(n) || n == "." {
			return nil, denied
		}
		sources[n], hashes[n] = b, h
	}
	if len(sources) == 0 {
		return nil, denied
	}
	var result any
	var e error
	switch {
	case action == "mac_git_status" && p.Git:
		var states []FileState
		states, e = git(ctx, root, sources)
		result = map[string]any{"files": states}
	case action == "mac_test" && p.Language != "":
		result, e = p.test(ctx, sources, hashes)
	default:
		return nil, denied
	}
	if e != nil {
		return nil, e
	}
	for n, h := range hashes {
		if _, fresh, e := files.Read(n); e != nil || h != fresh {
			return nil, denied
		}
	}
	if ctx.Err() != nil {
		return nil, denied
	}
	return result, nil
}
