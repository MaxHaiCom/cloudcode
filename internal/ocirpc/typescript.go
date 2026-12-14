package ocirpc

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// TypeScript 5.9.3, lib/typescript.js. Execute only copied,
// verified compiler bytes. Never load a project's parser, tsconfig or plugins.
const tsSHA = "3ae902c92cc44dace175c0e69e13a4b0899f6983c6121d76b9ab8dd5795e7675"
const tsParse = `
const ts=require("./ts.cjs"), src=require("node:fs").readFileSync(0,"utf8");
const f=ts.createSourceFile("input"+process.argv[1],src,ts.ScriptTarget.Latest,false);
const d=f.parseDiagnostics[0];
const pos=d&&f.getLineAndCharacterOfPosition(d.start||0);
process.stdout.write(JSON.stringify(d?[pos.line+1,pos.character+1]:[0,0]));
`

func tsRuntime() (string, []byte) {
	if runtime.GOOS != "darwin" {
		return "", nil
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return "", nil
	}
	node := "/usr/local/bin/node"
	st, e := os.Lstat(node)
	if e != nil || !st.Mode().IsRegular() || st.Sys().(*syscall.Stat_t).Uid != 0 || st.Mode().Perm()&0022 != 0 {
		return "", nil
	}
	file := filepath.Join(home, ".local/share/cloudcode/typescript/node_modules/typescript/lib/typescript.js")
	if f, e := os.Lstat(file); e != nil || !f.Mode().IsRegular() || f.Size() != 9112572 {
		return "", nil
	}
	b, e := os.ReadFile(file)
	if e != nil || sha(string(b)) != tsSHA {
		return "", nil
	}
	return node, b
}
func TypeScriptReady() bool { node, _ := tsRuntime(); return node != "" }
func checkTS(ctx context.Context, src, ext string, r Syntax) (Syntax, error) {
	node, b := tsRuntime()
	if node == "" {
		return r, errCheck
	}
	d, e := os.MkdirTemp("", "cloudcode-ts-")
	if e != nil {
		return r, errCheck
	}
	defer os.RemoveAll(d)
	if os.WriteFile(filepath.Join(d, "ts.cjs"), b, 0600) != nil {
		return r, errCheck
	}
	ctx, stop := context.WithTimeout(ctx, 6*time.Second)
	defer stop()
	c := exec.CommandContext(ctx, node, "--no-global-search-paths", "-e", tsParse, ext)
	c.Dir = d
	c.Env = []string{"HOME=" + d, "PATH=/usr/bin:/bin", "TMPDIR=" + d}
	c.Stdin = strings.NewReader(src)
	data, e := c.Output()
	var pos []int
	if e != nil || json.Unmarshal(data, &pos) != nil || len(pos) != 2 {
		return r, errCheck
	}
	r.Line = pos[0]
	r.Column = pos[1]
	r.Valid = r.Line == 0
	return r, nil
}
