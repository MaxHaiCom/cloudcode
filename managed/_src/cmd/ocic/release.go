//go:build darwin

package main

import (
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
)

//go:embed update/*.py update/anthropic.gpg
var releases embed.FS

func release(mode string) error {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 {
		return errArgs
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	exe, e = filepath.EvalSymlinks(exe)
	if e != nil {
		return e
	}
	// Only a pinned public key, fixed scripts and the already public destination.
	var code strings.Builder
	code.WriteString("import base64\n")
	for _, m := range [][2]string{{"KEY", "anthropic.gpg"}, {"TRUST", "trust.py"}, {"UPLOAD", "upload.py"}, {"HOST_PY", "host.py"}} {
		b, e := releases.ReadFile("update/" + m[1])
		if e != nil {
			return e
		}
		fmt.Fprintf(&code, "%s=base64.b64decode('%s')\n", m[0], base64.StdEncoding.EncodeToString(b))
	}
	code.WriteString("exec(TRUST)\nAPPROVED=b'" + ociorder.IP + "'\n")
	for _, f := range []string{"transport", "client"} {
		b, e := releases.ReadFile("update/" + f + ".py")
		if e != nil {
			return e
		}
		code.Write(b)
		code.WriteString("\n")
	}
	return execRelease(code.String(), exe, mode, home)
}

// Keep the updater at the caller's PID. An interrupted launcher must not
// leave an autonomous process able to acknowledge a pending transaction.
func execRelease(code, exe, mode, home string) error {
	if e := os.Chdir("/"); e != nil {
		return e
	}
	const py = "/usr/bin/python3"
	return syscall.Exec(py, []string{py, "-IBS", "-c", code, exe, mode},
		[]string{"HOME=" + home, "PATH=/usr/bin:/bin:/opt/homebrew/bin", "LANG=en_US.UTF-8"})
}

func sessionLock() (*os.File, error) {
	exe, e := os.Executable()
	if e != nil {
		return nil, e
	}
	lock, e := os.Open(exe)
	if e != nil {
		return nil, e
	}
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_SH|syscall.LOCK_NB) != nil {
		lock.Close()
		return nil, errors.New("正在核验新版 Claude，请稍后重新打开")
	}
	return lock, nil
}
