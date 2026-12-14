package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

var label = regexp.MustCompile("^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
var channelName = regexp.MustCompile("^[a-f0-9]{32}[.]sock$")
var errHost = errors.New("set CLOUDCODE_HOST to the verified DNS name or IPv4 address of your dedicated host")

func serverName(_ string) (string, error) {
	name := os.Getenv("CLOUDCODE_HOST")
	if name == "" || len(name) > 253 || strings.EqualFold(name, "localhost") {
		return "", errHost
	}
	if ip, err := netip.ParseAddr(name); err == nil {
		if !ip.Is4() || !ip.IsGlobalUnicast() {
			return "", errHost
		}
		return name, nil
	}
	parts := strings.Split(name, ".")
	if len(parts) < 2 || !strings.ContainsAny(strings.ToLower(parts[len(parts)-1]), "abcdefghijklmnopqrstuvwxyz") {
		return "", errHost
	}
	for _, part := range parts {
		if !label.MatchString(part) {
			return "", errHost
		}
	}
	return strings.ToLower(name), nil
}

// No project-supplied command line or ssh_config. Both endpoints must already
// be provisioned. Only a random, private stream-local socket is forwarded.
func sshArgs(host, key, remote, local string) []string {
	args := []string{"-F", "/dev/null", "-tt", "-i", key, "-l", "cloudcode"}
	for _, opt := range []string{"IdentitiesOnly=yes", "IdentityAgent=none", "BatchMode=yes", "StrictHostKeyChecking=yes", "UpdateHostKeys=no", "EscapeChar=none", "ForwardAgent=no", "ForwardX11=no", "EnableEscapeCommandline=no", "ExitOnForwardFailure=yes", "ControlMaster=no", "ControlPath=none", "ConnectTimeout=18", "ProxyCommand=none", "ServerAliveInterval=5", "ServerAliveCountMax=2"} {
		args = append(args, "-o", opt)
	}
	if remote != "" {
		args = append(args, "-R", remote+":"+local)
	}
	return append(args, host, guestPath, "_guest", remote)
}

func preflight(home string) (string, error) {
	name, err := serverName(home)
	if err != nil {
		return "", err
	}
	key := filepath.Join(home, ".ssh", "cloudcode")
	st, e := os.Lstat(key)
	if e != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Nlink != 1 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
		return "", errors.New("dedicated SSH identity ~/.ssh/cloudcode missing or unsafe")
	}
	args := sshArgs(name, key, runDir+"/"+strings.Repeat("0", 32)+".sock", "/tmp/example/b")
	if exec.Command("/usr/bin/ssh", append([]string{"-G"}, args...)...).Run() != nil {
		return "", errors.New("unsupported OpenSSH client options")
	}
	return key, nil
}

func remoteCheck(mode string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	key, err := preflight(home)
	if err != nil {
		return err
	}
	name, err := serverName(home)
	if err != nil {
		return err
	}
	ctx, stop := macSignals()
	defer stop()
	if mode == "account" {
		args := sshArgs(name, key, "", "")
		return terminal(ctx, append(args[:len(args)-2], "_account"))
	}
	return demo(func(local string, round int) error {
		var nonce [16]byte
		if _, e := rand.Read(nonce[:]); e != nil {
			return e
		}
		remote := runDir + "/" + hex.EncodeToString(nonce[:]) + ".sock"
		args := sshArgs(name, key, remote, local)
		args[len(args)-2] = "_sample"
		return terminal(ctx, append(args, strconv.Itoa(round)))
	})
}

func runtimeReady() error {
	if runtime.GOOS != "linux" || os.Geteuid() == 0 {
		return unsafeGuest
	}
	st, e := os.Lstat(runDir)
	if e != nil || !st.IsDir() || st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return unsafeGuest
	}
	var fs syscall.Statfs_t
	if syscall.Statfs(runDir, &fs) != nil || fs.Type != 0x01021994 {
		return unsafeGuest
	}
	return nil
}
func checkGuest(sock string) error {
	if runtimeReady() != nil || !channelName.MatchString(filepath.Base(sock)) || sock != filepath.Join(runDir, filepath.Base(sock)) {
		return unsafeGuest
	}
	st, e := os.Lstat(sock)
	if e != nil || st.Mode()&os.ModeSocket == 0 || st.Mode().Perm()&0077 != 0 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() {
		return unsafeGuest
	}
	return nil
}
func guestAccount() (result error) {
	if e := runtimeReady(); e != nil {
		return e
	}
	cfg := filepath.Join(runDir, "profile")
	st, err := os.Lstat(cfg)
	if err != nil || !st.IsDir() {
		return errAuth
	}
	lock, e := os.OpenFile(cfg, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return errProfile
	}
	defer lock.Close()
	if e := supervise(); e != nil {
		return e
	}
	defer func() {
		if drainTree() != nil {
			result = errProfile
		}
	}()
	if st.Mode().Perm() != 0700 || int(st.Sys().(*syscall.Stat_t).Uid) != os.Getuid() || syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return errProfile
	}
	if _, e := os.Lstat(filepath.Join(cfg, marker)); !os.IsNotExist(e) || (&profile{cfg, lock}).inspect(false) != nil {
		return errProfile
	}
	d, e := os.MkdirTemp(runDir, "audit-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(d)
	e = checkSubscription(context.Background(), d, guestEnv(d, cfg, digest([]byte("login"))))

	if e == nil {
		fmt.Println("Claude Code personal subscription recognized. No model prompt sent.")
	}
	return e
}
