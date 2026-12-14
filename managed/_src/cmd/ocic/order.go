package main

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"github.com/MaxHaiCom/cloudcode/internal/ociorder"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

//go:embed order_host.py
var orderHost []byte
var orderClosed = errors.New("主节点住宅出口未通过或已中断。已停止会话，不会改用直连；也请检查是否已有 ocic-primary 会话")
var orderHandshake = errors.New("主节点 SSH 未在传送订单前完成握手")

// Classify only known SSH diagnostics. Do not store, interpolate or print
// raw stderr, host details, keys or arbitrary remote terminal output.
type orderDiagnostic struct {
	code    atomic.Int32
	partial string // only a prefix from the fixed table below, never raw output
}

var diagnosticWords = []struct {
	phrase string
	code   int32
}{
	{"Host key verification failed", 1}, {"REMOTE HOST IDENTIFICATION HAS CHANGED", 1},
	{"Permission denied (publickey", 2}, {"no such identity:", 2}, {"Load key ", 2},
	{"ocic-order.service already exists", 3}, {"ocic-order.service was already loaded", 3},
	{"Connection timed out", 4}, {"Operation timed out", 4}, {"Network is unreachable", 4},
}

func (d *orderDiagnostic) Write(p []byte) (int, error) {
	// os/exec serializes writes to this sink. Keep only the longest known
	// partial match, including when a diagnostic straddles two pipe reads.
	line := d.partial + string(p)
	d.partial = ""
	for _, k := range diagnosticWords {
		if strings.Contains(line, k.phrase) {
			if prev := d.code.Load(); prev == 0 || k.code < prev {
				d.code.Store(k.code)
			}
		}
		for n := min(len(k.phrase)-1, len(line)); n > len(d.partial); n-- {
			if strings.HasSuffix(line, k.phrase[:n]) {
				d.partial = k.phrase[:n]
				break
			}
		}
	}
	return len(p), nil
}

func (d *orderDiagnostic) reason(reply string) error {
	switch reply {
	case "ORDER_BASELINE":
		return errors.New("主节点出口程序摘要校验失败，未发送代理凭据，请核对安装版本")
	case "ORDER_FAILED":
		return errors.New("主节点出口服务启动预检未通过，未发送代理凭据，请核对服务和空闲状态")
	case "":
	default:
		return errors.New("主节点出口握手响应异常，未发送代理凭据")
	}
	switch d.code.Load() {
	case 1:
		return errors.New("主节点 SSH 主机身份校验失败，已停止。请从可信渠道核对主机指纹")
	case 2:
		return errors.New("主节点 SSH 管理身份验证失败，未发送代理凭据，请检查密钥与权限")
	case 3:
		return errors.New("主节点出口服务正在使用，请先检查是否已有会话")
	case 4:
		return fmt.Errorf("网络不可达或超时。%w", orderHandshake)
	}
	return orderHandshake
}

// No shell transport helpers, gateway forwarding or guest fallback route.
const secondaryTransport = "ProxyCommand=none"

const orderStart = `sudo -n /usr/bin/systemd-run --quiet --wait --pipe --collect --unit=ocic-order.service -p RuntimeDirectory=oci-approval -p RuntimeDirectoryMode=0700 -p MemoryMax=128M -p MemorySwapMax=0 -p LimitCORE=0 -p NoNewPrivileges=yes -p IPAddressDeny=any -p RestrictAddressFamilies=AF_UNIX -p RuntimeMaxSec=43200 -p TimeoutStopSec=15s -p 'ExecStopPost=/usr/bin/python3 -IBS /usr/local/libexec/oci-order --stop' /usr/bin/python3 -IBS /usr/local/libexec/oci-order`

func orderSSH(ctx context.Context, home string) *exec.Cmd {
	remote := `test ! -e /run/ocic-installing && test "$(sudo -n /usr/bin/sha256sum /usr/local/libexec/oci-order | /usr/bin/cut -d ' ' -f1)" = ` + digest(orderHost) + ` || { echo ORDER_BASELINE; exit 1; }; ` + orderStart
	return exec.CommandContext(ctx, "/usr/bin/ssh", "-T", "-F", "/dev/null", "-i", filepath.Join(home, ".ssh/cloudcode_admin"), "-l", "ubuntu",
		"-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "StrictHostKeyChecking=yes", "-o", "UpdateHostKeys=no",
		"-o", "BatchMode=yes", "-o", "ConnectTimeout=18", "-o", secondaryTransport, "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
		"-o", "ServerAliveInterval=4", "-o", "ServerAliveCountMax=2", "-o", "ControlMaster=no", "-o", "ControlPath=none", targetAddress, remote)
}

func withOrder(ctx context.Context, home string, fn func(context.Context) error) error {
	// Keep an encrypted marker if the client dies or a release is uncertain.
	guard, err := fleetLease(home)
	if err != nil {
		return err
	}
	defer guard.Close()
	if err = previousLease(guard, false, nil); err != nil {
		return err
	}
	// One reconnect is safe only if no order or guest request was sent.
	e := startOrder(ctx, home, guard, fn)
	if errors.Is(e, orderHandshake) && ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
		return startOrder(ctx, home, guard, fn)
	}
	return e
}
func startOrder(ctx context.Context, home string, guard *ocihistory.Store, fn func(context.Context) error) error {
	if runtime.GOOS != "darwin" || os.Geteuid() == 0 || syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{}) != nil {
		return orderClosed
	}
	parent, kill := context.WithCancel(context.Background())
	defer kill()
	child, stop := context.WithCancel(ctx)
	defer stop()
	cmd := orderSSH(parent, home)
	var diagnostic orderDiagnostic
	cmd.Stderr = &diagnostic
	cmd.WaitDelay = 2 * time.Second
	cmd.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
	w, e := cmd.StdinPipe()
	if e != nil {
		return orderClosed
	}
	defer w.Close()
	r, e := cmd.StdoutPipe()
	if e != nil || cmd.Start() != nil {
		return orderClosed
	}
	finished := false
	defer func() {
		if !finished {
			kill()
			cmd.Wait()
		}
	}()
	lines := make(chan string, 2)
	go func() {
		defer close(lines)
		scan := bufio.NewScanner(r)
		scan.Buffer(make([]byte, 128), 128)
		for scan.Scan() {
			select {
			case lines <- scan.Text():
			case <-parent.Done():
				return
			}
		}
	}()
	expect := func(want string, d time.Duration) bool {
		select {
		case <-ctx.Done():
			return false
		case <-time.After(d):
			return false
		case s := <-lines:
			return s == want
		}
	}
	fmt.Fprintln(os.Stderr, "正在核验主节点固定出口和 Anthropic TLS，尚未启动 Claude…")
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(26 * time.Second):
		return diagnostic.reason("")
	case reply, ok := <-lines:
		if !ok {
			kill()
			cmd.Wait()
			finished = true
			return diagnostic.reason("")
		}
		if reply != "ORDER_READY" {
			return diagnostic.reason(reply)
		}
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if e = setOwner(guard, historyScope); e != nil {
		return e
	}
	if e = ociorder.Deliver(w); e != nil {
		return e
	}
	if !expect("ORDER_LIVE", 50*time.Second) {
		return fmt.Errorf("住宅代理、双站地址或目标 TLS 启动检查未完成，Claude 未启动。%w", orderClosed)
	}
	fmt.Fprintln(os.Stderr, "主节点双站出口一致 · "+ociorder.IP+" · Anthropic TLS 已验证")
	done := make(chan error, 1)
	go func() { done <- fn(child) }()
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	reason := "控制连接提前关闭"
	for {
		select {
		case e := <-done:
			if _, err := w.Write([]byte("q")); err != nil || !expect("ORDER_CLOSED", 18*time.Second) {
				return errors.Join(e, fmt.Errorf("尚未收到主节点出口回收确认。%w", orderClosed))
			}
			w.Close()
			timeout := time.AfterFunc(20*time.Second, kill)
			err := cmd.Wait()
			timeout.Stop()
			finished = true
			if err != nil {
				return errors.Join(e, orderClosed)
			}
			return errors.Join(e, setOwner(guard, "clear"))
		case <-ticker.C:
			if _, err := w.Write([]byte(".")); err == nil && expect("ALIVE", 5*time.Second) {
				continue
			}
			reason = "未收到出口保活响应"
		case <-lines:
		case <-ctx.Done():
			reason = "本机取消"
		}
		stop()
		interrupted := fmt.Errorf("%s。%w", reason, orderClosed)
		// Stop sending heartbeats even if the interactive guest stalls.
		w.Close()
		select {
		case e := <-done:
			return errors.Join(e, interrupted)
		case <-time.After(6 * time.Second):
			return interrupted
		}
	}
}
func checkOrder(ctx context.Context, home string, duration time.Duration) error {
	e := withOrder(ctx, home, func(live context.Context) error {
		fmt.Fprintf(os.Stderr, "正在持续检查 %s，按 Ctrl+C 可中止\n", duration)
		select {
		case <-time.After(duration):
			return nil
		case <-live.Done():
			return live.Err()
		}
	})
	if e == nil {
		fmt.Println("出口持续检查通过，临时身份和连接已回收，未登录账号")
		fmt.Println("双站结果限主节点检测请求。目标 TLS 只核验证书，不能确认服务端记录的 IP，也不覆盖 Mac 浏览器或外部 MCP。")
	}
	return e
}
