package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ociview"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed novnc-1.6.0.zip
var viewerZip []byte

const webPin = "REBUILD_PIN_003"
const webPath = "/opt/ocic-browser-013/control.py"

var webError = errors.New("主节点浏览器未就绪或连接中断。未使用本机浏览器替代，请检查 browser status 和 lease-check")

func webCommand(ctx context.Context, home, mode string) *exec.Cmd {
	path, pin := webPath, webPin
	if mode == "map" || mode == "map-check" {
		path, pin = appPath, appPin
		if mode == "map-check" {
			mode = "check"
		} else {
			mode = "view"
		}
	}
	if native, firefox, test := windowMode(mode); native {
		mode = "view"
		if test {
			mode = "check"
		}
		if firefox {
			path, pin = firefoxPath, firefoxPin
		}
	}
	switch mode {
	case "check", "view", "login", "backup", "status":
	default:
		panic("unknown browser operation")
	}
	p := orderSSH(ctx, home)
	p.Args[len(p.Args)-1] = `test "$(sudo -n /usr/bin/sha256sum ` + path + ` | /usr/bin/cut -d ' ' -f1)" = ` + pin + ` && exec sudo -n /usr/bin/python3 -IBS ` + path + " " + mode
	p.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
	p.WaitDelay = 2 * time.Second
	return p
}

type browserLink struct {
	*bufio.Reader
	io.WriteCloser
	once sync.Once
}

func (b *browserLink) Close() error { b.once.Do(func() { _ = b.WriteCloser.Close() }); return nil }

func browserClient(ctx context.Context, home, mode string, login []string) (result error) {
	life, stop := context.WithCancel(ctx)
	defer stop()
	if login != nil && mode != "map" && mode != "map-check" {
		mode = "login"
	}
	p := webCommand(life, home, mode)
	in, e := p.StdinPipe()
	if e != nil {
		return webError
	}
	out, e := p.StdoutPipe()
	if e != nil || p.Start() != nil {
		return webError
	}
	b := &browserLink{Reader: bufio.NewReaderSize(out, 4096), WriteCloser: in}
	defer func() {
		b.Close()
		deadline := time.AfterFunc(10*time.Second, stop)
		_, _ = io.Copy(io.Discard, out)
		waitErr := p.Wait()
		deadline.Stop()
		if waitErr != nil && result == nil && login == nil && ctx.Err() == nil {
			result = errors.New("远端桌面退出异常。请用 browser status 和 lease-check 核实回收结果")
		}
	}()
	timeout := time.AfterFunc(100*time.Second, stop)
	line, e := b.ReadSlice('\n')
	timeout.Stop()
	if mode == "map" || mode == "map-check" {
		if e == nil && string(line) == "WEB_FAIL_PRIVACY\n" {
			return errors.New("主节点浏览器权限自检未通过，未启动个人资料。请用 browser map check 复查")
		}
		if e != nil || string(line) != "APP_READY\n" {
			return appError
		}
		if login == nil {
			return appView(life, home, b, mode == "map-check", stop)
		}
		return mappedLogin(life, home, b, login, stop)
	}
	native, firefox, windowTest := windowMode(mode)
	if e == nil && firefox {
		switch string(line) {
		case "WEB_FAIL_RESOURCE\n":
			return errors.New("云端 Firefox 资源不足，已停止。请检查桌面任务数和内存")
		case "WEB_FAIL_DESKTOP\n", "WEB_FAIL_BROWSER\n":
			return errors.New("云端 Firefox 或桌面未能启动。请核对云端桌面和资料目录")
		case "WEB_FAIL_EGRESS\n", "WEB_FAIL_ISOLATION\n":
			return errors.New("云端 Firefox 出口或隔离检查未通过，已停止")
		case "WEB_FAIL_PAGE\n":
			return errors.New("出口检查已通过，未识别到预期网页或验证页。未判断账号状态")
		}
	}
	if e != nil || (string(line) != "WEB_READY\n" && (!(mode == "check" || windowTest) || string(line) != "WEB_CHALLENGE\n")) {
		return webError
	}
	if mode == "check" {
		deadline := time.AfterFunc(15*time.Second, stop)
		defer deadline.Stop()
		challenge := string(line) == "WEB_CHALLENGE\n"
		if e = rfbCheck(b); e != nil {
			return e
		}
		fmt.Println("主节点 Chromium 双站固定出口、代理故障关闭、直连阻断、1440×900 图形画面通过。使用临时空目录，未登录。")
		if challenge {
			fmt.Println("当前网页要求人工验证，请在 browser 画面自行完成。未验证账号登录。")
		} else {
			fmt.Println("页面已显示 Claude 标题，未验证账号登录。")
		}
		return nil
	}
	assets, e := zip.NewReader(bytes.NewReader(viewerZip), int64(len(viewerZip)))
	if e != nil {
		return webError
	}
	if native {
		label := "Chromium"
		if firefox {
			label = "Firefox ESR"
		}
		if !windowTest {
			fmt.Fprintln(os.Stderr, "主节点 "+label+" · 独立窗口 · 关闭窗口即回收桌面，最长 60 分钟。账号由你本人操作。")
		}
		challenge := string(line) == "WEB_CHALLENGE\n"
		if e := nativeWindow(life, b, assets, windowTest); e != nil {
			return e
		}
		if windowTest {
			fmt.Println("主节点 " + label + " · 临时资料、双站出口、断网保护、独立窗口 1440×900 画布通过。未提交登录。")
			if challenge {
				fmt.Println("网页当前显示验证页，须本人操作。")
			} else {
				fmt.Println("已看到 Claude 页面标题，账号验证状态未知。")
			}
		}
		return nil
	}
	fmt.Fprintln(os.Stderr, "已启动主节点独立桌面，最长 60 分钟。关闭画面或执行 ocic-primary browser stop 即回收。请自行完成网页验证。")
	launch := func(link string) error {
		// Neither shell arguments nor process listings contain the single-use viewer capability.
		a := exec.CommandContext(life, "/usr/bin/osascript", "-")
		a.Stdin = strings.NewReader("open location \"" + link + "\"\n")
		if a.Run() != nil {
			return errors.New("打开本机查看器失败")
		}
		return nil
	}
	view := func() error { return ociview.Show(life, b, assets, launch) }
	if login == nil {
		return view()
	}
	fmt.Fprintln(os.Stderr, "请把下方官方授权链接粘入画面侧栏的剪贴板，点远端地址栏，按 Ctrl+V 打开。如需回填授权码，只在查看器和终端间手动复制，勿发给助手。")
	done := make(chan error, 1)
	go func() { done <- view(); stop() }()
	err := terminal(life, login)
	var ex *exec.ExitError
	if life.Err() == nil && errors.As(err, &ex) && ex.ExitCode() == 1 {
		if fail := pauseFor(home, "login", 5); fail != nil {
			err = fail
		} else {
			err = pauseGate(home)
		}
	}
	stop()
	viewErr := <-done
	if viewErr != nil && !errors.Is(viewErr, context.Canceled) {
		return viewErr
	}
	return err
}

// mappedLogin starts the official CLI authorization only after the mapped
// browser has passed its remote APP_READY handshake. Both halves share the
// same lease and are cancelled as soon as either half exits.
func mappedLogin(ctx context.Context, home string, stream io.ReadWriteCloser, login []string, cancel context.CancelFunc) error {
	return mappedLoginWith(ctx,
		func() error { return appView(ctx, home, stream, false, cancel) },
		func() error {
			fmt.Fprintln(os.Stderr, "请将终端里的官方授权链接粘到主节点浏览器地址栏。如需授权码，仅在浏览器和终端间手动复制。")
			err := terminal(ctx, login)
			var ex *exec.ExitError
			if ctx.Err() == nil && errors.As(err, &ex) && ex.ExitCode() == 1 {
				if e := pauseFor(home, "login", 5); e != nil {
					return e
				}
				return pauseGate(home)
			}
			return err
		},
		cancel)
}

func mappedLoginWith(ctx context.Context, view func() error, auth func() error, cancel context.CancelFunc) error {
	viewDone := make(chan error, 1)
	authDone := make(chan error, 1)
	go func() { viewDone <- view() }()
	go func() { authDone <- auth() }()
	select {
	case authErr := <-authDone:
		cancel()
		viewErr := <-viewDone
		if authErr == nil && viewErr != nil && !errors.Is(viewErr, context.Canceled) {
			return viewErr
		}
		return authErr
	case viewErr := <-viewDone:
		cancel()
		authErr := <-authDone
		if viewErr != nil && !errors.Is(viewErr, context.Canceled) {
			return viewErr
		}
		return authErr
	case <-ctx.Done():
		cancel()
		<-viewDone
		<-authDone
		return ctx.Err()
	}
}

// Verify an actual raw rectangle, not merely the VNC greeting.
func rfbCheck(c io.ReadWriter) error {
	read := func(n int) []byte {
		v := make([]byte, n)
		if _, e := io.ReadFull(c, v); e != nil {
			return nil
		}
		return v
	}
	put := func(p []byte) bool { n, e := c.Write(p); return e == nil && n == len(p) }
	ver := []byte("RFB 003.008\n")
	if !bytes.Equal(read(12), ver) || !put(ver) || !bytes.Equal(read(2), []byte{1, 1}) || !put([]byte{1}) || !bytes.Equal(read(4), make([]byte, 4)) || !put([]byte{1}) {
		return webError
	}
	info := read(24)
	if len(info) != 24 || binary.BigEndian.Uint16(info) != 1440 || binary.BigEndian.Uint16(info[2:]) != 900 || info[4] != 32 {
		return webError
	}
	n := binary.BigEndian.Uint32(info[20:])
	if n > 4096 || read(int(n)) == nil || !put([]byte{2, 0, 0, 1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 32, 0, 32}) {
		return webError
	}
	rect := read(16)
	if len(rect) != 16 || rect[0] != 0 || binary.BigEndian.Uint16(rect[2:]) < 1 || binary.BigEndian.Uint32(rect[12:]) != 0 {
		return webError
	}
	pixels := int(binary.BigEndian.Uint16(rect[8:])) * int(binary.BigEndian.Uint16(rect[10:]))
	if pixels <= 0 || pixels > 1024 || read(pixels*4) == nil {
		return webError
	}
	return nil
}

func browser(ctx context.Context, home, mode string, login []string) error {
	dir := filepath.Join(home, ".local/share/ocic-primary-updates")
	st, e := os.Lstat(dir)
	if e != nil || !st.IsDir() || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) {
		return webError
	}
	path := filepath.Join(dir, "browser.sock")
	switch mode {
	case "stop":
		conn, err := net.DialTimeout("unix", path, 2*time.Second)
		if err != nil {
			return errors.New("本机没有可停止的查看器。请用 browser status 核对服务器")
		}
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(35 * time.Second))
		if _, err = io.WriteString(conn, "stop\n"); err != nil {
			return webError
		}
		s, err := bufio.NewReader(conn).ReadString('\n')
		if err != nil || s != "closed\n" {
			return webError
		}
		fmt.Println("浏览器控制连接及本次出口已回收")
		return nil
	case "status", "backup":
		x, end := context.WithTimeout(ctx, 30*time.Second)
		defer end()
		out, e := webCommand(x, home, mode).Output()
		if e != nil {
			return webError
		}
		msg, ok := map[string]string{"WEB_ACTIVE\n": "主节点浏览器或专属网关正在运行", "WEB_IDLE\n": "主节点浏览器和专属网关已停止", "WEB_BACKUP\n": "已在主节点本机冷备份书签，不含登录资料", "WEB_EMPTY\n": "暂无可备份书签，未复制登录资料"}[string(out)]
		if !ok {
			return webError
		}
		fmt.Println(msg)
		return nil
	case "check", "view", "window", "window-check", "firefox", "firefox-check", "map", "map-check":
	default:
		return errArgs
	}
	if e := pauseGate(home); e != nil {
		return e
	}
	lock, e := sessionLock()
	if e != nil {
		return e
	}
	defer lock.Close()
	requested := make(chan net.Conn, 1)
	err := withOrder(ctx, home, func(live context.Context) error {
		if e := pauseGate(home); e != nil {
			return e
		}
		if _, _, test := windowMode(mode); mode == "check" || test || mode == "map-check" {
			return browserClient(live, home, mode, nil)
		}
		if st, e := os.Lstat(path); e == nil {
			if st.Mode()&os.ModeSocket == 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Getuid()) || os.Remove(path) != nil {
				return webError
			}
		}
		l, err := net.Listen("unix", path)
		if err != nil {
			return webError
		}
		defer l.Close()
		session, halt := context.WithCancel(live)
		defer halt()
		go func() {
			for {
				c, e := l.Accept()
				if e != nil {
					return
				}
				c.SetReadDeadline(time.Now().Add(2 * time.Second))
				buf := make([]byte, 5)
				if _, e := io.ReadFull(c, buf); e == nil && string(buf) == "stop\n" {
					requested <- c
					halt()
					return
				}
				c.Close()
			}
		}()
		result := browserClient(session, home, mode, login)
		if len(requested) > 0 && live.Err() == nil {
			return nil
		}
		return result
	})
	select {
	case c := <-requested:
		if err == nil {
			endCtx, finish := context.WithTimeout(ctx, 10*time.Second)
			defer finish()
			p := orderSSH(endCtx, home)
			p.Args[len(p.Args)-1] = "/usr/bin/systemctl show ocic-web-desktop.service ocic-web-gate.service -p ActiveState --value"
			p.Env = []string{"HOME=" + home, "PATH=/usr/bin:/bin", "LANG=C"}
			out, checkErr := p.Output()
			if checkErr != nil || strings.Join(strings.Fields(string(out)), " ") != "inactive inactive" {
				err = errors.New("出口已回收，无法确认桌面和网关均已停止，请检查 browser status")
			}
		}
		if err == nil {
			io.WriteString(c, "closed\n")
		}
		c.Close()
	default:
	}
	return err
}

func webEntry(argv []string) error {
	ctx, end := macSignals()
	defer end()
	home, e := os.UserHomeDir()
	if e != nil {
		return e
	}
	if len(argv) == 3 && argv[2] == "check" && (argv[1] == "firefox" || argv[1] == "window" || argv[1] == "map") {
		return browser(ctx, home, argv[1]+"-check", nil)
	}
	if len(argv) > 2 {
		return errArgs
	}
	mode := "view"
	if len(argv) == 2 {
		mode = argv[1]
		switch mode {
		case "window", "firefox", "status", "stop", "backup", "check", "map":
		default:
			return errArgs
		}
	}
	return browser(ctx, home, mode, nil)
}
