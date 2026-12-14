package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"github.com/MaxHaiCom/cloudcode/internal/ocilocal"
	"github.com/MaxHaiCom/cloudcode/internal/ocirpc"
)

var errUnconfirmed = errors.New("无法确认会话已完整写回，保留上次确认版本")

type sessionInfo struct {
	Protocol int
	Project  string
	Resume   string
	Continue bool
	Write    bool
	Adapters []string
	Rules    string
}
type host struct {
	persistGrant   func(string) error
	grantMu        sync.Mutex
	grantIDs       []string
	action         string
	fileOps        bool
	image          []byte
	onAccountError func(string)
	edits          atomic.Int64
	local          ocilocal.Plan
	report         *feedback
	preview        bool
	root           string
	pins           map[string]os.FileInfo
	adapterDigest  map[string]string
	info           sessionInfo
	files          *ocifiles.Store
	writable       map[string]bool
	history        *ocihistory.Store
	adapters       map[string]string
	mu             sync.Mutex
	active         context.Context
	claimed        bool
	finished       bool
}

func readFrame(r io.Reader, max int) ([]byte, error) {
	var n uint32
	if binary.Read(r, binary.BigEndian, &n) != nil || n > uint32(max) {
		return nil, invalid
	}
	b := make([]byte, int(n))
	_, e := io.ReadFull(r, b)
	return b, e
}
func sendFrame(w io.Writer, b []byte) error {
	if len(b) > maxFrame {
		return invalid
	}
	if e := binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
		return e
	}
	n, e := w.Write(b)
	if e != nil {
		return e
	}
	if n != len(b) {
		return io.ErrShortWrite
	}
	return nil
}
func (h *host) control(ctx context.Context, c net.Conn) error {
	h.mu.Lock()
	if h.claimed {
		h.mu.Unlock()
		return invalid
	}
	h.claimed = true
	h.mu.Unlock()
	old, revision, err := h.history.Load()
	if err != nil {
		return invalid
	}
	all, err := loadCatalog(old)
	if err != nil {
		return invalid
	}
	prev, err := all.selectView(h.history, h.info)
	if err != nil {
		return err
	}
	if e := safeHistory(prev); e != nil {
		return e
	}
	view, err := encode(prev)
	if err != nil {
		return invalid
	}
	if err = h.bindGrants(prev, false); err != nil {
		return err
	}
	warned := warnCapacity(prev)

	live, revoke := context.WithCancel(ctx)
	defer revoke()
	h.mu.Lock()
	h.active = live
	h.mu.Unlock()
	c.SetDeadline(time.Now().Add(90 * time.Second))
	cfg, err := json.Marshal(h.info)
	if err != nil || sendFrame(c, cfg) != nil || sendFrame(c, view) != nil {
		return invalid
	}
	for {
		c.SetDeadline(time.Now().Add(25 * time.Second))
		op, err := readFrame(c, 12)
		if err != nil {
			return invalid
		}
		switch string(op) {
		case "heartbeat":
		case "append":
			c.SetDeadline(time.Now().Add(90 * time.Second))
			b, e := readFrame(c, maxFrame)
			if e != nil || len(b) == 0 {
				return invalid
			}
			next, e := applyChanges(prev, b)
			if e != nil {
				return invalid
			}
			updated, e := all.merge(h.history, prev, next)
			if e != nil {
				return invalid
			}
			full, e := updated.marshal()
			if e != nil {
				return invalid
			}
			active, e := encode(next)
			if e != nil {
				return invalid
			}
			revision, err = h.history.Save(revision, full)
			if err != nil {
				return invalid
			}
			if err = h.bindGrants(next, true); err != nil {
				return err
			}
			if h.onAccountError != nil {
				if kind := accountSignal(prev, next); kind != "" {
					// Save the verified final delta before stopping the bridge.
					revoke()
					h.onAccountError(kind)
					return invalid
				}
			}
			prev = next
			all = updated
			if sendFrame(c, []byte(digest(active))) != nil {
				return invalid
			}
			if !warned {
				warned = warnCapacity(next)
			}
			continue
		case "finish":
			if sendFrame(c, []byte("ok")) != nil {
				return invalid
			}
			h.mu.Lock()
			h.finished = true
			h.mu.Unlock()
			return nil
		default:
			return invalid
		}
		if sendFrame(c, []byte("ok")) != nil {
			return invalid
		}
	}
}

// Serialize the local grant change with control frames. Never wait for
// the next periodic history upload to acknowledge a project mutation.
func (h *host) bindGrants(view snapshot, save bool) error {
	if h.persistGrant == nil {
		return nil
	}
	// A restored session must publish its resolved grant before exposing the
	// files. Otherwise the first edit of an existing file can be followed by a
	// disconnect before any later history frame calls saveChangedGrants.
	save = save || h.info.Continue || h.info.Resume != ""
	h.grantMu.Lock()
	defer h.grantMu.Unlock()
	var ids []string
	for _, head := range sessionHeads(view) {
		sid := sessionID(head.Name)
		if sid == "" || sid == "picker" || !validResume(sid) {
			h.grantIDs = nil
			h.files.Close()
			return errGrants
		}
		if save {
			if err := h.persistGrant(sid); err != nil {
				h.grantIDs = nil
				h.files.Close()
				return err
			}
		}
		ids = append(ids, sid)
	}
	h.grantIDs = ids
	return nil
}
func (h *host) awaitGrant(ctx context.Context) error {
	if h.persistGrant == nil {
		return nil
	}
	wait, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	tick := time.NewTicker(80 * time.Millisecond)
	defer tick.Stop()
	for {
		h.grantMu.Lock()
		ready := len(h.grantIDs) > 0
		h.grantMu.Unlock()
		if ready {
			return ctx.Err()
		}
		select {
		case <-wait.Done():
			return ocifiles.ErrGrantPending
		case <-tick.C:
		}
	}
}
func (h *host) saveChangedGrants() error {
	if h.persistGrant == nil {
		return nil
	}
	h.grantMu.Lock()
	defer h.grantMu.Unlock()
	if len(h.grantIDs) == 0 {
		h.files.Close()
		return ocifiles.ErrUnconfirmed
	}
	for _, sid := range h.grantIDs {
		if err := h.persistGrant(sid); err != nil {
			h.files.Close()
			fmt.Fprintln(os.Stderr, "文件已变更，授权记录未确认。已停止文件访问，请核对本机文件与备份，勿自动重试。")
			return ocifiles.ErrUnconfirmed
		}
	}
	return nil
}

type durableStore struct {
	liveStore
	host *host
}

func (s durableStore) Write(p, hash, content string) (string, error) {
	if e := s.host.awaitGrant(s.ctx); e != nil {
		return "", e
	}
	sum, e := s.liveStore.Write(p, hash, content)
	if e == nil && hash == "new" {
		e = s.host.saveChangedGrants()
	}
	return sum, e
}

type durableReview struct {
	durableStore
	report feedback
}

func (s durableReview) Review() (any, error) { return (reviewedStore{s.liveStore, s.report}).Review() }
func (h *host) move(ctx context.Context, from, to, sum string) error {
	if e := h.awaitGrant(ctx); e != nil {
		return e
	}
	if e := h.files.Move(ctx, from, to, sum); e != nil {
		return e
	}
	return h.saveChangedGrants()
}
func (h *host) done() bool { h.mu.Lock(); defer h.mu.Unlock(); return h.finished }
func (h *host) serveOne(ctx context.Context, c *net.UnixConn) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	b, err := readFrame(c, 64)
	if err != nil {
		return
	}
	role := string(b)
	if role == "state-v2" {
		_ = h.control(ctx, c)
		return
	}
	h.mu.Lock()
	live := h.active
	finished := h.finished
	h.mu.Unlock()
	if finished || live == nil || live.Err() != nil {
		return
	}
	revoke := context.AfterFunc(live, func() { c.Close() })
	defer revoke()
	c.SetDeadline(time.Time{})
	if role == "mac" {
		live, stopPeer := peerLifetime(live, c)
		defer stopPeer()
		files := liveStore{live, h.files, h.writable}
		durable := durableStore{files, h}
		var store ocirpc.Files = durable
		if h.report != nil {
			store = durableReview{durable, *h.report}
		}
		var actions ocirpc.Actions
		actions.Image = h.image
		if h.action != "" {
			actions.Build = func() (any, error) { return runBuildAction(live, h.root, h.action) }
		}
		if h.fileOps && h.info.Write && files.Development() {
			actions.Move = func(from, to, sum string) error { return h.move(live, from, to, sum) }
			actions.Recycle = func(name, sum string) (string, error) {
				if e := h.awaitGrant(live); e != nil {
					return "", e
				}
				token, err := h.files.Recycle(live, name, sum)
				if err == nil {
					err = h.saveChangedGrants()
				}
				if token != "" && err != nil {
					fmt.Fprintf(os.Stderr, "\n回收未确认，请保留本机恢复目录，人工核对 %q 和副本编号 %s，勿自动重试。\n", name, token)
				} else if token != "" {
					fmt.Fprintf(os.Stderr, "\n回收 %q，恢复请在项目内运行 ocic-primary files restore %s\n", name, token)
				}
				return token, err
			}
		}
		if h.local.Git {
			actions.Git = func() (any, error) { return h.local.Run(live, h.root, files, "mac_git_status") }
		}
		if h.local.Language != "" {
			actions.Test = func() (any, error) { return h.local.Run(live, h.root, files, "mac_test") }
		}
		_ = ocirpc.RunSession(c, c, store, h.info.Write, h.preview, actions)
		return
	}
	// Adapter names are the only data from the guest used for selection. Commands
	// and arguments cannot be supplied over SSH. A new grant is needed each run.
	if exe, ok := h.adapters[role]; ok {
		pinned := h.pins[role]
		now, e := os.Lstat(exe)
		if e != nil || pinned == nil || !trustedAdapter(exe, h.root) || !os.SameFile(pinned, now) || pinned.Size() != now.Size() || !pinned.ModTime().Equal(now.ModTime()) {
			return
		}
		sum, err := adapterHash(exe, now)
		if err != nil || sum != h.adapterDigest[role] {
			return
		}
		adapter, stopAdapter := adapterLifetime(live, c)
		defer stopAdapter()
		p := exec.CommandContext(adapter, exe)
		if self, e := os.Executable(); e == nil && self == exe {
			if len(role) <= 4 || role[:4] != "arm-" || !armName(role[4:]) {
				return
			}
			p.Args = append(p.Args, "_arm", role[4:])
		}
		fd, err := c.File()
		if err != nil {
			return
		}
		defer fd.Close()
		p.Stdin = fd
		p.Stdout = fd
		p.Stderr = nil // os/exec uses a null device, never a pipe inherited by descendants.
		p.Dir = filepath.Dir(exe)
		p.Env = []string{"HOME=" + os.Getenv("HOME"), "PATH=/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin", "LANG=en_US.UTF-8"}
		runAdapter(p, c)
	}
}

// Give the trusted stdio adapter its own process group, and the socket FD
// directly so a blocked input pump cannot keep Wait alive after parent exit.
func runAdapter(p *exec.Cmd, c *net.UnixConn) {
	p.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	p.WaitDelay = time.Second
	p.Cancel = func() error { _ = c.Close(); return syscall.Kill(-p.Process.Pid, syscall.SIGKILL) }
	if p.Start() != nil {
		return
	}
	pid := p.Process.Pid
	_ = p.Wait()
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

type liveStore struct {
	ctx      context.Context
	store    *ocifiles.Store
	writable map[string]bool
}

func (s liveStore) Context() context.Context { return s.ctx }
func (s liveStore) Development() bool        { return s.ctx.Err() == nil && s.store.Development() }
func (s liveStore) ParentsAllowed() bool {
	return s.ctx.Err() == nil && s.store.ParentsAllowed()
}
func (s liveStore) Scope() string {
	if s.ctx.Err() != nil {
		return ""
	}
	return s.store.Scope()
}
func (s liveStore) Granted() []string {
	if s.ctx.Err() != nil {
		return nil
	}
	return s.store.Granted()
}
func (s liveStore) Writable() []string {
	if s.Development() {
		return s.store.DevelopmentWrites()
	}
	out := []string{}
	if s.ctx.Err() == nil {
		for p := range s.writable {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
func (s liveStore) List() []string {
	if s.ctx.Err() != nil {
		return nil
	}
	return s.store.List()
}
func (s liveStore) Read(p string) (string, string, error) {
	if s.ctx.Err() != nil {
		return "", "", invalid
	}
	body, sum, e := s.store.Read(p)
	if e == nil && (ocifiles.Sensitive(p) || ocifiles.Sensitive(body)) {
		return "", "", ocifiles.ErrSensitive
	}
	return body, sum, e
}
func (s liveStore) Write(p, h, b string) (string, error) {
	if s.ctx.Err() != nil {
		return "", invalid
	}
	if !s.writable[p] && !s.Development() {
		return "", ocifiles.ErrUnauthorized
	}
	out, err := s.store.WriteContext(s.ctx, p, h, b)
	if errors.Is(err, ocifiles.ErrUnconfirmed) {
		fmt.Fprintf(os.Stderr, "\nocic-primary 写入 %q 后未确认落盘，已停止文件访问。请核对本机文件和 ocic-primary changes。\n", p)
	}
	if errors.Is(err, ocifiles.ErrCheckpoint) {
		fmt.Fprintln(os.Stderr, "\nocic-primary 本机加密备份不可用，写入已阻止。请核对 ocic-primary changes 和磁盘空间。")
	}
	var recovery *ocifiles.RecoveryError
	if errors.As(err, &recovery) {
		fmt.Fprintf(os.Stderr, "\nocic-primary 检测到同时保存，已停止本次文件访问。请比较项目内 %q 和 %q。\n", p, recovery.Backup)
	}
	return out, err
}
func (h *host) hostSession(ctx context.Context, launch func(string) error) error {
	d, e := os.MkdirTemp("/tmp", "ocic-")
	if e != nil {
		return e
	}
	defer os.Remove(d)
	name := filepath.Join(d, "b")
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: name, Net: "unix"})
	if e != nil {
		return e
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		limit := make(chan struct{}, 12)
		for {
			c, e := l.AcceptUnix()
			if e != nil {
				return
			}
			select {
			case limit <- struct{}{}:
				wg.Add(1)
				go func() { defer wg.Done(); defer func() { <-limit }(); h.serveOne(ctx, c) }()
			default:
				c.Close()
			}
		}
	}()
	launchErr := launch(name)
	cancel()
	l.Close()
	wg.Wait()
	if launchErr != nil {
		return launchErr
	}
	if !h.done() {
		return errUnconfirmed
	}
	return nil
}

func dialRole(sock, role string) (net.Conn, error) {
	c, e := net.DialTimeout("unix", sock, 5*time.Second)
	if e != nil {
		return nil, errors.New("Mac 会话通道不可用")
	}
	c.SetDeadline(time.Now().Add(10 * time.Second))
	if e = sendFrame(c, []byte(role)); e != nil {
		c.Close()
		return nil, e
	}
	c.SetDeadline(time.Time{})
	return c, nil
}
func relay(sock, role string) error {
	if role == "state-v2" || role == "state" || !alias.MatchString(role) {
		return invalid
	}
	c, e := dialRole(sock, role)
	if e != nil {
		return e
	}
	defer c.Close()
	go func() {
		_, _ = io.Copy(c, bufio.NewReader(os.Stdin))
		if u, ok := c.(*net.UnixConn); ok {
			_ = u.CloseWrite()
		}
	}()
	_, e = io.Copy(os.Stdout, c)
	return e
}

type channel struct {
	net.Conn
	sessionInfo
	previous string
	logs     snapshot
	scratch  []byte
	idle     idleLogs
}

func (ch *channel) Close() error {
	ch.idle.reset()
	return ch.Conn.Close()
}

func begin(sock, dir string) (*channel, error) {
	c, e := dialRole(sock, "state-v2")
	if e != nil {
		return nil, e
	}
	c.SetDeadline(time.Now().Add(90 * time.Second))
	info, e := readFrame(c, 256<<10)
	ch := &channel{Conn: c}
	if e != nil || json.Unmarshal(info, &ch.sessionInfo) != nil || ch.Protocol != 2 || !projectID.MatchString(ch.Project) || !validResume(ch.Resume) || ch.Continue && ch.Resume != "" || len(ch.Adapters) > 8 {
		c.Close()
		return nil, invalid
	}
	for _, a := range ch.Adapters {
		if !validAlias(a) {
			c.Close()
			return nil, invalid
		}
	}
	b, e := readFrame(c, maxFrame)
	if e != nil {
		c.Close()
		return nil, e
	}
	if len(b) == 0 && (ch.Continue || ch.Resume != "") {
		c.Close()
		return nil, errors.New("该项目没有已确认的云端历史")
	}
	ch.previous = digest(b)
	ch.logs, e = decode(b)
	if e != nil {
		c.Close()
		return nil, invalid
	}
	if e = os.MkdirAll(filepath.Join(dir, "projects"), 0700); e == nil {
		e = restoreLogs(filepath.Join(dir, "projects", ch.Project), ch.logs)
	}
	if e != nil {
		c.Close()
		return nil, e
	}
	return ch, nil
}

func (ch *channel) update(dir string, finish bool) error {
	ch.SetDeadline(time.Now().Add(15 * time.Second))
	root := filepath.Join(dir, "projects", ch.Project)
	if !finish && ch.idle.unchanged(root) {
		return ch.signal(false)
	}
	ch.idle.start(ch.logs, finish)
	next, partial, e := scanLogs(root, ch.logs, &ch.scratch, &ch.idle)
	if e != nil {
		ch.idle.reset()
		return e
	}
	// scanLogs verified every prefix and rejected missing acknowledged files.
	// Unchanged entries share the exact bytes and timestamp already accepted.
	changed := len(next) != len(ch.logs)
	if !changed {
		for i := range next {
			if len(next[i].Data) != len(ch.logs[i].Data) {
				changed = true
				break
			}
		}
	}
	if changed || partial {
		ch.idle.reset()
	}
	if changed {
		b, e := encode(next)
		if e != nil {
			return invalid
		}
		current := digest(b)
		diff, e := changes(ch.logs, next)
		if e != nil {
			return invalid
		}
		ch.SetDeadline(time.Now().Add(90 * time.Second))
		if len(b) == 0 || sendFrame(ch.Conn, []byte("append")) != nil || sendFrame(ch.Conn, diff) != nil {
			return invalid
		}
		a, e := readFrame(ch, 64)
		if e != nil || string(a) != current {
			return invalid
		}
		ch.previous = current
		ch.logs = next
		ch.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if partial && finish {
		return errChanging
	}
	return ch.signal(finish)
}

func (ch *channel) signal(finish bool) error {
	op := "heartbeat"
	if finish {
		op = "finish"
	}
	if sendFrame(ch.Conn, []byte(op)) != nil {
		return invalid
	}
	a, e := readFrame(ch, 8)
	if e != nil || string(a) != "ok" {
		return invalid
	}
	return nil
}
func (ch *channel) args(exe, sock string) ([]string, error) {
	servers := map[string]any{}
	for _, a := range append([]string{"mac"}, ch.Adapters...) {
		servers[a] = map[string]any{"type": "stdio", "command": exe, "args": []string{"_relay", sock, a}}
	}
	cfg, err := json.Marshal(map[string]any{"mcpServers": servers})
	if err != nil {
		return nil, err
	}
	// Never inject user-supplied prompts into the command line.
	args := []string{"--restricted", "--strict-mcp-config", "--mcp-config", string(cfg), "--tools", "AskUserQuestion,TaskCreate,TaskUpdate,TaskList,TaskGet,Skill,Agent", "--append-system-prompt", "项目原件只在 Mac。使用 mac MCP 的 mac_list、mac_read 和获授权的 mac_write 操作项目。不要在云端创建源码副本。工具不可用时停止并说明原因。"}
	if ch.Continue {
		args = append(args, "--continue")
	}
	if ch.Resume != "" {
		args = append(args, "--resume")
		if ch.Resume != "picker" {
			args = append(args, ch.Resume)
		}
	}
	return args, nil
}
func names(m map[string]string) []string {
	n := make([]string, 0, len(m))
	for k := range m {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}
