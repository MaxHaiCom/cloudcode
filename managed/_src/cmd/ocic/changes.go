package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

// Separate from Claude transcripts. No content, path or edit ID is forwarded
// by this journal. Only the Mac operator can choose diff or undo.
const maxCheckpoints = 40
const maxBeforeBytes = 4 << 20

type editCheckpoint struct {
	ID     string
	At     int64
	Change ocifiles.Change
}

var staleChange = errors.New("文件已变动、写入未完成或路径不安全，已停止。请核对项目，未覆盖现有内容")

func editDir(base, id string) string { return filepath.Join(base, id, "edits-v1") }
func editProject(id string) string   { return digest([]byte("ocic/edits/v1/" + id)) }

func checkpointID(s string) bool {
	if len(s) != 16 {
		return false
	}
	_, e := hex.DecodeString(s)
	return e == nil && s == strings.ToLower(s)
}

func readCheckpoints(db *ocihistory.Store) ([]editCheckpoint, string, error) {
	data, rev, e := db.Load()
	if e != nil || len(data) == 0 {
		return nil, rev, e
	}
	var entries []editCheckpoint
	if json.Unmarshal(data, &entries) != nil || len(entries) == 0 || len(entries) > maxCheckpoints {
		return nil, "", ocihistory.ErrCorrupt
	}
	left := maxBeforeBytes
	ids := map[string]bool{}
	for _, record := range entries {
		c := record.Change
		left -= len(c.Before)
		if left < 0 || !checkpointID(record.ID) || ids[record.ID] || record.At <= 0 || !projectID.MatchString(c.After) || c.Path == "" ||
			len(c.Before) > 256<<10 || c.Created && len(c.Before) > 0 || !utf8.Valid(c.Before) || bytes.IndexByte(c.Before, 0) >= 0 {
			return nil, "", ocihistory.ErrCorrupt
		}
		ids[record.ID] = true
	}
	return entries, rev, nil
}

func addCheckpoint(db *ocihistory.Store, c ocifiles.Change) (string, error) {
	old, revision, e := readCheckpoints(db)
	if e != nil {
		return "", e
	}
	var random [8]byte
	if _, e = rand.Read(random[:]); e != nil {
		return "", e
	}
	key := hex.EncodeToString(random[:])
	entries := []editCheckpoint{{key, time.Now().Unix(), c}}
	remaining := maxBeforeBytes - len(c.Before)
	for _, r := range old {
		if key == r.ID {
			return "", ocihistory.ErrConflict
		}
		remaining -= len(r.Change.Before)
		if len(entries) == maxCheckpoints || remaining < 0 {
			break
		}
		entries = append(entries, r)
	}
	data, e := json.Marshal(entries)
	if e != nil {
		return "", e
	}
	if _, e = db.Save(revision, data); e != nil {
		return "", e
	}
	return key, nil
}

func checkpointWriter(base, id string, total *atomic.Int64) func(ocifiles.Change) error {
	return func(c ocifiles.Change) error {
		db, e := ocihistory.Open(editDir(base, id), editProject(id))
		if e != nil {
			return e
		}
		defer db.Close()
		if _, e = addCheckpoint(db, c); e != nil {
			return e
		}
		total.Add(1)
		return nil
	}
}

func changeCommand(root, base, id string, args []string, out io.Writer) error {
	list := len(args) == 1 && args[0] == "changes"
	if !list && (len(args) != 2 || (args[0] != "undo" && args[0] != "diff") || !checkpointID(args[1])) {
		return errArgs
	}
	dir := editDir(base, id)
	present, e := ocihistory.HasState(dir)
	if e != nil {
		return errors.New("无法验证本机文件备份索引，请保留完整项目备份目录")
	}
	if !present {
		if !list {
			return errors.New("本项目暂无对应的写入前备份")
		}
		fmt.Fprintln(out, "本项目暂无写入前备份")
		return nil
	}
	if args[0] == "undo" {
		// Lock order matches a live development session. Do not initialize
		// an unrelated project just to run a local inspection.
		project, e := ocihistory.Open(filepath.Join(base, id), id)
		if e != nil {
			return fmt.Errorf("无法锁定项目，请先退出当前开发会话。%w", e)
		}
		defer project.Close()
	}
	db, e := ocihistory.Open(dir, editProject(id))
	if e != nil {
		return e
	}
	defer db.Close()
	records, _, e := readCheckpoints(db)
	if e != nil {
		return e
	}
	if list {
		fmt.Fprintln(out, "写入前备份（最新在前，含可能中断的写入）· 用 ocic-primary diff 编号 核对")
		for _, r := range records {
			kind := "修改"
			if r.Change.Created {
				kind = "新建"
			}
			fmt.Fprintf(out, "%s  %s  %s  %q\n", r.ID, time.Unix(r.At, 0).Local().Format("2006-01-02 15:04:05"), kind, r.Change.Path)
		}
		return nil
	}
	for index, r := range records {
		if r.ID != args[1] {
			continue
		}
		c := r.Change
		files, e := ocifiles.Open(root, []string{c.Path})
		if e != nil {
			return staleChange
		}
		defer files.Close()
		// Only a trusted undo of a known inode can re-establish a prior
		// revision. A manual replacement with identical bytes cannot.
		stamps := map[ocifiles.Stamp]bool{c.File: true}
		var historical []byte
		for i := index - 1; i >= 0; i-- {
			newer := records[i].Change
			if newer.Path != c.Path {
				continue
			}
			if !newer.Created && stamps[newer.Source] && digest(newer.Before) == c.After {
				historical = newer.Before
			}
			if newer.After == c.After && newer.Restores != (ocifiles.Stamp{}) && stamps[newer.Restores] {
				stamps[newer.File] = true
			}
		}
		var after string
		for file := range stamps {
			c.File = file
			after, e = files.ReadChange(c)
			if e == nil {
				break
			}
		}
		if args[0] == "diff" {
			if e == nil {
				return showDiff(c, after, out)
			}
			if historical == nil {
				return staleChange
			}
			fmt.Fprintln(out, "历史差异 · 来自两次写入的备份，当前工作区已变化")
			return showDiff(c, string(historical), out)
		}
		if e != nil {
			return staleChange
		}
		if c.Created {
			return errors.New("新建记录只支持查看差异，ocic-primary 不会删除文件")
		}
		var reverse string
		files.BeforeWrite(func(v ocifiles.Change) error {
			var err error
			v.Restores = c.Source
			reverse, err = addCheckpoint(db, v)
			return err
		})
		ctx, stop := macSignals()
		defer stop()
		if e := files.Restore(ctx, c); e != nil {
			var race *ocifiles.RecoveryError
			switch {
			case errors.As(e, &race):
				return fmt.Errorf("同时保存冲突，请比较 %q 和 %q", c.Path, race.Backup)
			case errors.Is(e, ocifiles.ErrUnconfirmed), errors.Is(e, ocifiles.ErrCheckpoint):
				return e
			default:
				return staleChange
			}
		}
		fmt.Fprintf(out, "已恢复 %q 的上一次内容。如需撤回本次操作，运行 ocic-primary undo %s\n", c.Path, reverse)
		return nil
	}
	return errors.New("未找到该编号，请在原项目运行 ocic-primary changes")
}

// Pass both snapshots via anonymous pipes. No shell, project path argument,
// named plaintext temporary file or inherited diff options.
func showDiff(c ocifiles.Change, after string, out io.Writer) error {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/diff", "-u", "-L", "before", "-L", "after", "/dev/fd/3", "/dev/fd/4")
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	cmd.Dir = "/"
	cmd.WaitDelay = time.Second
	var writers []*os.File
	for i := 0; i < 2; i++ {
		read, write, e := os.Pipe()
		if e != nil {
			return e
		}
		defer read.Close()
		defer write.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, read)
		writers = append(writers, write)
	}
	var result bytes.Buffer
	cmd.Stdout = &result
	if e := cmd.Start(); e != nil {
		return errors.New("无法启动本机 diff")
	}
	done := make(chan error, 2)
	for i, data := range [][]byte{c.Before, []byte(after)} {
		cmd.ExtraFiles[i].Close()
		go func(w *os.File, b []byte) {
			_, e := w.Write(b)
			w.Close()
			done <- e
		}(writers[i], data)
	}
	err := cmd.Wait()
	first, second := <-done, <-done
	var exit *exec.ExitError
	if first != nil || second != nil || ctx.Err() != nil || err != nil && (!errors.As(err, &exit) || exit.ExitCode() != 1) {
		return errors.New("差异检查未完成")
	}
	fmt.Fprintf(out, "本机文件 %q\n", c.Path)
	if result.Len() == 0 {
		fmt.Fprintln(out, "没有文本差异")
		return nil
	}
	// Source files can contain terminal escapes and bidirectional overrides.
	var safe strings.Builder
	for _, r := range result.String() {
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)) {
			fmt.Fprintf(&safe, "\\u{%04X}", r)
		} else {
			safe.WriteRune(r)
		}
	}
	_, e := io.WriteString(out, safe.String())
	return e
}
