package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

// The records live in a separately keyed store. Never serialize host, options,
// absolute executable locations, prompts, search terms or environment values.
type grantRecord struct {
	At                           int64
	Read, Write, MCP             []string
	Scope, Rules, Test, Review   string
	Create, Git, Preview, Resume bool
}

const grantBytes = 1 << 20

var errGrants = errors.New("本机授权记录未能安全读写，已阻止新授权")

func accessDir(base, id string) string { return filepath.Join(base, id, "access-v1") }
func grantKey(id string) string        { return digest([]byte("cloudcode/grants/v1/" + id)) }
func loadGrants(db *ocihistory.Store) ([]grantRecord, string, error) {
	data, rev, e := db.Load()
	if e != nil || len(data) > grantBytes {
		return nil, "", errGrants
	}
	if len(data) == 0 {
		return nil, rev, nil
	}
	var rows []grantRecord
	if json.Unmarshal(data, &rows) != nil || len(rows) < 1 || len(rows) > 20 {
		return nil, "", errGrants
	}
	for _, r := range rows {
		if r.At <= 0 {
			return nil, "", errGrants
		}
	}
	return rows, rev, nil
}
func (h *host) recordGrant(base string, o options) error {
	id := h.info.Project
	r := grantRecord{At: time.Now().Unix(), Scope: o.scope, Create: h.files.Development(), Git: h.local.Git, Test: h.local.Language, Preview: h.preview, Resume: o.cont || o.resume != "", Rules: o.rules, Review: o.review}
	for _, p := range h.files.Granted() {
		if ocifiles.Sensitive(p) {
			return ocifiles.ErrSensitive
		}
		if h.writable[p] {
			r.Write = append(r.Write, p)
		} else {
			r.Read = append(r.Read, p)
		}
	}
	sort.Strings(r.Read)
	sort.Strings(r.Write)
	for _, name := range h.info.Adapters {
		if ocifiles.Sensitive(name) {
			return ocifiles.ErrSensitive
		}
		r.MCP = append(r.MCP, name+"@"+h.adapterDigest[name])
	}
	for _, p := range []string{r.Scope, r.Rules, r.Review} {
		if ocifiles.Sensitive(p) {
			return ocifiles.ErrSensitive
		}
	}
	db, e := ocihistory.Open(accessDir(base, id), grantKey(id))
	if e != nil {
		return errGrants
	}
	defer db.Close()
	old, rev, e := loadGrants(db)
	if e != nil {
		return e
	}
	rows := append([]grantRecord{r}, old...)
	if len(rows) > 20 {
		rows = rows[:20]
	}
	for len(rows) > 0 {
		b, e := json.Marshal(rows)
		if e != nil {
			return errGrants
		}
		if len(b) <= grantBytes {
			if _, e = db.Save(rev, b); e != nil {
				return errGrants
			}
			return nil
		}
		rows = rows[:len(rows)-1]
	}
	return errGrants
}

func showGrants(w io.Writer, base, id string, args []string) error {
	if len(args) > 1 || len(args) == 1 && args[0] != "--files" {
		return errArgs
	}
	d := accessDir(base, id)
	if _, e := os.Lstat(d); os.IsNotExist(e) {
		fmt.Fprintln(w, "本项目暂无本机授权记录")
		return nil
	}
	db, e := ocihistory.Open(d, grantKey(id))
	if e != nil {
		return errGrants
	}
	defer db.Close()
	rows, _, e := loadGrants(db)
	if e != nil {
		return e
	}
	fmt.Fprintln(w, "Mac 授权范围 · 记录启动申请，不代表已实际读取或写入。用 cloudcode audit --files 查看相对路径。")
	for _, r := range rows {
		var extra []string
		if r.Create {
			extra = append(extra, fmt.Sprintf("可新建 %q", r.Scope))
		}
		if r.Git {
			extra = append(extra, "Git")
		}
		if r.Preview {
			extra = append(extra, "离线预览")
		}
		if r.Resume {
			extra = append(extra, "历史恢复")
		}
		if r.Test != "" {
			extra = append(extra, fmt.Sprintf("测试 %q", r.Test))
		}
		for _, m := range r.MCP {
			extra = append(extra, fmt.Sprintf("MCP %q", m))
		}
		if r.Rules != "" {
			extra = append(extra, "规则")
		}
		if r.Review != "" {
			extra = append(extra, "独立")
		}
		fmt.Fprintf(w, "%s  只读 %d  可写 %d  %s\n", time.Unix(r.At, 0).Local().Format("2006-01-02 15:04:05"), len(r.Read), len(r.Write), strings.Join(extra, " · "))
		if len(args) == 1 {
			for _, p := range r.Read {
				fmt.Fprintf(w, "  R  %q\n", p)
			}
			for _, p := range r.Write {
				fmt.Fprintf(w, "  RW %q\n", p)
			}
			if r.Rules != "" {
				fmt.Fprintf(w, "  规则 %q\n", r.Rules)
			}
			if r.Review != "" {
				fmt.Fprintf(w, "  独立 %q\n", r.Review)
			}
		}
	}
	return nil
}

func safeHistory(view snapshot) error {
	for _, entry := range view {
		if ocifiles.Sensitive(string(entry.Data)) {
			return errors.New("所选历史含疑似凭据，已阻止恢复。原件未改动，可不带恢复参数新建会话")
		}
	}
	return nil
}
