package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"sort"
	"strings"
)

// Only the Mac understands this envelope. The server still receives the same
// bounded, single-session v2 snapshot, never page names or an archive index.
type storedHead struct {
	Page     string
	Modified int64
	Size     int
}
type catalog struct {
	Active   snapshot
	Archived map[string]storedHead
}

func loadCatalog(data []byte) (catalog, error) {
	var c catalog
	if len(data) == 0 || data[0] == '[' {
		var e error
		c.Active, e = decode(data)
		if e == nil {
			_, e = rootsOf(c.Active)
		}
		return c, e
	}
	if json.Unmarshal(data, &c) != nil || len(c.Archived) == 0 || validate(c.Active) != nil {
		return catalog{}, invalid
	}
	canonical, _ := json.Marshal(c)
	if !bytes.Equal(canonical, data) {
		return catalog{}, invalid
	}
	if _, e := rootsOf(c.Active); e != nil {
		return catalog{}, e
	}
	for id, h := range c.Archived {
		if !uuid.MatchString(id) || !projectID.MatchString(h.Page) || h.Modified <= 0 || h.Size <= 0 || h.Size > maxData {
			return catalog{}, invalid
		}
	}
	for _, f := range c.Active {
		if _, dup := c.Archived[sessionID(f.Name)]; dup {
			return catalog{}, invalid
		}
	}
	return c, nil
}
func (c catalog) marshal() ([]byte, error) {
	if len(c.Archived) == 0 {
		return encode(c.Active)
	}
	if validate(c.Active) != nil {
		return nil, invalid
	}
	return json.Marshal(c)
}

type listedHead struct {
	id       string
	modified int64
	size     int
	archived bool
}

func (c catalog) heads() []listedHead {
	var out []listedHead
	for _, f := range sessionHeads(c.Active) {
		out = append(out, listedHead{sessionID(f.Name), f.Modified, len(f.Data), false})
	}
	for id, h := range c.Archived {
		out = append(out, listedHead{id, h.Modified, h.Size, true})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].modified == out[j].modified {
			return out[i].id < out[j].id
		}
		return out[i].modified > out[j].modified
	})
	return out
}

func (c catalog) selectView(db *ocihistory.Store, info sessionInfo) (snapshot, error) {
	if len(c.Archived) == 0 {
		return selectLogs(c.Active, info)
	}
	if info.Resume == "picker" {
		return nil, errors.New("本项目历史已分卷。请用 ocic-primary sessions 查看全部会话，再用 ocic-primary --resume UUID 恢复，或用 --continue 续聊")
	}
	if info.Continue {
		heads := c.heads()
		if len(heads) == 0 {
			return nil, invalid
		}
		info.Resume, info.Continue = heads[0].id, false
	}
	if head, ok := c.Archived[info.Resume]; ok {
		data, e := db.ReadPage(head.Page)
		if e != nil {
			return nil, errors.New("对应历史分卷缺失或校验失败，未启动会话")
		}
		page, e := decode(data)
		if e != nil {
			return nil, e
		}
		roots, e := rootsOf(page)
		if e != nil || !matchesHead(head, roots[info.Resume]) {
			return nil, errPage
		}
		return selectLogs(page, info)
	}
	return selectLogs(c.Active, info)
}

func fitsSnapshot(s snapshot) bool {
	if len(s) > maxEntries {
		return false
	}
	left := maxData
	for _, f := range s {
		left -= len(f.Data)
	}
	return left >= 0
}

// Never evict or rotate the live family. Transfer limits apply to one view.
// An old page may contain other sessions, so individual UUIDs are selected
// again even after successful decryption. No history file is auto-deleted.
func (c catalog) merge(db *ocihistory.Store, prev, next snapshot) (catalog, error) {
	if validate(next) != nil || !retains(prev, next) {
		return catalog{}, invalid
	}
	visible := map[string]bool{}
	for _, f := range prev {
		visible[sessionID(f.Name)] = true
	}
	index := make(map[string]storedHead, len(c.Archived))
	hidden := map[string]bool{}
	for id, head := range c.Archived {
		if !visible[id] {
			index[id] = head
			hidden[id] = true
		}
	}
	var inactive snapshot
	for _, f := range c.Active {
		id := sessionID(f.Name)
		if !visible[id] {
			inactive = append(inactive, f)
			hidden[id] = true
		}
	}
	for _, f := range next {
		if hidden[sessionID(f.Name)] {
			return catalog{}, invalid
		}
	}
	combined := append(append(snapshot(nil), inactive...), next...)
	if fitsSnapshot(combined) {
		merged, e := mergeLogs(c.Active, prev, next)
		return catalog{merged, index}, e
	}
	// Require every archived family to have its own main transcript.
	heads := sessionHeads(inactive)
	owners := map[string]bool{}
	for _, h := range heads {
		owners[sessionID(h.Name)] = true
	}
	for _, f := range inactive {
		if strings.Contains(f.Name, "/") && !owners[sessionID(f.Name)] {
			return catalog{}, invalid
		}
	}
	raw, e := encode(inactive)
	if e != nil || len(raw) == 0 {
		return catalog{}, invalid
	}
	page, e := db.SealPage(raw)
	if e != nil {
		return catalog{}, e
	}
	for _, h := range heads {
		index[sessionID(h.Name)] = storedHead{page, h.Modified, len(h.Data)}
	}
	return catalog{next, index}, nil
}
