package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

var errOrphan = errors.New("历史中有子日志缺少主会话，请保留原件并核对完整备份")
var errPage = errors.New("历史分卷缺失、内容受损或与索引不一致，请保留原件并核对完整备份")

func rootsOf(files snapshot) (map[string]entry, error) {
	roots := map[string]entry{}
	for _, f := range files {
		if !strings.Contains(f.Name, "/") {
			roots[sessionID(f.Name)] = f
		}
	}
	for _, f := range files {
		if _, ok := roots[sessionID(f.Name)]; !ok {
			return nil, errOrphan
		}
	}
	return roots, nil
}

func matchesHead(h storedHead, f entry) bool {
	return h.Modified == f.Modified && h.Size == len(f.Data)
}

// Verify each referenced archive exactly once. A page can contain stale
// copies of sessions that later resumed. Only indexed copies are current.
func verifySessions(base, id string) error {
	dir := filepath.Join(base, id)
	if present, e := ocihistory.HasState(dir); e != nil {
		return e
	} else if !present {
		fmt.Println("本项目暂无已保存会话，未创建历史")
		return nil
	}
	db, e := ocihistory.Open(dir, id)
	if e != nil {
		return e
	}
	defer db.Close()
	data, _, e := db.Load()
	if e != nil {
		return e
	}
	if len(data) == 0 {
		return ocihistory.ErrMissingIndex
	}
	return auditCatalog(db, data, false)
}

func previousSessions(base, id string, restore bool) error {
	e := ocihistory.Previous(filepath.Join(base, id), id, restore, func(db *ocihistory.Store, data []byte) error {
		return auditCatalog(db, data, true)
	})
	if e == nil && restore {
		fmt.Println("已从本机副本恢复缺失的索引，可能少一次保存。请用 ocic-primary sessions 确认会话。")
	}
	return e
}

func auditCatalog(db *ocihistory.Store, data []byte, previous bool) error {
	c, e := loadCatalog(data)
	if e != nil {
		return e
	}
	active, e := rootsOf(c.Active)
	if e != nil {
		return e
	}
	pages := map[string][]string{}
	for key, h := range c.Archived {
		pages[h.Page] = append(pages[h.Page], key)
	}
	for name, ids := range pages {
		raw, e := db.ReadPage(name)
		if e != nil {
			return errPage
		}
		s, e := decode(raw)
		if e != nil {
			return errPage
		}
		roots, e := rootsOf(s)
		if e != nil {
			return e
		}
		for _, key := range ids {
			if !matchesHead(c.Archived[key], roots[key]) {
				return errPage
			}
		}
	}
	if previous {
		fmt.Printf("本机恢复副本校验通过 · %d 个会话 · 已核对 %d 个引用分卷\n", len(active)+len(c.Archived), len(pages))
		printHeads(os.Stdout, c.heads(), false)
	} else {
		fmt.Printf("离线历史校验通过 · %d 个会话，其中 %d 个已归档 · 已核对 %d 个引用分卷\n", len(active)+len(c.Archived), len(c.Archived), len(pages))
	}
	return nil
}
