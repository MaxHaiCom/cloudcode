package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

func sessionID(name string) string {
	return strings.TrimSuffix(strings.SplitN(name, "/", 2)[0], ".jsonl")
}

func warnCapacity(view snapshot) bool {
	total := 0
	for _, e := range view {
		total += len(e.Data)
	}
	if total < maxData*3/4 && len(view) < maxEntries*3/4 {
		return false
	}
	fmt.Fprintf(os.Stderr, "\nocic-primary 提醒：当前会话及子会话已用 %.1f/16 MiB，%d/%d 个日志。接近同步上限，请尽快保存交接说明，退出后用 ocic-primary dev 开新会话。旧历史将保留。\n", float64(total)/(1<<20), len(view), maxEntries)
	return true
}
func sessionHeads(s snapshot) snapshot {
	var heads snapshot
	for _, f := range s {
		if !strings.Contains(f.Name, "/") {
			heads = append(heads, f)
		}
	}
	sort.SliceStable(heads, func(i, j int) bool {
		if heads[i].Modified == heads[j].Modified {
			return heads[i].Name < heads[j].Name
		}
		return heads[i].Modified > heads[j].Modified
	})
	return heads
}
func listSessions(base, id string) error {
	heads, e := localHeads(base, id)
	if e != nil {
		return e
	}
	if len(heads) == 0 {
		fmt.Println("本项目暂无已保存会话")
	}
	printHeads(os.Stdout, heads, false)
	return nil
}
func localHeads(base, id string) ([]listedHead, error) {
	dir := filepath.Join(base, id)
	if present, e := ocihistory.HasState(dir); e != nil || !present {
		return nil, e
	}
	db, e := ocihistory.Open(dir, id)
	if e != nil {
		return nil, e
	}
	defer db.Close()
	raw, _, e := db.Load()
	if e != nil {
		return nil, e
	}
	all, e := loadCatalog(raw)
	if e != nil {
		return nil, e
	}
	return all.heads(), nil
}
func printHeads(w io.Writer, heads []listedHead, numbered bool) {
	for i, h := range heads {
		if numbered {
			fmt.Fprintf(w, "%3d  ", i+1)
		}
		suffix := ""
		if h.archived {
			suffix = "  已归档，可按 ID 继续"
		}
		fmt.Fprintf(w, "%s  %s  %d B%s\n", time.Unix(0, h.modified).Local().Format("2006-01-02 15:04:05"), h.id, h.size, suffix)
	}
}
func pickSession(base, id string, r io.Reader, w io.Writer) (string, error) {
	heads, e := localHeads(base, id)
	if e != nil {
		return "", e
	}
	if len(heads) == 0 {
		return "", errors.New("项目暂无已保存会话")
	}
	printHeads(w, heads, true)
	fmt.Fprint(w, "选择会话编号，直接回车取消 > ")
	line, e := bufio.NewReader(io.LimitReader(r, 24)).ReadString('\n')
	n, err := strconv.Atoi(strings.TrimSpace(line))
	if e != nil || err != nil || n < 1 || n > len(heads) {
		return "", errors.New("未选择有效会话，未连接云端")
	}
	return heads[n-1].id, nil
}

// A fresh guest sees zero history. The picker explicitly requests all sessions.
// Continue and a specific UUID need only one family, including subagents.
func selectLogs(all snapshot, info sessionInfo) (snapshot, error) {
	if !info.Continue && info.Resume == "" {
		return nil, nil
	}
	heads := sessionHeads(all)
	if len(heads) == 0 {
		return nil, errors.New("项目暂无可恢复历史")
	}
	if info.Resume == "picker" {
		return all, nil
	}
	id := info.Resume
	if info.Continue {
		id = sessionID(heads[0].Name)
	}
	var out snapshot
	found := false
	for _, f := range all {
		if sessionID(f.Name) == id {
			out = append(out, f)
			found = found || f.Name == id+".jsonl"
		}
	}
	if !found {
		return nil, errors.New("指定历史不属于本项目或尚未完成同步")
	}
	return out, nil
}

// Never allow the guest to mutate a transcript family it was not sent.
func mergeLogs(all, previous, next snapshot) (snapshot, error) {
	if !retains(previous, next) {
		return nil, invalid
	}
	visible := map[string]bool{}
	for _, f := range previous {
		visible[sessionID(f.Name)] = true
	}
	hidden := map[string]bool{}
	out := make(snapshot, 0, len(all)+len(next))
	for _, f := range all {
		if !visible[sessionID(f.Name)] {
			hidden[sessionID(f.Name)] = true
			out = append(out, f)
		}
	}
	for _, f := range next {
		if hidden[sessionID(f.Name)] {
			return nil, invalid
		}
		out = append(out, f)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, validate(out)
}

type delta struct {
	Name     string
	Offset   int
	Tail     []byte
	Modified int64
}

func changes(prev, next snapshot) ([]byte, error) {
	if !retains(prev, next) {
		return nil, invalid
	}
	index := map[string]entry{}
	for _, f := range prev {
		index[f.Name] = f
	}
	var edits []delta
	for _, f := range next {
		old := index[f.Name]
		if len(f.Data) == len(old.Data) && f.Modified == old.Modified {
			continue
		}
		edits = append(edits, delta{f.Name, len(old.Data), f.Data[len(old.Data):], f.Modified})
	}
	if len(edits) == 0 {
		return nil, invalid
	}
	return json.Marshal(edits)
}
func applyChanges(prev snapshot, b []byte) (snapshot, error) {
	var edits []delta
	if len(b) > maxFrame || json.Unmarshal(b, &edits) != nil || len(edits) == 0 || len(edits) > maxEntries {
		return nil, invalid
	}
	canonical, _ := json.Marshal(edits)
	if !bytes.Equal(canonical, b) {
		return nil, invalid
	}
	idx := map[string]entry{}
	total := 0
	for _, v := range prev {
		idx[v.Name] = v
		total += len(v.Data)
	}
	last := ""
	for _, e := range edits {
		old := idx[e.Name]
		total += len(e.Tail)
		if e.Name <= last || !logName(e.Name) || e.Offset != len(old.Data) || total > maxData {
			return nil, invalid
		}
		idx[e.Name] = entry{e.Name, append(old.Data[:len(old.Data):len(old.Data)], e.Tail...), e.Modified}
		last = e.Name
	}
	out := make(snapshot, 0, len(idx))
	for _, v := range idx {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	for _, f := range out {
		if id, _, child := strings.Cut(f.Name, "/"); child && idx[id+".jsonl"].Name == "" {
			return nil, invalid
		}
	}
	return out, validate(out)
}
