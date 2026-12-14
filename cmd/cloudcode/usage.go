package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
	"path/filepath"
)

// The encrypted Claude transcript is the only data source. Never ask a
// subscription endpoint for usage, read an account token or infer remaining quota.
type counts struct {
	Input      int64 `json:"input_tokens"`
	Output     int64 `json:"output_tokens"`
	CacheWrite int64 `json:"cache_creation_input_tokens"`
	CacheRead  int64 `json:"cache_read_input_tokens"`
}

func tally(s snapshot) (counts, int, error) {
	seen := map[string]counts{}
	var c counts
	for _, f := range s {
		for _, line := range bytes.Split(f.Data, []byte{'\n'}) {
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			var m struct {
				Type    string
				Message struct {
					ID    string
					Usage *counts
				}
			}
			if json.Unmarshal(line, &m) != nil {
				return counts{}, 0, invalid
			}
			if m.Type != "assistant" || m.Message.Usage == nil {
				continue
			}
			v := *m.Message.Usage
			if m.Message.ID == "" || len(m.Message.ID) > 256 || len(seen) > 100000 {
				return counts{}, 0, invalid
			}
			old := seen[m.Message.ID]
			for _, n := range []int64{v.Input, v.Output, v.CacheRead, v.CacheWrite} {
				if n < 0 || n > 1<<32 {
					return counts{}, 0, invalid
				}
			}
			seen[m.Message.ID] = counts{max(old.Input, v.Input), max(old.Output, v.Output), max(old.CacheWrite, v.CacheWrite), max(old.CacheRead, v.CacheRead)}
		}
	}
	for _, v := range seen {
		c.Input += v.Input
		c.Output += v.Output
		c.CacheRead += v.CacheRead
		c.CacheWrite += v.CacheWrite
	}
	return c, len(seen), nil
}
func usageSummary(base, id string, args []string) error {
	return historySummary(base, id, args, false)
}
func historySummary(base, id string, args []string, capacity bool) error {
	if len(args) > 1 || len(args) == 1 && !uuid.MatchString(args[0]) {
		return errArgs
	}
	dir := filepath.Join(base, id)
	if present, e := ocihistory.HasState(dir); e != nil {
		return e
	} else if !present {
		return errors.New("本项目暂无已保存会话，无法统计")
	}
	db, e := ocihistory.Open(dir, id)
	if e != nil {
		return e
	}
	defer db.Close()
	raw, _, e := db.Load()
	if e != nil {
		return e
	}
	all, e := loadCatalog(raw)
	if e != nil {
		return e
	}
	info := sessionInfo{Continue: true}
	if len(args) == 1 {
		info = sessionInfo{Resume: args[0]}
	}
	selected, e := all.selectView(db, info)
	if e != nil {
		return e
	}
	if capacity {
		total := 0
		for _, f := range selected {
			total += len(f.Data)
		}
		fmt.Printf("本机已保存的会话及子会话 · %d/%d 个日志 · 已用 %.2f MiB · 剩余 %d 字节（%.2f MiB）\n", len(selected), maxEntries, float64(total)/(1<<20), maxData-total, float64(maxData-total)/(1<<20))
		warnCapacity(selected)
		return nil
	}
	c, n, e := tally(selected)
	if e != nil {
		return e
	}
	if n == 0 {
		return errors.New("所选会话没有可识别的用量记录")
	}
	fmt.Printf("本机已保存的单次会话及子会话 · %d 条去重回复\n输入 %d · 输出 %d · 缓存读取 %d · 缓存写入 %d tokens\n仅为日志统计，套餐余量和费用请以官方显示为准。\n", n, c.Input, c.Output, c.CacheRead, c.CacheWrite)
	return nil
}
