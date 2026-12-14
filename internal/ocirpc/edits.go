package ocirpc

import (
	"encoding/json"
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"

	"strings"
	"unicode/utf8"
)

func describe(name, description string, required []string, optional ...string) map[string]any {
	props := map[string]any{}
	for _, key := range append(optional, required...) {
		if key == "start_line" || key == "end_line" {
			props[key] = map[string]any{"type": "integer", "minimum": 1}
		} else {
			props[key] = map[string]string{"type": "string"}
		}
	}
	return map[string]any{"name": name, "description": description, "inputSchema": map[string]any{"type": "object", "additionalProperties": false, "required": required, "properties": props}}
}
func lineRange(c, h string, a map[string]json.RawMessage) (map[string]any, error) {
	if len(a) == 1 {
		return toolJSON(map[string]any{"content": c, "sha256": h})
	}
	// Keep line endings byte-for-byte, including the final missing newline.
	lines := strings.Count(c, "\n")
	if !strings.HasSuffix(c, "\n") || c == "" {
		lines++
	}
	start, end := 1, lines
	for k, v := range a {
		if k == "path" {
			continue
		}
		var n int
		if json.Unmarshal(v, &n) != nil || n <= 0 {
			return nil, errParams
		}
		switch k {
		case "start_line":
			start = n
		case "end_line":
			end = min(n, lines)
		default:
			return nil, errParams
		}
	}
	if start > end {
		return nil, errParams
	}
	lo, hi := 0, 0
	for n := 1; n <= end; n++ {
		if n == start {
			lo = hi
		}
		i := strings.IndexByte(c[hi:], '\n')
		if i < 0 {
			hi = len(c)
			break
		}
		hi += i + 1
	}
	return toolJSON(map[string]any{"content": c[lo:hi], "start_line": start, "end_line": end, "total_lines": lines, "sha256": h})
}
func search(s Files, query, path, cursor string) (map[string]any, error) {
	if len(query) == 0 || len(query) > 256 || strings.ContainsAny(query, "\r\n\x00") {
		return nil, errParams
	}
	paths := []string{path}
	if path == "" {
		paths = candidates(s)
	}
	id := pageID(paths, query, path)
	start, first, prior, e := position(cursor, id, len(paths))
	if e != nil {
		return nil, e
	}
	matches := []map[string]any{}
	budget := 4 << 20
	skipped := 0
	result := func(next string) (map[string]any, error) {
		data := map[string]any{"matches": matches, "truncated": next != "", "skipped": skipped}
		if next != "" {
			data["next_cursor"] = next
		}
		return toolJSON(data)
	}
	for idx := start; idx < len(paths); idx++ {
		if budget <= 0 || idx-start >= pageFiles {
			return result(cursorAt(id, idx, 1, ""))
		}
		p := paths[idx]
		c, h, e := s.Read(p)
		if path != "" && errors.Is(e, ocifiles.ErrSensitive) {
			return writeFailure(e), nil
		}
		if idx == start && prior != "" && (e != nil || prior != h) {
			return nil, errParams
		}
		if e != nil {
			if path != "" {
				return nil, errParams
			}
			skipped++
			continue
		}
		budget -= len(c)
		for n := 1; len(c) > 0; n++ {
			line, tail, _ := strings.Cut(c, "\n")
			c = tail
			if idx == start && n < first {
				continue
			}
			i := strings.Index(line, query)
			if i < 0 {
				continue
			}
			if len(matches) == 32 {
				hash := ""
				if n > 1 {
					hash = h
				}
				return result(cursorAt(id, idx, n, hash))
			}
			left, right := max(0, i-128), min(len(line), i+len(query)+128)
			for left < i && !utf8.RuneStart(line[left]) {
				left++
			}
			for right < len(line) && !utf8.RuneStart(line[right]) {
				right--
			}
			matches = append(matches, map[string]any{"path": p, "line": n, "excerpt": line[left:right], "clipped": left > 0 || right < len(line), "sha256": h})
		}
	}
	return result("")
}
func edit(s Files, path, hash, old, content string) (map[string]any, error) {
	if old == "" || old == content || len(content) > 256<<10 {
		return nil, errParams
	}
	text, current, e := s.Read(path)
	if errors.Is(e, ocifiles.ErrSensitive) {
		return writeFailure(e), nil
	}
	if e != nil {
		return nil, errParams
	}
	if current != hash {
		return toolResult("conflict: re-read the current file and check for concurrent edits before proposing another change.", true), nil
	}
	pos := strings.Index(text, old)
	if pos < 0 || pos != strings.LastIndex(text, old) {
		return toolResult("No change. Provide a unique exact old string, including surrounding context.", true), nil
	}
	next, e := s.Write(path, hash, text[:pos]+content+text[pos+len(old):])
	if e != nil {
		return writeFailure(e), nil
	}
	return toolJSON(map[string]any{"sha256": next})
}
