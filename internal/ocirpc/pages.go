package ocirpc

import (
	"errors"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"sort"
	"strconv"
	"strings"
)

const pageFiles = 96

// A cursor identifies a position in the current grant, never an authority.
// All reads and writes are still checked through Files. Do not trust a cursor
// after the path set, query, or partially scanned file changes.
func candidates(s Files) []string {
	var v []string
	if g, ok := s.(interface{ Granted() []string }); ok {
		v = g.Granted()
	} else {
		v = s.List()
	}
	v = append([]string{}, v...)
	sort.Strings(v)
	return v
}

func pageID(paths []string, query, path string) string {
	return sha(query + "\x00" + path + "\x00" + strings.Join(paths, "\x00"))[:24]
}
func cursorAt(id string, index, line int, hash string) string {
	return id + "." + strconv.Itoa(index) + "." + strconv.Itoa(line) + "." + hash
}
func position(cursor, id string, n int) (int, int, string, error) {
	if cursor == "" {
		return 0, 1, "", nil
	}
	fields := strings.SplitN(cursor, ".", 4)
	if len(fields) != 4 || len(cursor) > 110 || fields[0] != id {
		return 0, 0, "", errParams
	}
	i, e := strconv.Atoi(fields[1])
	line, e2 := strconv.Atoi(fields[2])
	if e != nil || e2 != nil || i < 0 || i >= n || line < 1 || line > 256<<10 || (line > 1) != (len(fields[3]) == 64) || (line == 1 && fields[3] != "") {
		return 0, 0, "", errParams
	}
	return i, line, fields[3], nil
}

// Report the store's effective grant, including for narrowed resumes.
func createSourceHelp(s Files) string {
	dirs := "under existing directories only"
	if grant, ok := s.(interface{ ParentsAllowed() bool }); ok && grant.ParentsAllowed() {
		dirs = "including new subdirectories"
	}
	return "Use mac_write with sha256=new for source files inside scope, " + dirs + ". Supply project-relative paths including the scope. Do not create hidden, sensitive, generated or ignored files."
}

func listPage(s Files, write bool, cursor string) (map[string]any, error) {
	paths := candidates(s)
	id := pageID(paths, "", "")
	start, line, _, e := position(cursor, id, len(paths))
	if e != nil || line != 1 {
		return nil, errParams
	}
	files, writes := []string{}, []string{}
	out := map[string]any{"truncated": false}
	rights := map[string]bool{}
	if g, ok := s.(interface{ Writable() []string }); ok && write {
		for _, p := range g.Writable() {
			rights[p] = true
		}
	}
	budget := 8192
	for i := start; i < len(paths); i++ {
		p := paths[i]
		budget -= len(p)
		if i-start >= pageFiles || (budget < 0 && i > start) {
			out["truncated"], out["next_cursor"] = true, cursorAt(id, i, 1, "")
			break
		}
		if _, _, e := s.Read(p); e == nil {
			files = append(files, p)
		} else if errors.Is(e, ocifiles.ErrSensitive) {
			continue
		}
		if rights[p] {
			writes = append(writes, p)
		}
	}
	out["files"] = files
	if write {
		out["writable"] = writes
	}
	if session, ok := s.(interface {
		Development() bool
		Scope() string
	}); ok && write && session.Development() {
		out["scope"] = session.Scope()
		out["createSource"] = createSourceHelp(s)
	}
	return toolJSON(out)
}
