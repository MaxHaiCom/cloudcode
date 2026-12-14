package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"sort"
	"strings"
	"time"

	"github.com/MaxHaiCom/cloudcode/internal/ocihistory"
)

var (
	errGrantExpansion = errors.New("恢复会话请求扩大了上次权限，请明确指定 --confirm-grants")
	errGrantMissing   = errors.New("该会话没有已确认的授权记录，请明确指定 --confirm-grants")
)

// A session record is keyed by the project and exact Claude session UUID.
// It contains only relative paths and capability summaries, never source text.
type sessionGrantRecord struct {
	UUID  string
	Grant grantRecord
	Extra string
}

func sessionGrantDir(base, projectID, uuid string) string {
	return filepath.Join(base, projectID, "access-v2", digest([]byte(uuid)))
}

func sessionGrantKey(projectID, uuid string) string {
	return digest([]byte("cloudcode/session-grants/v2/" + projectID + "\x00" + uuid))
}

func extraGrant(o options) string { return o.extraGrant }

func grantFromOptions(o options) grantRecord {
	r := grantRecord{At: time.Now().UnixNano(), Scope: o.scope, Create: o.dev && !o.readOnly, Git: o.local.Git, Test: o.local.Language, Preview: o.preview, Resume: o.cont || o.resume != "", Rules: o.rules, Review: o.review}
	rights := o.rights()
	for _, p := range o.files {
		if rights[p] {
			r.Write = append(r.Write, p)
		} else {
			r.Read = append(r.Read, p)
		}
	}
	sort.Strings(r.Read)
	sort.Strings(r.Write)
	for name := range o.adapters {
		r.MCP = append(r.MCP, name+"@"+o.adapterPins[name])
	}
	sort.Strings(r.MCP)
	return r
}

// saveSessionGrant stores one exact session's resolved authorization.
func saveSessionGrant(base, projectID, uuid string, o options) error {
	if !validResume(uuid) || uuid == "" || uuid == "picker" {
		return errArgs
	}
	record := sessionGrantRecord{UUID: uuid, Grant: grantFromOptions(o), Extra: extraGrant(o)}
	db, err := ocihistory.Open(sessionGrantDir(base, projectID, uuid), sessionGrantKey(projectID, uuid))
	if err != nil {
		return errGrants
	}
	defer db.Close()
	old, rev, err := db.Load()
	if err != nil && !errors.Is(err, ocihistory.ErrEmpty) {
		return errGrants
	}
	if len(old) > 0 {
		var prior sessionGrantRecord
		if json.Unmarshal(old, &prior) != nil || prior.UUID != uuid {
			return errGrants
		}
		record.Grant.At = prior.Grant.At
	}
	b, err := json.Marshal(record)
	if err != nil {
		return errGrants
	}
	if string(old) == string(b) {
		return nil
	}
	if _, err = db.Save(rev, b); err != nil {
		return errGrants
	}
	return nil
}

// checkResumeGrant compares the request with the exact session UUID. Missing
// records require explicit one-shot confirmation. Corrupt records always fail.
func checkResumeGrant(base, projectID, uuid string, o options, confirm bool) error {
	if !o.cont && o.resume == "" {
		return nil
	}
	prev, extra, e := previousGrant(base, projectID, uuid)
	if e != nil {
		if confirm && errors.Is(e, errGrantMissing) && validResume(uuid) && uuid != "" && uuid != "picker" {
			return nil
		}
		return e
	}
	if grantExpanded(prev, extra, o) && !confirm {
		return errGrantExpansion
	}
	return nil
}

func grantExpanded(previous grantRecord, previousExtra string, o options) bool {
	rights := o.rights()
	read, write := map[string]bool{}, map[string]bool{}
	for _, p := range previous.Read {
		read[p] = true
	}
	for _, p := range previous.Write {
		write[p] = true
	}
	for _, p := range o.files {
		if rights[p] {
			if !write[p] {
				return true
			}
		} else if !read[p] && !write[p] {
			return true
		}
	}
	for p := range rights {
		if !write[p] {
			return true
		}
	}
	if o.dev && !o.readOnly && !previous.Create || o.local.Git && !previous.Git ||
		o.local.Language != "" && o.local.Language != previous.Test || o.preview && !previous.Preview ||
		o.rules != "" && previous.Rules == "" || o.review != "" && previous.Review == "" {
		return true
	}
	if o.dev && !o.readOnly && scopeExpands(previous.Scope, o.scope) {
		return true
	}
	if o.rules != "" && o.rules != previous.Rules || o.review != "" && o.review != previous.Review {
		return true
	}
	if currentExtra := extraGrant(o); currentExtra != "" {
		for _, cap := range strings.Split(currentExtra, ",") {
			if !strings.Contains(","+previousExtra+",", ","+cap+",") {
				return true
			}
		}
	}
	if len(o.adapters) > 0 {
		old := map[string]bool{}
		for _, m := range previous.MCP {
			old[m] = true
		}
		for name, path := range o.adapters {
			if path == "" || !old[name+"@"+o.adapterPins[name]] {
				return true
			}
		}
	}
	return false
}

func scopeExpands(previous, current string) bool {
	previous = filepath.Clean(strings.TrimSpace(previous))
	current = filepath.Clean(strings.TrimSpace(current))
	if current == "." || previous == current {
		return current == "." && previous != "."
	}
	if previous == "." {
		return false
	}
	return !strings.HasPrefix(current, previous+string(filepath.Separator))
}

func grantSummary(o options) string {
	paths := append([]string(nil), o.files...)
	sort.Strings(paths)
	return fmt.Sprintf("%d 个文件，%d 个可写文件，MCP %d 个，测试 %s，规则 %t，预览 %t，Git %t，开发新建 %t，范围 %q", len(paths), len(o.rights()), len(o.adapters), o.local.Language, o.rules != "", o.preview, o.local.Git, o.dev && !o.readOnly, filepath.Clean(strings.TrimSpace(o.scope)))
}

func previousGrant(base, projectID, uuid string) (grantRecord, string, error) {
	if !validResume(uuid) || uuid == "" || uuid == "picker" {
		return grantRecord{}, "", errGrantMissing
	}
	dir := sessionGrantDir(base, projectID, uuid)
	if _, statErr := os.Lstat(dir); os.IsNotExist(statErr) {
		return grantRecord{}, "", errGrantMissing
	} else if statErr != nil {
		return grantRecord{}, "", errGrants
	}
	db, err := ocihistory.Open(dir, sessionGrantKey(projectID, uuid))
	if err != nil {
		return grantRecord{}, "", errGrants
	}
	defer db.Close()
	b, _, err := db.Load()
	if err != nil || len(b) == 0 {
		return grantRecord{}, "", errGrants
	}
	var prior sessionGrantRecord
	if json.Unmarshal(b, &prior) != nil || prior.UUID != uuid {
		return grantRecord{}, "", errGrants
	}
	return prior.Grant, prior.Extra, nil
}

// The bare resume shortcut can only shrink the earlier file grant. Explicit
// tool, rule and image choices are never re-enabled by the shortcut.
func (o *options) resumeFiles(root, base string) error {
	// The live session holds the project history lock for its whole lifetime,
	// while its per-session grant is only locked while it is being saved. Take
	// the history lock first so a second bare resume cannot briefly lock the
	// access-v2 record and make the live session fail closed while saving.
	projectID := digest([]byte(root))
	history, err := ocihistory.Open(filepath.Join(base, projectID), projectID)
	if err != nil {
		return err
	}
	defer history.Close()
	old, _, err := previousGrant(base, projectID, o.resume)
	if err != nil {
		return err
	}
	o.scope = old.Scope
	o.readOnly = !old.Create
	if err = o.resolve(root, base); err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, name := range old.Read {
		seen[name] = false
	}
	for _, name := range old.Write {
		seen[name] = true
	}
	writable := o.rights()
	var files, edits []string
	for _, name := range o.files {
		if canWrite, ok := seen[name]; ok {
			files = append(files, name)
			if canWrite && writable[name] {
				edits = append(edits, name)
			}
		}
	}
	o.files, o.edit = files, edits
	o.local.Git = old.Git && o.local.Git && len(files) > 0
	o.preview = old.Preview && o.preview
	return nil
}
