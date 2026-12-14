package ocirpc

import (
	"bytes"
	"encoding/json"
	"fmt"
	"github.com/MaxHaiCom/cloudcode/internal/ocifiles"
	"strings"
	"testing"
)

type tracked struct {
	*memFiles
	reads int
}

func (m *tracked) Granted() []string                     { return m.memFiles.List() }
func (m *tracked) List() []string                        { panic("must not pre-read whole grant") }
func (m *tracked) Read(p string) (string, string, error) { m.reads++; return m.memFiles.Read(p) }
func TestPages(t *testing.T) {
	type obj = map[string]any
	m := &tracked{&memFiles{map[string]string{}}, 0}
	invoke := func(tool string, a obj, ok bool) obj {
		t.Helper()
		b, _ := json.Marshal(obj{"name": tool, "arguments": a})
		r, e := callTool(b, m, false)
		if (e == nil) != ok {
			t.Fatalf("%s %v", tool, e)
		}
		if !ok {
			return nil
		}
		var result obj
		if json.Unmarshal([]byte(r["content"].([]map[string]string)[0]["text"]), &result) != nil {
			t.Fatal("decode")
		}
		return result
	}
	for i := 0; i < 210; i++ {
		m.files[fmt.Sprintf("p%04d", i)] = "abc"
	}
	m.files["p0209"] = strings.Repeat("match\n", 75)
	for _, tool := range []string{"mac_search", "mac_list"} {
		args := obj{}
		if tool == "mac_search" {
			args["query"] = "match"
		}
		count := 0
		for page := 0; ; page++ {
			if page > 8 {
				t.Fatal("no progress")
			}
			m.reads = 0
			r := invoke(tool, args, true)
			if m.reads > pageFiles {
				t.Fatal("unbounded page")
			}
			if tool == "mac_list" {
				for _, name := range r["files"].([]any) {
					if name != fmt.Sprintf("p%04d", count) {
						t.Fatal("gap", count)
					}
					count++
				}
			} else {
				for _, row := range r["matches"].([]any) {
					count++
					if row.(obj)["line"] != float64(count) {
						t.Fatal("wrong line")
					}
				}
			}
			if r["truncated"] != true {
				break
			}
			args["cursor"] = r["next_cursor"]
		}
		if tool == "mac_list" && count != 210 || tool == "mac_search" && count != 75 {
			t.Fatal(count)
		}
	}
	cursor := invoke("mac_search", obj{"query": "match", "path": "p0209"}, true)["next_cursor"]
	invoke("mac_search", obj{"query": "other", "path": "p0209", "cursor": cursor}, false)
	m.files["p0209"] = "new"
	invoke("mac_search", obj{"query": "match", "path": "p0209", "cursor": cursor}, false)
	c := invoke("mac_list", obj{}, true)["next_cursor"]
	m.files["added"] = "abc"
	invoke("mac_list", obj{"cursor": c}, false)
	invoke("mac_list", obj{"cursor": "-1"}, false)
}

func TestDirectoryGrantMatchesToolsListAndWrite(t *testing.T) {
	type obj = map[string]any
	for _, mode := range []string{"readonly", "default", "parents"} {
		t.Run(mode, func(t *testing.T) {
			s, err := ocifiles.Open(t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			s.EnableDevelopment(nil)
			if mode == "parents" {
				s.AllowParents()
			}
			input := req("1", "initialize", obj{"protocolVersion": protocolLatest}) + notif("notifications/initialized", obj{}) + req("2", "tools/list", obj{}) + req("3", "tools/call", obj{"name": "mac_list", "arguments": obj{}})
			var out bytes.Buffer
			if err = Run(strings.NewReader(input), &out, s, mode != "readonly"); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			yes, no := strings.Count(got, "including new subdirectories"), strings.Count(got, "under existing directories only")
			if mode == "readonly" {
				if yes != 0 || no != 0 || strings.Contains(got, "createSource") || strings.Contains(got, "mac_write") {
					t.Fatal(got)
				}
				return
			}
			if mode == "parents" && (yes != 2 || no != 0) || mode == "default" && (yes != 0 || no != 2) {
				t.Fatal(got)
			}
			if _, err = s.Write("nested/main.go", "new", "package main\n"); (err == nil) != (mode == "parents") {
				t.Fatal("mismatched write outcome", err)
			}
		})
	}
}
