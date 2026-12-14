package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestUsageLocalOnly(t *testing.T) {
	data := `{"type":"assistant","message":{"id":"one","usage":{"input_tokens":14,"output_tokens":2}}}
{"type":"assistant","message":{"id":"one","usage":{"input_tokens":14,"output_tokens":9,"cache_read_input_tokens":21}}}
{"type":"user","message":{"id":"skip","usage":{"input_tokens":1000}}}
{"type":"assistant","message":{"id":"two","usage":{"input_tokens":3,"output_tokens":8,"cache_creation_input_tokens":4}}}`
	got, n, e := tally(snapshot{{Data: []byte(data)}})
	if e != nil || n != 2 || got != (counts{17, 17, 4, 21}) {
		t.Fatal("usage accounting", got, n, e)
	}
	for _, bad := range []string{strings.Replace(data, "14", "-1", 1), data + "bad"} {
		if _, _, e = tally(snapshot{{Data: []byte(bad)}}); e == nil {
			t.Fatal("invalid usage accepted")
		}
	}
}
func TestMacAdapterContentPin(t *testing.T) {
	root := t.TempDir()
	exe := filepath.Join(root, "adapter")
	if os.WriteFile(exe, []byte("initial"), 0700) != nil {
		t.Fatal()
	}
	st, e := os.Stat(exe)
	if e != nil {
		t.Fatal(e)
	}
	before, e := adapterHash(exe, st)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(exe, []byte("changed"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.Chtimes(exe, time.Now(), st.ModTime()); e != nil {
		t.Fatal(e)
	}
	after, e := adapterHash(exe, st)
	if e != nil || after == before {
		t.Fatal("missed modification with identical file metadata", e)
	}
}
