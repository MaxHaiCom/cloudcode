package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Exercise the production guest update path including the heartbeat reply.
// The fixture is generated locally. No real user histories or SSH connections.
func BenchmarkIdleHeartbeat(b *testing.B) {
	for _, tc := range []struct{ size, line int }{{64 << 10, 512}, {12 << 20, 512}, {12 << 20, 4096}} {
		b.Run(fmt.Sprintf("%dKiB-%dB", tc.size>>10, tc.line), func(b *testing.B) {
			data := bytes.Repeat([]byte("{\"text\":\""+string(bytes.Repeat([]byte{'x'}, tc.line-12))+"\"}\n"), tc.size/tc.line)
			if len(data) != tc.size {
				b.Fatal(len(data))
			}
			id := digest([]byte("fixture"))
			log := "11111111-2222-3333-4444-555555555555.jsonl"
			d := b.TempDir()
			dir := filepath.Join(d, "projects", id)
			if e := os.MkdirAll(dir, 0700); e != nil {
				b.Fatal(e)
			}
			path := filepath.Join(dir, log)
			if e := os.WriteFile(path, data, 0600); e != nil {
				b.Fatal(e)
			}
			m, e := os.Stat(path)
			if e != nil {
				b.Fatal(e)
			}
			logs := snapshot{{log, data, m.ModTime().UnixNano()}}
			raw, e := encode(logs)
			if e != nil {
				b.Fatal(e)
			}
			g, h := net.Pipe()
			defer h.Close()
			ch := channel{Conn: g, sessionInfo: sessionInfo{Project: id}, previous: digest(raw), logs: logs}
			defer ch.Close()
			go func() {
				defer h.Close()
				for {
					f, e := readFrame(h, 64)
					if e != nil || string(f) != "heartbeat" || sendFrame(h, []byte("ok")) != nil {
						return
					}
				}
			}()
			if e := ch.update(d, false); e != nil {
				b.Fatal(e)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if e := ch.update(d, false); e != nil {
					b.Fatal(e)
				}
			}
		})
	}
}
