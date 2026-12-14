package main

import (
	"context"
	"errors"
	"io"
	"net"
	"path/filepath"
	"testing"
	"time"
)

// Lose the actual digest acknowledgement after saving, not an earlier write.
// A client that sees an ambiguous result must reopen; it may not replay a turn.
type loseDigest struct {
	net.Conn
	dropped bool
}

func (s *loseDigest) Write(p []byte) (int, error) {
	// Unlike a Unix socket, net.Pipe rendezvous blocks on empty writes.
	// The empty initial history already has its zero-length frame header.
	if len(p) == 0 {
		return 0, nil
	}
	if len(p) == 64 && projectID.Match(p) {
		s.dropped = true
		return 0, io.ErrClosedPipe
	}
	return s.Conn.Write(p)
}

func TestHistoryReceiptLoss(t *testing.T) {
	root, base := t.TempDir(), t.TempDir()
	h, e := newHost(root, base, options{})
	if e != nil {
		t.Fatal(e)
	}
	a, b := net.Pipe()
	defer a.Close()
	defer h.close()
	c := &loseDigest{Conn: a}
	defer b.Close()
	b.SetDeadline(time.Now().Add(8 * time.Second))
	done := make(chan error, 1)
	go func() { defer a.Close(); done <- h.control(context.Background(), c) }()
	if _, e := readFrame(b, 256<<10); e != nil {
		t.Fatal(e)
	}
	if state, e := readFrame(b, maxFrame); e != nil || len(state) != 0 {
		t.Fatal("unexpected history")
	}
	logs := snapshot{{fixtureID + ".jsonl", []byte(logData), 1}}
	payload, e := changes(nil, logs)
	if e != nil || sendFrame(b, []byte("append")) != nil || sendFrame(b, payload) != nil {
		t.Fatal("send")
	}
	if _, e := readFrame(b, 64); e == nil {
		t.Fatal("receipt delivered")
	}
	if e := <-done; !errors.Is(e, invalid) || !c.dropped || h.done() {
		t.Fatal("unconfirmed state incorrectly acknowledged", e)
	}
	h.close()
	// Re-open on the Mac. The durable write survived. A duplicate append at
	// the old offset must fail rather than create two identical messages.
	restored, e := newHost(root, base, options{cont: true})
	if e != nil {
		t.Fatal(e)
	}
	defer restored.close()
	d := filepath.Join(t.TempDir(), "guest")
	e = restored.hostSession(context.Background(), func(sock string) error {
		ch, e := begin(sock, d)
		if e != nil {
			return e
		}
		defer ch.Close()
		if len(ch.logs) != 1 || string(ch.logs[0].Data) != logData {
			return invalid
		}
		if _, e := applyChanges(ch.logs, payload); !errors.Is(e, invalid) {
			return errors.New("duplicate accepted")
		}
		return ch.update(d, true)
	})
	if e != nil {
		t.Fatal(e)
	}
}
