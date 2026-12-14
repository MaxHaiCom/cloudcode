package ociview

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"

	"golang.org/x/net/websocket"
)

var errStream = errors.New("cloud application stream ended before confirmation")

func readBlock(r io.Reader) ([]byte, error) {
	var b [4]byte
	if _, e := io.ReadFull(r, b[:]); e != nil {
		return nil, e
	}
	n := binary.BigEndian.Uint32(b[:])
	if n == 0 || n > 8<<20 {
		return nil, errStream
	}
	v := make([]byte, int(n))
	if _, e := io.ReadFull(r, v); e != nil {
		return nil, errStream
	}
	switch v[0] {
	case 'C':
		if n < 6 || n > 65541 {
			return nil, errStream
		}
	case 'K', 'E':
		if n != 1 {
			return nil, errStream
		}
	case 'F':
		if n < 17 || string(v[5:9]) != "RIFF" || string(v[13:17]) != "WEBP" {
			return nil, errStream
		}
		y, h := int(binary.BigEndian.Uint16(v[1:3])), int(binary.BigEndian.Uint16(v[3:5]))
		if h == 0 || y+h > 900 {
			return nil, errStream
		}
	default:
		return nil, errStream
	}
	return v, nil
}

func application(ctx context.Context, ws *websocket.Conn, c io.ReadWriteCloser, test bool) error {
	ws.MaxPayloadBytes = 410000
	defer ws.Close()
	defer c.Close()
	done := make(chan error, 2)
	go func() {
		for {
			var msg []byte
			e := websocket.Message.Receive(ws, &msg)
			if e != nil {
				if !test && errors.Is(e, io.EOF) {
					done <- errSessionClosed
				} else {
					done <- errStream
				}
				return
			}
			if len(msg) == 0 || len(msg) >= 410000 || bytes.ContainsAny(msg, "\r\n") || (bytes.Equal(msg, []byte(`["proof"]`)) && !test) {
				done <- errStream
				return
			}
			if _, e = c.Write(append(msg, '\n')); e != nil {
				done <- errStream
				return
			}
		}
	}()
	go func() {
		for {
			b, e := readBlock(c)
			if e != nil {
				if !test && errors.Is(e, io.EOF) {
					done <- errSessionClosed
				} else {
					done <- errStream
				}
				return
			}
			if b[0] == 'K' {
				if !test {
					done <- errStream
				} else {
					done <- nil
				}
				return
			}
			if websocket.Message.Send(ws, b) != nil {
				done <- errStream
				return
			}
		}
	}()
	var result error
	pending := 1
	select {
	case <-ctx.Done():
		result = ctx.Err()
		pending = 2
	case result = <-done:
	}
	ws.Close()
	c.Close()
	deadline := time.After(9 * time.Second)
	for ; pending > 0; pending-- {
		select {
		case <-done:
		case <-deadline:
			return errStream
		}
	}
	return result
}
