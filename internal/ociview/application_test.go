package ociview

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestApplicationWire(t *testing.T) {
	for _, tc := range []struct {
		data string
		ok   bool
	}{
		{"K", true}, {"E", true}, {"C1234x", true}, {"C1234", false}, {"K!", false}, {"", false}, {"Q", false},
		{"F\x00\x00\x03\x84RIFF1234WEBP", true}, {"F\x00\x01\x03\x84RIFF1234WEBP", false}, {"F0000x", false},
	} {
		p := []byte(tc.data)
		buf := binary.BigEndian.AppendUint32(nil, uint32(len(p)))
		v, e := readBlock(bytes.NewReader(append(buf, p...)))
		if (e == nil) != tc.ok || (tc.ok && !bytes.Equal(v, p)) {
			t.Fatal(tc.data)
		}
	}
	for _, data := range [][]byte{{}, {0, 0, 0, 2, 'K'}, {255, 255, 255, 255}} {
		if _, e := readBlock(bytes.NewReader(data)); e == nil {
			t.Fatal("invalid frame")
		}
	}
}
