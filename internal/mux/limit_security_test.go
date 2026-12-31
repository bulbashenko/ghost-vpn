package mux

import (
	"io"
	"testing"
)

func TestStreamOpenIsCapped(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	c := NewConn(struct {
		io.Reader
		io.Writer
	}{r, io.Discard}, false, func(s *Stream) { _, _ = s.Read(make([]byte, 1)) })
	defer c.Close()
	for i := 0; i < 1000; i++ {
		c.dispatch(&Frame{Type: TypeStreamOpen, StreamID: uint32(i)})
		c.dispatch(&Frame{Type: TypeStreamOpen, StreamID: uint32(i)})
	}
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if len(c.streams) != maxStreams {
		t.Fatalf("streams = %d, want %d", len(c.streams), maxStreams)
	}
}
