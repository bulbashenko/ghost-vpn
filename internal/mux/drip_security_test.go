package mux

import (
	"io"
	"testing"
	"time"
)

// A peer closing its streams must not free room while their handlers still run.
func TestStreamCapCountsRunningHandlers(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	_, blocked := io.Pipe() // nobody reads: every write blocks
	running := make(chan struct{}, 10000)
	c := NewConn(struct {
		io.Reader
		io.Writer
	}{r, blocked}, false, func(s *Stream) {
		running <- struct{}{}
		_, _ = s.Read(make([]byte, 1))
		_ = s.Close()
	})
	defer c.Close()
	for i := 0; i < 5000; i++ {
		c.dispatch(&Frame{Type: TypeStreamOpen, StreamID: uint32(i)})
		c.dispatch(&Frame{Type: TypeStreamClose, StreamID: uint32(i)})
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(running); n > maxStreams {
		t.Fatalf("%d handlers running, cap %d", n, maxStreams)
	}
}

func TestNoStreamAfterClose(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	c := NewConn(struct {
		io.Reader
		io.Writer
	}{r, io.Discard}, false, func(*Stream) {})
	_ = c.Close()
	c.dispatch(&Frame{Type: TypeStreamOpen, StreamID: 1})
	c.streamMu.Lock()
	defer c.streamMu.Unlock()
	if len(c.streams) != 0 {
		t.Fatal("stream created on a closed connection")
	}
}
