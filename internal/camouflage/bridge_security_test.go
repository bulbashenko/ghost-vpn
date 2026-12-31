package camouflage

import (
	"io"
	"sync/atomic"
	"testing"
	"time"
)

type stuckWriter struct {
	release chan struct{}
	writing atomic.Bool
}

func (w *stuckWriter) Write(p []byte) (int, error) {
	w.writing.Store(true)
	defer w.writing.Store(false)
	<-w.release
	return 0, io.ErrClosedPipe
}

type rwc struct {
	*io.PipeReader
	io.Writer
}

func TestBridgeWaitsForBlockedResponseWrite(t *testing.T) {
	tr, tw := io.Pipe()
	bodyR, bodyW := io.Pipe()
	w := &stuckWriter{release: make(chan struct{})}
	finished := make(chan struct{})
	go func() {
		bridge(bodyR, w, rwc{tr, io.Discard}, func() { close(w.release) })
		close(finished)
	}()
	if _, err := tw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	bodyW.Close() // client ends the request while the response write is stuck
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("bridge did not return")
	}
	if w.writing.Load() {
		t.Fatal("bridge returned while a write was in progress")
	}
}
