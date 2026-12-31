package main

import (
	"net"
	"testing"
	"time"

	"github.com/bulbashenko/ghost/internal/mux"
	"github.com/bulbashenko/ghost/internal/shaper"
)

// Closing a session whose peer stopped reading must return and must release
// the goroutine that is blocked writing to it.
func TestCloseSessionWithBlockedWrite(t *testing.T) {
	conn, peer := net.Pipe()
	defer peer.Close()
	coalesced := shaper.NewCoalescingConn(conn, shaper.CoalesceConfig{FlushInterval: time.Hour})
	muxConn := mux.NewConn(coalesced, true, nil)
	stream, err := muxConn.OpenStream()
	if err != nil {
		t.Fatal(err)
	}
	s := &tunnelSession{conn: conn, coalesced: coalesced, muxConn: muxConn, stream: stream, closed: make(chan struct{})}

	done := make(chan struct{}, 2)
	go func() {
		_, _ = stream.Write(make([]byte, 1400)) // over FlushBytes: goes to conn at once
		done <- struct{}{}
	}()
	time.Sleep(50 * time.Millisecond)
	go func() {
		s.close()
		done <- struct{}{}
	}()
	for range 2 {
		select {
		case <-done:
		case <-time.After(closeTimeout + 3*time.Second):
			t.Fatal("still blocked after the session was closed")
		}
	}
}
