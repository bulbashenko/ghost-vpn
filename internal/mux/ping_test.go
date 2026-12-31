package mux

import (
	"net"
	"testing"
	"time"
)

// A peer that stops reading blocks every write. The ping loop must still
// notice that the link is dead.
func TestPingTimeoutWhileWriteBlocked(t *testing.T) {
	local, peer := net.Pipe()
	defer local.Close()
	defer peer.Close()

	c := NewConn(local, true, nil)
	go c.enc.WriteFrame(&Frame{Version: ProtocolVersion, Type: TypeData, StreamID: 1, Payload: []byte("x")})
	go c.pingLoop(50*time.Millisecond, 20*time.Millisecond)

	select {
	case <-c.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("connection still open although no ping was answered")
	}
}
