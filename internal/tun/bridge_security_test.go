package tun

import (
	"io"
	"os"
	"testing"
	"time"

	"github.com/bulbashenko/ghost/internal/mux"
)

func packet(last byte) []byte {
	p := make([]byte, 20)
	p[0], p[3] = 0x45, 20
	copy(p[12:], []byte{10, 7, 0, last, 10, 7, 0, 1})
	return p
}

func TestBridgeDropsSpoofedSource(t *testing.T) {
	devR, devW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer devR.Close()
	defer devW.Close()
	r := testRouter(t, nil)
	r.dev = &Device{fd: devW, mtu: 1400}

	in, peer := io.Pipe()
	defer peer.Close()
	c := mux.NewConn(struct {
		io.Reader
		io.Writer
	}{in, io.Discard}, false, func(s *mux.Stream) { _ = r.Bridge("alice", 0, s) })
	defer c.Close()

	enc := mux.NewEncoder(peer)
	send := func(typ mux.FrameType, p []byte) {
		if err := enc.WriteFrame(&mux.Frame{Version: mux.ProtocolVersion, Type: typ, StreamID: 1, Payload: p}); err != nil {
			t.Fatal(err)
		}
	}
	send(mux.TypeStreamOpen, nil)
	for _, src := range []byte{2, 9, 2} {
		send(mux.TypeData, packet(src))
	}

	if err := devR.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 40)
	if _, err := io.ReadFull(devR, got); err != nil {
		t.Fatal(err)
	}
	if got[15] != 2 || got[35] != 2 {
		t.Fatalf("sources written to TUN: .%d and .%d, want .2 twice", got[15], got[35])
	}
}
