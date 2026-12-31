package shaper

import (
	"net"
	"testing"
	"time"

	"github.com/bulbashenko/ghost/internal/mux"
)

// The server adds download bytes after an upload, and no more than the cap.
func TestServerPadsDownload(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	client := mux.NewConn(a, true, nil)
	server := mux.NewConn(b, false, nil)
	defer client.Close()
	defer server.Close()

	if err := client.SendPadding(8192); err != nil {
		t.Fatal(err)
	}
	s := New(server, &Config{Enabled: true, Padding: true, Server: true, PaddingInterval: 200 * time.Millisecond})
	s.Start()
	defer s.Stop()
	time.Sleep(300 * time.Millisecond)

	sent, _ := server.Traffic()
	if sent < 30_000 || sent > maxPadPerTick+1024 {
		t.Fatalf("server sent %d bytes for 8 KiB uploaded", sent)
	}
}
