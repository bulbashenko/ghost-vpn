package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadServerRejectsMisspelledKey(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.yaml")
	y := "listen: \":443\"\nprivate_key: x\nfallback_target: https://example.com\ntun: {address: \"10.7.0.1/24\"}\nallow_all: true\nallowed_client: [y]\n"
	if err := os.WriteFile(p, []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadServer(p); err == nil {
		t.Fatal("unknown key accepted")
	}
}
