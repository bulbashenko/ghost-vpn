package ghostnm

import (
	"os"
	"strings"
	"testing"
)

// The example profile must carry the keys the plugin reads. NetworkManager
// passes every key of [vpn] on unchanged.
func TestExampleConnectionIsAccepted(t *testing.T) {
	raw, err := os.ReadFile("../examples/ghost.nmconnection")
	if err != nil {
		t.Fatal(err)
	}
	sections := map[string]map[string]string{}
	var cur map[string]string
	for line := range strings.Lines(string(raw)) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			cur = map[string]string{}
			sections[strings.Trim(line, "[]")] = cur
		} else if k, v, ok := strings.Cut(line, "="); ok && !strings.HasPrefix(line, "#") {
			cur[k] = v
		}
	}
	cfg, err := buildClientConfig(sections["vpn"], sections["vpn-secrets"])
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ServerAddr != "example.com:443" || cfg.TUN.Address != "10.7.0.2/24" {
		t.Errorf("unexpected config %+v", cfg)
	}
}
