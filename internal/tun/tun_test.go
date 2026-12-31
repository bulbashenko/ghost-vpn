package tun

import "testing"

func TestSubnetFromAddress(t *testing.T) {
	tests := []struct {
		addr, want string
	}{
		{"10.7.0.1/24", "10.7.0.0/24"},
		{"10.7.0.2/24", "10.7.0.0/24"},
		{"192.168.1.100/16", "192.168.0.0/16"},
		{"172.16.5.1/32", "172.16.5.1/32"},
	}
	for _, tt := range tests {
		got, err := SubnetFromAddress(tt.addr)
		if err != nil {
			t.Errorf("SubnetFromAddress(%q): %v", tt.addr, err)
			continue
		}
		if got != tt.want {
			t.Errorf("SubnetFromAddress(%q) = %q, want %q", tt.addr, got, tt.want)
		}
	}
}

func TestSubnetFromAddress_Invalid(t *testing.T) {
	_, err := SubnetFromAddress("not-an-ip")
	if err == nil {
		t.Fatal("expected error for invalid input")
	}
}

// Note: TUN device creation (New) requires root/CAP_NET_ADMIN and is tested
// in integration tests (test/integration/), not here.

func TestAnnouncePacket(t *testing.T) {
	pkt, err := AnnouncePacket("10.7.0.2/24")
	if err != nil {
		t.Fatal(err)
	}
	if !isValidIPPacket(pkt) || srcIPKey(pkt) != "\x0a\x07\x00\x02" || dstIPKey(pkt) != "\x0a\x07\x00\x01" {
		t.Fatalf("bad packet % x", pkt)
	}
	for _, part := range [][]byte{pkt[:20], pkt[20:]} {
		var sum uint32
		for i := 0; i < len(part); i += 2 {
			sum += uint32(part[i])<<8 | uint32(part[i+1])
		}
		if sum>>16+sum&0xffff != 0xffff {
			t.Errorf("bad checksum in % x", part)
		}
	}
	for _, bad := range []string{"10.7.0.2", "fd00::2/64"} {
		if _, err := AnnouncePacket(bad); err == nil {
			t.Errorf("AnnouncePacket(%q) succeeded", bad)
		}
	}
}
