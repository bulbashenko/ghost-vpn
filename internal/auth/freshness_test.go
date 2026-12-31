package auth

import "testing"

func TestFreshnessRefusesReplay(t *testing.T) {
	var f Freshness
	first := NewTimestamp()
	if !f.Accept("alice", first) {
		t.Fatal("first handshake refused")
	}
	if f.Accept("alice", first) {
		t.Fatal("replay accepted")
	}
	if f.Accept("alice", nil) {
		t.Fatal("handshake without a timestamp accepted")
	}
	if !f.Accept("bob", first) {
		t.Fatal("keys are not independent")
	}
}
