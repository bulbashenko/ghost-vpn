package auth

import (
	"encoding/binary"
	"testing"
)

func TestFreshnessWindow(t *testing.T) {
	var f Freshness
	b := func(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
	if !f.Accept("a", b(5_000_000)) || !f.Accept("a", b(1000)) {
		t.Fatal("clock set back locks out")
	}
	for i := uint64(1); i <= 2000; i++ {
		if !f.Accept("a", b(1000+i)) {
			t.Fatal("refused", i)
		}
	}
	for i := uint64(0); i <= 2000; i++ {
		if f.Accept("a", b(1000+i)) {
			t.Fatal("replay accepted", i)
		}
	}
	if f.Accept("a", b(5_000_000)) || len(f.seen["a"]) > trackedPerKey {
		t.Fatal("replay or growth")
	}
}
