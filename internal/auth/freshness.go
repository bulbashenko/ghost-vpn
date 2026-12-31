package auth

import (
	"encoding/binary"
	"sync"
	"time"
)

// maxTrackedKeys bounds memory when any key may connect.
const maxTrackedKeys = 1 << 16

// NewTimestamp returns the payload of msg1: the client's clock, which lets the
// server refuse a msg1 it has already accepted.
func NewTimestamp() []byte {
	return binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano()))
}

// Freshness remembers the newest msg1 timestamp of every client key. It lives
// as long as the process: after a restart there is no session a replay could
// disconnect.
type Freshness struct {
	mu   sync.Mutex
	last map[string]uint64
}

// Accept reports whether payload is newer than anything seen from key.
func (f *Freshness) Accept(key string, payload []byte) bool {
	if len(payload) != 8 {
		return false
	}
	ts := binary.BigEndian.Uint64(payload)
	f.mu.Lock()
	defer f.mu.Unlock()
	last, known := f.last[key]
	if ts <= last || (!known && len(f.last) >= maxTrackedKeys) {
		return false
	}
	if f.last == nil {
		f.last = make(map[string]uint64)
	}
	f.last[key] = ts
	return true
}
