package auth

import (
	"encoding/binary"
	"slices"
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

// trackedPerKey is how many timestamps of a key are remembered: about six
// hours of rotations. A clock set back locks a client out only after that many
// handshakes with the wrong time.
const trackedPerKey = 256

// Freshness remembers the msg1 timestamps of every client key. It lives as
// long as the process: after a restart there is no session a replay could
// disconnect.
type Freshness struct {
	mu   sync.Mutex
	seen map[string][]uint64 // sorted; once full, older ones are refused
}

// Accept reports whether payload is new for key. Order does not matter, so a
// client whose clock was ahead is not locked out once it is corrected.
func (f *Freshness) Accept(key string, payload []byte) bool {
	if len(payload) != 8 {
		return false
	}
	ts := binary.BigEndian.Uint64(payload)
	f.mu.Lock()
	defer f.mu.Unlock()
	seen, known := f.seen[key]
	if !known && len(f.seen) >= maxTrackedKeys {
		return false
	}
	i, dup := slices.BinarySearch(seen, ts)
	full := len(seen) >= trackedPerKey
	if dup || (full && i == 0) {
		return false
	}
	seen = slices.Insert(seen, i, ts)
	if full {
		seen = slices.Delete(seen, 0, 1)
	}
	if f.seen == nil {
		f.seen = make(map[string][]uint64)
	}
	f.seen[key] = seen
	return true
}
