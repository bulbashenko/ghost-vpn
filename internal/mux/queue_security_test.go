package mux

import "testing"

func TestUnreadStreamIsBounded(t *testing.T) {
	s := newStream(1, nil)
	for i := 0; i < 1000; i++ {
		s.deliverData(make([]byte, 60000))
	}
	if s.queued > maxQueuedBytes || len(s.readMsgs) > maxQueuedMsgs {
		t.Fatalf("queued %d bytes in %d messages", s.queued, len(s.readMsgs))
	}
}
