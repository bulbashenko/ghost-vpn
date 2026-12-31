package tun

import "testing"

func testRouter(t *testing.T, static map[string]string) *TunRouter {
	t.Helper()
	r := &TunRouter{routes: map[string]*route{}, static: map[string]string{}, ownerIP: map[string]string{}, ipOwner: map[string]string{}}
	if err := r.SetAddressPolicy("10.7.0.1/24", static); err != nil {
		t.Fatal(err)
	}
	return r
}

const ip2, ip3 = "\x0a\x07\x00\x02", "\x0a\x07\x00\x03"

func TestRegisterRefusesAnotherClientsAddress(t *testing.T) {
	r := testRouter(t, nil)
	rt, err := r.register("alice", ip2, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.register("mallory", ip2, 0); err == nil {
		t.Fatal("took a live address")
	}
	r.unregister(ip2, rt)
	if _, err := r.register("mallory", ip2, 0); err == nil {
		t.Fatal("took an address between reconnects")
	}
	if _, err := r.register("alice", ip3, 0); err == nil {
		t.Fatal("one key got a second address")
	}
}

func TestStaticAddressAndSubnet(t *testing.T) {
	r := testRouter(t, map[string]string{"alice": "10.7.0.2"})
	if _, err := r.register("mallory", ip2, 0); err == nil {
		t.Fatal("took a configured address")
	}
	if _, err := r.register("alice", ip3, 0); err == nil {
		t.Fatal("configured client used another address")
	}
	for _, bad := range []string{"\x0a\x07\x00\x01", "\x08\x08\x08\x08", "0123456789abcdef"} {
		if r.usable(bad) {
			t.Fatalf("accepted %x", bad)
		}
	}
}

func TestReplacedRouteSurvivesOldUnregister(t *testing.T) {
	r := testRouter(t, nil)
	old, _ := r.register("alice", ip2, 0)
	cur, _ := r.register("alice", ip2, 0)
	r.unregister(ip2, old)
	if r.routes[ip2] != cur {
		t.Fatal("old session removed the new route")
	}
	old.ch <- []byte{1} // never closed, so a late send cannot panic
}

// A late first packet on a replaced session must not take the route back.
func TestOlderSessionDoesNotTakeRoute(t *testing.T) {
	r := testRouter(t, nil)
	cur, _ := r.register("alice", ip2, 2)
	old, _ := r.register("alice", ip2, 1)
	r.unregister(ip2, old)
	if r.routes[ip2] != cur {
		t.Fatal("new session lost its route")
	}
}
