package fallback

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// A target that leads back to the proxy must end, not recurse without bound.
func TestSelfLoopIsBounded(t *testing.T) {
	var p *Proxy
	hops := make(chan struct{}, 10*maxInFlight)
	self := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hops <- struct{}{}
		p.ServeHTTP(w, r)
	}))
	defer self.Close()
	var err error
	if p, err = New(self.URL); err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(self.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || len(hops) > maxInFlight+1 {
		t.Fatalf("status %d after %d hops", resp.StatusCode, len(hops))
	}
}
