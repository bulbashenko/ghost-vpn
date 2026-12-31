// Package fallback implements the reverse proxy that serves as the GHOST
// server's cover story. Any request that fails L3 authentication (or never
// attempts it) is transparently forwarded to a real website — the fallback
// target. An active prober therefore sees the same responses it would get
// from the real site, making the GHOST server indistinguishable from a
// plain reverse proxy / CDN edge.
//
// Design goals (Principle 3 — active probing resistance):
//   - Response bodies identical to fallback target
//   - Response headers sanitized to match (no "Via", no "X-Forwarded-*" leak)
//   - Latency overhead <50ms over direct-to-target
package fallback

import (
	"fmt"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
)

// Proxy is a thin wrapper around httputil.ReverseProxy configured for
// camouflage use. It strips headers that would reveal proxying.
type Proxy struct {
	target *url.URL
	rp     *httputil.ReverseProxy
	slots  chan struct{}
}

// New creates a fallback reverse proxy to the given target URL (e.g.
// "https://example.com"). The proxy rewrites Host and sanitizes response
// headers to make the forwarded response indistinguishable from a direct
// connection to the target.
func New(target string) (*Proxy, error) {
	if !strings.Contains(target, "://") {
		target = "https://" + target
	}
	u, err := url.Parse(target)
	if err != nil {
		return nil, err
	}
	if u.Host == "" {
		return nil, fmt.Errorf("fallback: no host in target %q", target)
	}

	rp := httputil.NewSingleHostReverseProxy(u)

	// Rewrite the outgoing request to look like a direct client→target
	// connection. We override Director to control headers precisely.
	origDirector := rp.Director
	rp.Director = func(req *http.Request) {
		origDirector(req)
		req.Host = u.Host
		// Remove headers that reveal proxying. The nil entry also stops
		// ReverseProxy from adding the visitor's address.
		req.Header["X-Forwarded-For"] = nil
		req.Header.Del("X-Forwarded-Proto")
		req.Header.Del("X-Forwarded-Host")
		req.Header.Del("X-Real-Ip")
	}

	// Responses pass through as the site sent them. Decompressing them would
	// change their length and headers.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DisableCompression = true
	rp.Transport = transport

	return &Proxy{target: u, rp: rp, slots: make(chan struct{}, maxInFlight)}, nil
}

// maxInFlight bounds a proxy loop: every hop back into this server holds a slot.
const maxInFlight = 256

// ServeHTTP forwards the request to the fallback target.
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
		p.rp.ServeHTTP(w, r)
	default:
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// Target returns the configured fallback URL.
func (p *Proxy) Target() *url.URL {
	return p.target
}
