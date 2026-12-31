package tun

import (
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"

	"github.com/bulbashenko/ghost/internal/mux"
)

// tunWriteQueue is the number of packets that can be buffered between the
// TUN reader and the mux stream writer. When the queue is full packets are
// dropped explicitly (tail-drop) rather than blocking TUN.Read — blocking
// TUN.Read causes the kernel's TUN queue to fill and drop packets silently
// with no visibility or control.
const tunWriteQueue = 512

// Bridge copies packets bidirectionally between a TUN device and a mux stream.
//
//	TUN → Stream: IP packets read from TUN are written as DATA frames
//	Stream → TUN: DATA frames received from peer are written as IP packets
//
// Bridge blocks until either direction encounters an error or the stream/device
// is closed. It returns the first error that caused shutdown.
func Bridge(dev *Device, stream *mux.Stream) error {
	errc := make(chan error, 3)
	stopCh := make(chan struct{})

	// pktCh decouples TUN reads from mux writes. The reader goroutine fills
	// it without ever blocking on stream.Write. The writer goroutine drains
	// it and writes to the mux stream (which may block on HTTP/2 flow
	// control). If pktCh is full the reader drops the packet — explicit
	// drop is always better than stalling TUN.Read.
	pktCh := make(chan []byte, tunWriteQueue)

	// TUN reader — never blocks on the mux write path.
	go func() {
		defer close(pktCh)
		buf := make([]byte, dev.MTU()+100)
		for {
			n, err := dev.Read(buf)
			if err != nil {
				select {
				case errc <- err:
				default:
				}
				return
			}
			if n == 0 {
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			// Check stop signal before the channel send so we exit
			// immediately when Bridge() has already returned.
			select {
			case <-stopCh:
				return
			default:
			}
			select {
			case pktCh <- pkt:
			default:
				// Queue full: drop this packet. The TCP stack above us
				// will retransmit; explicit drop is preferable to
				// stalling TUN.Read.
			}
		}
	}()

	// Mux writer — drains pktCh and writes to the stream.
	go func() {
		for pkt := range pktCh {
			if _, err := stream.Write(pkt); err != nil {
				select {
				case errc <- err:
				default:
				}
				return
			}
		}
	}()

	// mux stream → TUN
	go func() {
		buf := make([]byte, dev.MTU()+100)
		for {
			n, err := stream.Read(buf)
			if err != nil {
				if err == io.EOF {
					errc <- nil
				} else {
					errc <- err
				}
				return
			}
			if n == 0 {
				continue
			}

			pkt := buf[:n]

			// Validate IP packet before writing to TUN.
			// The kernel rejects anything that isn't a valid IP packet
			// with EINVAL. Log and skip rather than crashing the bridge.
			if !isValidIPPacket(pkt) {
				hdr := pkt
				if len(hdr) > 32 {
					hdr = hdr[:32]
				}
				slog.Warn("bridge: dropping non-IP packet",
					"len", n,
					"hex", hex.EncodeToString(hdr),
				)
				continue
			}

			if _, err := dev.Write(pkt); err != nil {
				// Log the packet header for diagnostics.
				hdr := pkt
				if len(hdr) > 32 {
					hdr = hdr[:32]
				}
				slog.Error("tun write failed",
					"error", err,
					"pkt_len", n,
					"hex", hex.EncodeToString(hdr),
				)
				errc <- err
				return
			}
		}
	}()

	err := <-errc
	close(stopCh) // unblock the TUN reader if it's in the select
	if err != nil {
		slog.Debug("tun bridge stopped", "error", err)
	}
	return err
}

// TunRouter dispatches TUN→client packets by destination IP while allowing
// a single goroutine to own TUN.Read. Without this, each connected client's
// bridge goroutine would race on dev.Read: each IP packet is delivered to
// exactly one reader, so ~50% of packets for any given client end up in
// the wrong session when two clients are connected simultaneously.
//
// Usage:
//
//	router := tun.NewTunRouter(tunDev)
//	// In the mux onStream callback:
//	router.Bridge(stream)
type TunRouter struct {
	dev *Device

	mu     sync.RWMutex
	routes map[string]*route // raw IP bytes → route of the session that holds it

	// Address ownership, see SetAddressPolicy and register.
	subnet  *net.IPNet
	self    net.IP
	static  map[string]string // owner → configured IP bytes
	ownerIP map[string]string // owner → IP bytes, kept for the process lifetime
	ipOwner map[string]string // IP bytes → owner
}

// route delivers packets to one Bridge. ch is never closed: readLoop may be
// sending on it at any moment.
type route struct {
	ch  chan []byte
	seq uint64 // of the session, higher is newer
}

// NewTunRouter creates a TunRouter and starts its single background TUN reader.
func NewTunRouter(dev *Device) *TunRouter {
	r := &TunRouter{
		dev:     dev,
		routes:  make(map[string]*route),
		static:  make(map[string]string),
		ownerIP: make(map[string]string),
		ipOwner: make(map[string]string),
	}
	go r.readLoop()
	return r
}

// readLoop is the single goroutine that owns dev.Read. It extracts the
// destination IP from each packet and dispatches to the registered client
// channel, or drops the packet if no client is registered for that IP.
func (r *TunRouter) readLoop() {
	buf := make([]byte, r.dev.MTU()+100)
	for {
		n, err := r.dev.Read(buf)
		if err != nil {
			slog.Error("tun router: read error", "error", err)
			return
		}
		if n == 0 {
			continue
		}

		dst := dstIPKey(buf[:n])
		if dst == "" {
			continue
		}

		r.mu.RLock()
		rt, ok := r.routes[dst]
		r.mu.RUnlock()

		if !ok {
			// No client registered for this destination — drop.
			continue
		}

		pkt := make([]byte, n)
		copy(pkt, buf[:n])

		select {
		case rt.ch <- pkt:
		default:
			// Per-client queue full: tail-drop.
		}
	}
}

// SetAddressPolicy restricts client addresses to IPv4 hosts of cidr (the
// server TUN address, e.g. "10.7.0.1/24") and pins the addresses listed in
// static (client key → IP) to their keys. Call it before the first Bridge.
func (r *TunRouter) SetAddressPolicy(cidr string, static map[string]string) error {
	self, subnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("tun router: parse %q: %w", cidr, err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.subnet, r.self = subnet, self.To4()
	for owner, s := range static {
		ip := net.ParseIP(s).To4()
		if ip == nil || !subnet.Contains(ip) || ip.Equal(self) {
			return fmt.Errorf("tun router: client address %q is not a usable host of %s", s, subnet)
		}
		if other, taken := r.ipOwner[string(ip)]; taken {
			return fmt.Errorf("tun router: address %s assigned to both %s and %s", ip, other, owner)
		}
		r.static[owner], r.ipOwner[string(ip)] = string(ip), owner
	}
	return nil
}

// usable reports whether ipKey may be a client address at all.
func (r *TunRouter) usable(ipKey string) bool {
	if len(ipKey) != net.IPv4len {
		return false
	}
	ip := net.IP(ipKey)
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.subnet == nil || (r.subnet.Contains(ip) && !ip.Equal(r.self))
}

// register gives ipKey to owner. An owner keeps one address until the server
// restarts, so another key cannot take it over, live or between reconnects.
//
// The route goes to the newest session: a late first packet on a session that
// was already replaced must not take it back.
func (r *TunRouter) register(owner, ipKey string, seq uint64) (*route, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if other, taken := r.ipOwner[ipKey]; taken && other != owner {
		return nil, fmt.Errorf("tun router: address %s belongs to another client", net.IP(ipKey))
	}
	if fixed, ok := r.static[owner]; ok && fixed != ipKey {
		return nil, fmt.Errorf("tun router: client is configured for %s", net.IP(fixed))
	}
	if held, ok := r.ownerIP[owner]; ok && held != ipKey {
		return nil, fmt.Errorf("tun router: client already holds %s", net.IP(held))
	}
	r.ownerIP[owner], r.ipOwner[ipKey] = ipKey, owner
	rt := &route{ch: make(chan []byte, tunWriteQueue), seq: seq}
	if cur := r.routes[ipKey]; cur == nil || cur.seq <= seq {
		r.routes[ipKey] = rt
	}
	return rt, nil
}

// unregister removes the route only if it is still rt: a newer session of the
// same client may have replaced it.
func (r *TunRouter) unregister(ipKey string, rt *route) {
	r.mu.Lock()
	if r.routes[ipKey] == rt {
		delete(r.routes, ipKey)
	}
	r.mu.Unlock()
}

// Bridge bridges a mux stream bidirectionally through the TUN device for the
// client identified by owner (its static public key). The client's TUN IP is
// the source of its first acceptable IPv4 packet; later packets with another
// source are dropped. seq orders the sessions of one client. Bridge blocks until the session ends and returns the
// first error (nil on clean EOF).
func (r *TunRouter) Bridge(owner string, seq uint64, stream *mux.Stream) error {
	// The peer's MTU may be larger than ours, so size buffers for any frame.
	first := make([]byte, mux.MaxPayload)
	var srcKey string
	for {
		n, err := stream.Read(first[:cap(first)])
		if err != nil {
			return fmt.Errorf("tun router: read first packet: %w", err)
		}
		first = first[:n]
		if isValidIPPacket(first) && r.usable(srcIPKey(first)) {
			srcKey = srcIPKey(first)
			break
		}
	}

	// Register this client before forwarding the first packet so that any
	// immediate reply from the TUN side lands in our channel.
	rt, err := r.register(owner, srcKey, seq)
	if err != nil {
		return err
	}
	done := make(chan struct{})
	defer func() {
		r.unregister(srcKey, rt)
		close(done)
	}()

	if _, err := r.dev.Write(first); err != nil {
		slog.Error("tun router: write first packet", "error", err)
	}

	errc := make(chan error, 2)

	// TUN → stream: drain per-client inbound channel and write to mux stream.
	go func() {
		for {
			select {
			case <-done:
				return
			case pkt := <-rt.ch:
				if _, err := stream.Write(pkt); err != nil {
					errc <- err
					return
				}
			}
		}
	}()

	// stream → TUN: read mux stream and write IP packets to TUN.
	go func() {
		buf := make([]byte, mux.MaxPayload)
		warned := false
		for {
			n, err := stream.Read(buf)
			if err != nil {
				if err == io.EOF {
					errc <- nil
				} else {
					errc <- err
				}
				return
			}
			if n == 0 {
				continue
			}
			pkt := buf[:n]
			if isValidIPPacket(pkt) && srcIPKey(pkt) != srcKey {
				continue // spoofed source
			}
			if !isValidIPPacket(pkt) {
				// Once per session, so a client cannot flood the log.
				if !warned {
					warned = true
					slog.Warn("tun router: dropping non-IP packets from stream", "client_pubkey", owner)
				}
				continue
			}
			if _, err := r.dev.Write(pkt); err != nil {
				slog.Error("tun router: write to tun", "error", err)
				errc <- err
				return
			}
		}
	}()

	return <-errc
}

// isValidIPPacket checks the minimum requirements for writing to a TUN device:
//   - At least 20 bytes (minimum IPv4 header)
//   - IP version nibble is 4 (IPv4) or 6 (IPv6)
//   - For IPv4: total length in header matches packet length (±tolerance)
func isValidIPPacket(pkt []byte) bool {
	if len(pkt) < 1 {
		return false
	}

	version := pkt[0] >> 4

	switch version {
	case 4:
		// IPv4: minimum header is 20 bytes.
		if len(pkt) < 20 {
			return false
		}
		// Check that IP total length is consistent with buffer.
		totalLen := int(pkt[2])<<8 | int(pkt[3])
		if totalLen < 20 || totalLen > len(pkt) {
			return false
		}
		return true

	case 6:
		// IPv6: minimum header is 40 bytes.
		if len(pkt) < 40 {
			return false
		}
		return true

	default:
		return false
	}
}

// dstIPKey returns the destination IP address of an IP packet as a raw byte
// string (4 bytes for IPv4, 16 bytes for IPv6). Returns "" for non-IP packets.
// Using raw bytes as map keys avoids net.IP allocation on every packet.
func dstIPKey(pkt []byte) string {
	if len(pkt) < 1 {
		return ""
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return string(pkt[16:20])
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return string(pkt[24:40])
	}
	return ""
}

// srcIPKey returns the source IP address of an IP packet as a raw byte string.
func srcIPKey(pkt []byte) string {
	if len(pkt) < 1 {
		return ""
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) < 20 {
			return ""
		}
		return string(pkt[12:16])
	case 6:
		if len(pkt) < 40 {
			return ""
		}
		return string(pkt[8:24])
	}
	return ""
}
