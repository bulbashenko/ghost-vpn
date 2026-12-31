// Command ghost-server is the GHOST VPN server.
//
// It listens for TLS connections, authenticates clients via Noise IK inside
// HTTP/2, and bridges authenticated tunnel traffic to a TUN interface.
// Unauthenticated requests are reverse-proxied to a fallback website.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/bulbashenko/ghost/internal/auth"
	"github.com/bulbashenko/ghost/internal/camouflage"
	"github.com/bulbashenko/ghost/internal/config"
	ghostcrypto "github.com/bulbashenko/ghost/internal/crypto"
	"github.com/bulbashenko/ghost/internal/fallback"
	"github.com/bulbashenko/ghost/internal/mux"
	"github.com/bulbashenko/ghost/internal/profile"
	"github.com/bulbashenko/ghost/internal/shaper"
	"github.com/bulbashenko/ghost/internal/transport"
	"github.com/bulbashenko/ghost/internal/tun"
	"github.com/bulbashenko/ghost/internal/version"
)

// rotationGrace is how long a replaced session keeps working. It must be
// longer than the 3 s the client keeps its own side open.
const rotationGrace = 5 * time.Second

// maxSessions bounds clients connected at once; each has at most one retiring
// session on top.
const maxSessions = 1024

func main() {
	var (
		configPath  = flag.String("config", "/etc/ghost/server.yaml", "path to YAML config")
		showVersion = flag.Bool("version", false, "print version and exit")
		logLevel    = flag.String("log-level", "info", "log level: debug, info, warn, error")
	)
	flag.Parse()

	if *showVersion {
		fmt.Printf("ghost-server %s (protocol v%d)\n", version.Version, version.Protocol)
		return
	}

	// Logger.
	var lvl slog.Level
	switch *logLevel {
	case "debug":
		lvl = slog.LevelDebug
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(logger)

	// Load config.
	cfg, err := config.LoadServer(*configPath)
	if err != nil {
		logger.Error("config load failed", "error", err)
		os.Exit(1)
	}
	camouflage.SetTunnelPath(cfg.TunnelPath)

	var prof *profile.Profile
	if cfg.ProfilePath != "" {
		prof, err = profile.Load(cfg.ProfilePath)
		if err != nil {
			logger.Error("load profile", "path", cfg.ProfilePath, "error", err)
			os.Exit(1)
		}
	} else {
		prof = profile.DefaultProfile()
	}

	logger.Info("config loaded",
		"listen", cfg.Listen,
		"fallback", cfg.FallbackTarget,
		"tunnel_path", camouflage.TunnelPath,
		"profile", prof.Name,
	)

	// Decode server static keypair.
	privBytes, err := auth.DecodeKey(cfg.PrivateKey)
	if err != nil {
		logger.Error("decode private key", "error", err)
		os.Exit(1)
	}
	serverKP, err := auth.KeypairFromPrivate(privBytes)
	if err != nil {
		logger.Error("derive keypair", "error", err)
		os.Exit(1)
	}
	logger.Info("server identity", "public_key", auth.EncodeKey(serverKP.Public))

	// Build allowed client keys set.
	allowedClients := make(map[string]bool, len(cfg.AllowedClients))
	for _, k := range cfg.AllowedClients {
		allowedClients[k] = true
	}
	if cfg.AllowAll {
		logger.Warn("allow_all is set — any authenticated client can connect")
	}

	// Fallback reverse proxy.
	fb, err := fallback.New(cfg.FallbackTarget)
	if err != nil {
		logger.Error("fallback proxy", "error", err)
		os.Exit(1)
	}
	logger.Info("fallback target", "url", fb.Target().String())

	// TLS listener, before anything on the host changes: a busy port or a bad
	// certificate must not leave rules behind.
	ln, err := transport.Listen(&transport.ListenerConfig{
		ListenAddr: cfg.Listen,
		CertFile:   cfg.CertFile,
		KeyFile:    cfg.KeyFile,
	})
	if err != nil {
		logger.Error("listen", "error", err)
		os.Exit(1)
	}
	defer ln.Close()
	logger.Info("listening", "addr", ln.Addr().String())

	// TUN device.
	tunDev, err := tun.New(&tun.Config{
		Name:    cfg.TUN.Name,
		Address: cfg.TUN.Address,
		MTU:     cfg.TUN.MTU,
	})
	if err != nil {
		logger.Error("tun create", "error", err)
		os.Exit(1)
	}
	defer tunDev.Close()
	logger.Info("tun device created", "name", tunDev.Name(), "address", cfg.TUN.Address)

	// Single TUN reader that dispatches packets to per-client channels by
	// destination IP. Without this, concurrent tun.Bridge() goroutines race
	// on dev.Read() and ~50% of packets for each client land in the wrong
	// session when multiple clients are connected simultaneously.
	tunRouter := tun.NewTunRouter(tunDev)
	if err := tunRouter.SetAddressPolicy(cfg.TUN.Address, cfg.ClientIPs); err != nil {
		logger.Error("client addresses", "error", err)
		os.Exit(1)
	}

	// Enable IP forwarding and NAT.
	subnet, err := tun.SubnetFromAddress(cfg.TUN.Address)
	if err != nil {
		logger.Error("parse subnet", "error", err)
		os.Exit(1)
	}
	if cfg.AllowPrivate {
		logger.Warn("allow_private is set: clients can reach private networks and this host")
		tun.CleanupFilter(tunDev.Name())
	} else {
		serverIP, _, _ := net.ParseCIDR(cfg.TUN.Address)
		// Fail closed: forwarding without the filter exposes the networks around.
		if err := tun.SetupFilter(tunDev.Name(), serverIP.String()); err != nil {
			logger.Error("client filter", "error", err)
			os.Exit(1)
		}
		defer tun.CleanupFilter(tunDev.Name())
	}
	if err := tun.EnableIPForward(); err != nil {
		logger.Warn("ip forwarding", "error", err)
	}
	if err := tun.SetupNAT(subnet); err != nil {
		logger.Warn("NAT setup", "error", err)
	}
	defer tun.CleanupNAT(subnet)

	// activeSessions maps client_pubkey → currently-active server session.
	// When a new auth comes in from the same pubkey (because the client
	// rotated its TCP/TLS connection for DPI evasion), the old session stays
	// open for rotationGrace: the client still sends on it until it gets our
	// handshake reply, and still reads what is in flight. TunRouter sends
	// replies to the new session from its first packet on.
	type serverSession struct {
		closeOnce sync.Once
		// retire closes a replaced session, guarded by sessionsMu. Stopping it
		// also releases the session it holds.
		retire    *time.Timer
		seq       uint64 // order of activation, see TunRouter.Bridge
		coalesced *shaper.CoalescingConn
		muxConn   *mux.Conn
		shaperL5  *shaper.Shaper
		pipe1R    *io.PipeReader
		pipe1W    *io.PipeWriter
		pipe2R    *io.PipeReader
		pipe2W    *io.PipeWriter
	}
	closeSession := func(s *serverSession) {
		s.closeOnce.Do(func() {
			// Pipes first: a peer that stopped reading leaves writers blocked
			// in them while holding the coalescer and mux locks.
			_ = s.pipe1W.Close()
			_ = s.pipe2W.Close()
			_ = s.pipe1R.Close()
			_ = s.pipe2R.Close()
			s.shaperL5.Stop()
			_ = s.muxConn.Close()
			_ = s.coalesced.Close()
		})
	}

	var sessionsMu sync.Mutex
	activeSessions := make(map[string]*serverSession)
	// At most one per key, so reconnecting fast cannot pile up old sessions.
	retiringSessions := make(map[string]*serverSession)
	var sessionSeq uint64
	var freshness auth.Freshness

	// Auth callback for the camouflage layer.
	onAuth := func(msg1 []byte) ([]byte, io.ReadWriteCloser, error) {
		resp, err := auth.NewResponder(serverKP)
		if err != nil {
			return nil, nil, err
		}

		payload, err := resp.ReadMessage(msg1)
		if err != nil {
			return nil, nil, err
		}

		clientPub := auth.EncodeKey(resp.PeerStatic())

		// Check allowed clients list (skipped only when allow_all: true).
		if !cfg.AllowAll && !allowedClients[clientPub] {
			return nil, nil, fmt.Errorf("client not in allowed list")
		}
		if !freshness.Accept(clientPub, payload) {
			// Only an allowed key gets here, so this cannot be used to flood.
			logger.Warn("handshake refused: replayed, or the client is older than the server", "client_pubkey", clientPub)
			return nil, nil, fmt.Errorf("replayed or outdated handshake")
		}
		sessionsMu.Lock()
		full := activeSessions[clientPub] == nil && len(activeSessions) >= maxSessions
		sessionsMu.Unlock()
		if full {
			return nil, nil, fmt.Errorf("session limit reached")
		}

		msg2, session, err := resp.WriteMessage(nil)
		if err != nil {
			return nil, nil, err
		}

		// Create two pipes for bidirectional data flow:
		//   pipe1: HTTP(write) → mux(read)   (client→server data)
		//   pipe2: mux(write) → HTTP(read)    (server→client data)
		pipe1R, pipe1W := io.Pipe() // HTTP writes, mux reads
		pipe2R, pipe2W := io.Pipe() // mux writes, HTTP reads

		// Per-frame Noise AEAD around the byte stream that L4 mux sees.
		// Server's send cipher == client's recv cipher (handled inside
		// auth.Responder.WriteMessage), so initiator/responder ordering
		// is symmetric on both ends.
		muxRW := &pipeReadWriter{r: pipe1R, w: pipe2W}
		sealed := ghostcrypto.New(muxRW, session)

		// Mux on the tunnel side: reads from sealed, writes to sealed.
		// Wrap in coalescer so multiple frames from this client get batched
		// into MTU-sized TLS records (defeats the "small uniform packets"
		// VPN fingerprint that ТСПУ uses for throttling).
		coalesced := shaper.NewCoalescingConn(sealed, shaper.CoalesceConfig{
			FlushInterval: 8 * time.Millisecond,
			FlushBytes:    1300,
			MinPaddedSize: 1100,
			MaxPaddedSize: 1450,
			CoverInterval: 25 * time.Second,
		})
		newSess := &serverSession{}
		muxConn := mux.NewConn(coalesced, false, func(s *mux.Stream) {
			logger.Debug("tunnel stream opened", "stream_id", s.ID())
			if err := tunRouter.Bridge(clientPub, newSess.seq, s); err != nil {
				logger.Warn("bridge ended", "client_pubkey", clientPub, "error", err)
			}
			// Nobody reads the stream any more: drop it so data cannot pile up.
			if err := s.Close(); err != nil {
				logger.Debug("close stream", "error", err)
			}
		})

		sh := shaper.New(muxConn, &shaper.Config{
			Profile: prof,
			Enabled: true,
			Padding: cfg.Padding,
			Traffic: coalesced.Traffic,
			Server:  true,
		})
		sh.Start()

		newSess.coalesced, newSess.muxConn, newSess.shaperL5 = coalesced, muxConn, sh
		newSess.pipe1R, newSess.pipe1W = pipe1R, pipe1W
		newSess.pipe2R, newSess.pipe2W = pipe2R, pipe2W
		// Swap under the lock, close outside it: one slow session must never
		// block authentication of other clients.
		sessionsMu.Lock()
		old := activeSessions[clientPub]
		var stale *serverSession
		if old != nil {
			stale = retiringSessions[clientPub]
			retiringSessions[clientPub] = old
			old.retire = time.AfterFunc(rotationGrace, func() {
				sessionsMu.Lock()
				if retiringSessions[clientPub] == old {
					delete(retiringSessions, clientPub)
				}
				sessionsMu.Unlock()
				closeSession(old)
			})
			if stale != nil {
				stale.retire.Stop()
			}
		}
		sessionSeq++
		newSess.seq = sessionSeq // no stream exists before onAuth returns
		activeSessions[clientPub] = newSess
		sessionsMu.Unlock()
		if stale != nil {
			closeSession(stale)
		}
		if old != nil {
			logger.Info("retiring previous session for client",
				"client_pubkey", clientPub,
			)
		}

		// When this session's mux dies (client disconnect, kicked, error),
		// remove it from the active map so the entry doesn't leak.
		go func() {
			<-muxConn.Done()
			closeSession(newSess)
			sessionsMu.Lock()
			if activeSessions[clientPub] == newSess {
				delete(activeSessions, clientPub)
			}
			sessionsMu.Unlock()
		}()

		logger.Info("client authenticated",
			"client_pubkey", clientPub,
		)

		// HTTP side: writes to pipe1, reads from pipe2.
		httpRW := &pipeReadWriter{r: pipe2R, w: pipe1W}

		return msg2, httpRW, nil
	}

	// Build HTTP handler stack.
	tunnelHandler := camouflage.TunnelHandler(onAuth, fb)
	router := camouflage.NewRouter(tunnelHandler, fb)
	h2handler := camouflage.NewServer(&camouflage.ServerConfig{
		Handler: router,
	})

	// Graceful shutdown.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	srv := &http.Server{Handler: h2handler}
	if err := camouflage.Configure(srv); err != nil {
		logger.Error("http/2", "error", err)
		os.Exit(1)
	}
	go func() {
		<-ctx.Done()
		logger.Info("shutting down")
		srv.Close()
	}()

	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		logger.Error("serve", "error", err)
		os.Exit(1)
	}
}

// pipeReadWriter combines an io.Reader and io.Writer into an io.ReadWriter.
type pipeReadWriter struct {
	r io.Reader
	w io.Writer
}

func (p *pipeReadWriter) Read(b []byte) (int, error)  { return p.r.Read(b) }
func (p *pipeReadWriter) Write(b []byte) (int, error) { return p.w.Write(b) }
func (p *pipeReadWriter) Close() error {
	if c, ok := p.r.(io.Closer); ok {
		c.Close()
	}
	if c, ok := p.w.(io.Closer); ok {
		c.Close()
	}
	return nil
}
