package yandex

import (
	"context"
	"crypto/tls"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miron4dev/alisa-ha-adapter/internal/config"
)

// Server owns the public listener. Construct it from validated configuration
// and an OAuth-protected application. Only Serve opens admission.
type Server struct {
	http         *http.Server
	connections  *budget
	files        config.TLS
	current      atomic.Pointer[tls.Certificate]
	reloadFailed atomic.Bool
	reload       sync.Mutex
	log          *slog.Logger
}

// NewServer constructs the public HTTPS server from validated configuration
// and an OAuth-protected application handler.
func NewServer(cfg *config.Config, next http.Handler, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.DiscardHandler)
	}
	s := &Server{
		files:       config.TLS{CertFile: cfg.TLS.CertFile, KeyFile: cfg.TLS.KeyFile},
		log:         logger,
		connections: newBudget(64),
	}
	initial := cfg.TLS.Certificate
	s.current.Store(&initial)
	// Go 1.27.5 clears the read deadline for HTTP/2 before the preface.
	// Keep h2 disabled until the header budget also covers that protocol.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	s.http = &http.Server{
		Addr:      cfg.Listen,
		Handler:   newHandler(next, logger),
		Protocols: protocols,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return s.current.Load(), nil },
		},
		ReadHeaderTimeout:            2 * time.Second,
		ReadTimeout:                  3 * time.Second,
		WriteTimeout:                 3 * time.Second,
		IdleTimeout:                  15 * time.Second,
		MaxHeaderBytes:               maxHeaders,
		MaxHeaderValueCount:          maxFields,
		DisableGeneralOptionsHandler: true,
		// net/http diagnostics can include raw handshake data and panic values.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	return s
}

// ReloadCertificate publishes only a complete, validated replacement.
// The config loader returns field-level diagnostics without paths or PEM.
func (s *Server) ReloadCertificate() error {
	s.reload.Lock()
	defer s.reload.Unlock()
	pair, err := s.files.LoadCertificate()
	if err != nil {
		s.reloadFailed.Store(true)
		s.log.Error("tls_reload_failed", "reason", err.Error())
		return err
	}
	s.current.Store(&pair)
	s.reloadFailed.Store(false)
	return nil
}

// CertificateStatus reports the serving leaf's expiry and whether the
// last replacement failed. Never expose the pair or block on file reads.
func (s *Server) CertificateStatus() (expiry time.Time, reloadFailed bool) {
	if cert := s.current.Load(); cert != nil && cert.Leaf != nil {
		expiry = cert.Leaf.NotAfter
	}
	return expiry, s.reloadFailed.Load()
}

// ListenAndServe must only be called after the startup storage checks.
func (s *Server) ListenAndServe() error {
	listener, err := net.Listen("tcp", s.http.Addr)
	if err != nil {
		return err
	}
	return s.Serve(listener)
}

// Serve takes ownership of a TCP listener and polls for certificate changes
// off the handshake path. Like http.Server.Serve it returns ErrServerClosed
// on shutdown.
func (s *Server) Serve(listener net.Listener) error {
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				_ = s.ReloadCertificate()
			}
		}
	})
	defer func() { cancel(); wg.Wait() }()
	return s.http.ServeTLS(&limitedListener{listener, s.connections}, "", "")
}

func (s *Server) Shutdown(ctx context.Context) error { return s.http.Shutdown(ctx) }

type limitedListener struct {
	net.Listener
	connections *budget
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		peer, err := peerIP(c.RemoteAddr().String())
		if err != nil || l.connections.acquire(peer) != 0 {
			c.Close()
			continue
		}
		return &limitedConn{c, sync.OnceFunc(func() { l.connections.release(peer) })}, nil
	}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}

// A failed TLS write is terminal. Close the socket immediately so the TLS
// close_notify alert cannot add another write timeout to a stalled response.
func (c *limitedConn) Write(data []byte) (int, error) {
	n, err := c.Conn.Write(data)
	if err != nil {
		c.Close()
	}
	return n, err
}
