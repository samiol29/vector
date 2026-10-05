package ipc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// PermissionSession is one held PermissionRequest as the server sees it. The arbiter implements it.
type PermissionSession interface {
	// HoldSeconds is how long the daemon will hold; it goes to the shim in the permission_ack so the shim
	// can bound its own wait to hold + 5 s (§5.3).
	HoldSeconds() int
	// Wait blocks until the request is decided or released and returns the hook output, or nil for "no
	// decision" (native prompt). ctx is cancelled if the shim disappears (§7.2 e: native Deny kills it).
	Wait(ctx context.Context) json.RawMessage
}

// Handler receives validated frames. Implementations must be safe for concurrent use.
type Handler interface {
	// Hook handles a one-way hook frame. It should enqueue and return quickly.
	Hook(ctx context.Context, f Frame, m Meta)
	// BeginPermission starts a held permission request. An error means "no decision": the server answers
	// the shim immediately with an empty permission_response.
	BeginPermission(ctx context.Context, f Frame, m Meta, peer PeerCred) (PermissionSession, error)
}

// ServerOptions tunes the server; zero values take sensible defaults.
type ServerOptions struct {
	Logger         *slog.Logger
	Version        string        // reported in pong
	MaxConns       int           // concurrent connections, default 256
	ReadTimeout    time.Duration // time a connection may take to deliver a hook frame, default 5 s
	AllowUID       func(uid uint32) bool
	Now            func() time.Time
	DisablePeerUID bool // tests of non-darwin builds only
}

// Server accepts shim connections on a Unix socket.
type Server struct {
	opts ServerOptions
	ln   *net.UnixListener
	path string

	mu     sync.Mutex
	conns  map[net.Conn]struct{}
	wg     sync.WaitGroup
	closed bool
}

// Errors returned by Listen.
var (
	ErrAlreadyRunning = errors.New("ipc: another daemon is already listening on the socket")
)

// Listen creates the socket: directory 0700, socket 0600, stale socket files removed only when nothing
// answers on them (§4.1, §11.2).
func Listen(path string, opts ServerOptions) (*Server, error) {
	if len(path) > MaxSocketPath {
		return nil, fmt.Errorf("%w: %s", ErrSocketPathTooLong, path)
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("ipc: create socket dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory: 0700 is the intended private mode
		return nil, fmt.Errorf("ipc: chmod socket dir: %w", err)
	}
	probe := net.Dialer{Timeout: 200 * time.Millisecond}
	if c, err := probe.DialContext(context.Background(), "unix", path); err == nil {
		_ = c.Close()
		return nil, ErrAlreadyRunning
	}
	if st, err := os.Lstat(path); err == nil {
		if st.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("ipc: %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.MaxConns == 0 {
		opts.MaxConns = 256
	}
	if opts.ReadTimeout == 0 {
		opts.ReadTimeout = 5 * time.Second
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.AllowUID == nil {
		uid := uint32(os.Getuid())
		opts.AllowUID = func(u uint32) bool { return u == uid }
	}
	return &Server{opts: opts, ln: ln, path: path, conns: map[net.Conn]struct{}{}}, nil
}

// Path returns the socket path.
func (s *Server) Path() string { return s.path }

// Serve accepts connections until ctx is cancelled or Close is called, then waits for handlers to finish.
func (s *Server) Serve(ctx context.Context, h Handler) error {
	go func() {
		<-ctx.Done()
		_ = s.Close()
	}()
	sem := make(chan struct{}, s.opts.MaxConns)
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}
			return err
		}
		select {
		case sem <- struct{}{}:
		default:
			s.opts.Logger.Warn("ipc: connection limit reached, dropping connection")
			_ = c.Close()
			continue
		}
		s.mu.Lock()
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-sem }()
			defer func() {
				s.mu.Lock()
				delete(s.conns, c)
				s.mu.Unlock()
				_ = c.Close()
			}()
			s.handleConn(ctx, c, h)
		}()
	}
}

// Close stops accepting, closes live connections and removes the socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	err := s.ln.Close()
	_ = os.Remove(s.path)
	return err
}

func (s *Server) handleConn(ctx context.Context, c *net.UnixConn, h Handler) {
	log := s.opts.Logger
	var peer PeerCred
	if !s.opts.DisablePeerUID {
		var err error
		peer, err = PeerOf(c)
		if err != nil {
			log.Warn("ipc: cannot read peer credentials, closing", "err", err)
			return
		}
		if !s.opts.AllowUID(peer.UID) {
			log.Warn("ipc: rejected connection from another user", "uid", peer.UID, "pid", peer.PID)
			return
		}
	}
	r := NewReader(c)
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.opts.ReadTimeout))
		f, err := r.ReadFrame()
		if err != nil {
			switch {
			case errors.Is(err, io.EOF):
			case errors.Is(err, ErrUnsupportedVersion), errors.Is(err, ErrFrameTooLarge), errors.Is(err, ErrMalformed):
				log.Warn("ipc: bad frame, closing connection", "err", err, "pid", peer.PID)
			default:
				log.Debug("ipc: read", "err", err)
			}
			return
		}
		_ = c.SetReadDeadline(time.Time{})
		meta := MetaOf(f, s.opts.Now())
		switch f.Type {
		case contract.IPCFrameTypePing:
			if err := WriteReply(c, Pong(s.opts.Version)); err != nil {
				return
			}
		case contract.IPCFrameTypeHook:
			h.Hook(ctx, f, meta)
		case contract.IPCFrameTypePermissionRequest:
			s.servePermission(ctx, c, r, f, meta, peer, h)
			return // one permission request per connection
		}
	}
}

func (s *Server) servePermission(ctx context.Context, c *net.UnixConn, r *Reader, f Frame, m Meta, peer PeerCred, h Handler) {
	log := s.opts.Logger
	// The shim sends nothing after its request, so any read result means it went away (killed by Claude Code on
	// a native Deny, crashed, or closed): cancel the wait.
	pctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		defer cancel()
		_, _ = r.br.Peek(1)
	}()
	sess, err := h.BeginPermission(pctx, f, m, peer)
	if err != nil || sess == nil {
		if err != nil {
			log.Debug("ipc: permission request not held", "err", err)
		}
		_ = WriteReply(c, PermissionResponse(nil))
		return
	}
	if err := WriteReply(c, PermissionAck(sess.HoldSeconds())); err != nil {
		return
	}
	out := sess.Wait(pctx)
	if pctx.Err() != nil {
		return // shim gone: nobody to answer
	}
	if len(out) > 0 {
		if err := ValidateHookOutput(out); err != nil {
			log.Error("ipc: refusing to send an invalid permission output", "err", err)
			out = nil
		}
	}
	_ = WriteReply(c, PermissionResponse(out))
}
