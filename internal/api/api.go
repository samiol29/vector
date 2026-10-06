// Package api is Vector's REST and SSE surface (spec §10, docs/api.md).
//
// The daemon listens on loopback only and is reached through `tailscale serve`, which stamps every request with
// Tailscale-User-Login. Every request therefore passes, in this order: the owner check, the per-IP limits, the body
// limit, bearer authentication, the per-device limit, and the route's scope. The route table (routes.go) is the single
// place that says which scope a route needs; a test fails if a registered route is missing from it or from docs/api.md.
//
// Wire structures come from internal/contract (generated from schema/vector.schema.json); this package defines none.
// It never executes commands, accepts prompts or reads transcripts: there is simply no route that could.
package api

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/ratelimit"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Limits from docs/api.md §1 and spec §10.4.
const (
	BasePath            = "/api/v1"
	MaxBodyBytes        = 64 << 10
	MaxIdempotencyKey   = 128
	MaxStreamsPerDevice = 4
	DefaultHeartbeat    = 15 * time.Second
	// DefaultMaxReplay bounds a Last-Event-ID resume. A client further behind than this gets `reset` and refetches the
	// snapshot, which is cheaper than replaying tens of thousands of events to a phone.
	DefaultMaxReplay = 5000
)

// Arbiter is the permission arbiter's half of POST /permissions/{id}/decision (§7.4). The auth service verifies the
// signed statement and then calls ApplyDecision inside the same writer job; Settled runs after that job commits.
type Arbiter interface {
	// ApplyDecision performs the compare-and-set (pending → delivered) and inserts the decision row. Returning an
	// *auth.Error (409 conflict when the request was no longer pending) rolls the whole job back, so a lost race
	// does not burn the challenge.
	ApplyDecision(ctx context.Context, tx *sql.Tx, v auth.Verified) *auth.Error
	// Settled is called once the decision is committed: the arbiter writes the hook response and publishes events.
	Settled(ctx context.Context, v auth.Verified)
}

// ErrCheckBusy is returned by a CheckRunner that already has the check running (→ 409 conflict).
var ErrCheckBusy = errBusy{}

type errBusy struct{}

func (errBusy) Error() string { return "check is already running" }

// CheckRunner starts and cancels configured checks (§12.2). Only checks with remote_trigger = true reach it.
type CheckRunner interface {
	Run(ctx context.Context, checkID string, trigger contract.CheckTrigger) (runID string, err error)
	Cancel(ctx context.Context, runID string) error
}

// Emitter stores and publishes a daemon-originated event (ingest.Emitter satisfies it).
type Emitter interface {
	Emit(ctx context.Context, typ string, data any, opts ...events.Option) (contract.EventEnvelope, error)
}

// SettingsStore holds the user-editable settings behind GET /settings and the PUT /settings/* routes. The daemon wires
// the config-backed implementation (Phase 13); NewMemorySettings serves tests and a fresh install.
type SettingsStore interface {
	View() contract.SettingsView
	PutNotifications(contract.NotificationSettings) error
	PutPrivacy(contract.PrivacySettings) error
}

// CapabilitySink is told what the app reports about notification and Live Activity capability.
type CapabilitySink interface {
	OnCapabilities(deviceID string, c contract.Capabilities)
}

// HealthSource fills the parts of GET /health the store cannot know (presence, Tailscale, Claude, APNs). The API
// supplies the daemon, sessions and route counts itself and calls Fill last.
type HealthSource interface {
	Fill(ctx context.Context, h *contract.Health)
}

// Config wires a Server.
type Config struct {
	Store    *store.Store
	Auth     *auth.Service
	Arbiter  Arbiter       // nil: decisions answer 503
	Checks   CheckRunner   // nil: check routes answer 503
	Emitter  Emitter       // nil: device events are not emitted
	Settings SettingsStore // default NewMemorySettings
	// Capabilities receives PUT /push/capabilities (the notify/liveactivity services derive the alert route, §0.1).
	Capabilities CapabilitySink
	Health       HealthSource // optional
	Broker       *Broker      // default NewBroker over Store

	OwnerLogin string // must equal Tailscale-User-Login on every request
	// Owner, when set, is consulted on every request instead of OwnerLogin (config reload changes the owner).
	Owner            func() string
	DevInsecureLocal bool // VECTOR_DEV_INSECURE_LOCAL=1: a loopback request without the header is accepted (§18.2)
	APNsConfigured   bool // [apns] present; /push/apns and /push/live-activity answer 409 otherwise

	Version   string
	StartedAt time.Time
	Limits    *ratelimit.Set
	Now       func() time.Time
	Logger    *slog.Logger
	// AlertRoute reports a device's current route (§0.1). Default: foreground while it holds an open stream, else none.
	AlertRoute func(deviceID string) contract.AlertRoute
	// OnDeviceRevoked runs after a signed revocation committed (live activity, capabilities).
	OnDeviceRevoked func(ctx context.Context, deviceID string)
}

// Server is the HTTP handler.
type Server struct {
	cfg    Config
	st     *store.Store
	auth   *auth.Service
	broker *Broker
	log    *slog.Logger
	now    func() time.Time
	lim    *ratelimit.Set

	pairLim, sessionLim, failLim, auditLim *ratelimit.Limiter
	suppressed                             atomicCounter

	idem  *idemCache
	mux   *http.ServeMux
	table []route
}

type atomicCounter struct {
	mu sync.Mutex
	n  int
}

func (c *atomicCounter) add() { c.mu.Lock(); c.n++; c.mu.Unlock() }
func (c *atomicCounter) take() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := c.n
	c.n = 0
	return n
}

// New builds a Server. Store, Auth and OwnerLogin (unless DevInsecureLocal) are required.
func New(cfg Config) *Server {
	if cfg.Store == nil || cfg.Auth == nil {
		panic("api: Store and Auth are required")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Limits == nil {
		cfg.Limits = ratelimit.DefaultSet(cfg.Now)
	}
	if cfg.Settings == nil {
		cfg.Settings = NewMemorySettings()
	}
	if cfg.Broker == nil {
		cfg.Broker = NewBroker(BrokerConfig{Events: StoreEvents{Store: cfg.Store}, Now: cfg.Now, Logger: cfg.Logger})
	}
	if cfg.StartedAt.IsZero() {
		cfg.StartedAt = cfg.Now()
	}
	s := &Server{cfg: cfg, st: cfg.Store, auth: cfg.Auth, broker: cfg.Broker, log: cfg.Logger, now: cfg.Now, lim: cfg.Limits,
		pairLim: ratelimit.New(10, cfg.Now), sessionLim: ratelimit.New(20, cfg.Now), failLim: ratelimit.New(30, cfg.Now), auditLim: ratelimit.New(120, cfg.Now),
		idem: newIdemCache(1024, 10*time.Minute, cfg.Now)}
	s.mux = http.NewServeMux()
	s.table = s.buildRoutes()
	for _, rt := range s.table {
		s.mux.HandleFunc(rt.method+" "+BasePath+rt.path, s.wrap(rt))
	}
	s.mux.HandleFunc("/", s.notFound)
	return s
}

// Broker returns the SSE broker (the ingest pipeline and emitters publish into it).
func (s *Server) Broker() *Broker { return s.broker }

// ServeHTTP applies the owner check to every request, including unknown paths, then dispatches.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if v := recover(); v != nil {
			if err, ok := v.(error); ok && errors.Is(err, http.ErrAbortHandler) {
				panic(v)
			}
			s.log.Error("api: panic", "panic", v, "path", r.URL.Path)
			writeErr(w, errInternal("internal error"))
		}
	}()
	if e := s.ownerCheck(r); e != nil {
		s.deny(r, "", "api.owner_check", e, nil)
		writeErr(w, e)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// ---------------------------------------------------------------- owner and origin

func isLoopback(remote string) bool {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		host = remote
	}
	a, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil && a.Unmap().IsLoopback()
}

// ownerCheck enforces docs/api.md §1: the daemon is loopback-bound and only `tailscale serve` (on loopback) reaches
// it; the request must carry the owner's login. A missing header is accepted only in dev mode.
func (s *Server) ownerCheck(r *http.Request) *apiError {
	if !isLoopback(r.RemoteAddr) {
		return errForbidden("not a loopback request")
	}
	login := r.Header.Get("Tailscale-User-Login")
	switch {
	case login == "":
		if s.cfg.DevInsecureLocal {
			return nil
		}
		return errForbidden("missing Tailscale identity")
	case s.owner() == "" || !strings.EqualFold(login, s.owner()):
		return errForbidden("not the configured owner")
	}
	return nil
}

func (s *Server) origin(r *http.Request) auth.Origin {
	addr := r.RemoteAddr
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	// X-Forwarded-For is trustworthy only because ownerCheck already required a loopback peer (tailscale serve).
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first, _, _ := strings.Cut(xff, ",")
		if ip, err := netip.ParseAddr(strings.TrimSpace(first)); err == nil {
			addr = ip.String()
		}
	}
	return auth.Origin{RemoteAddr: addr, TSLogin: r.Header.Get("Tailscale-User-Login")}
}

// deny audits a refused request. Writes are throttled so probing cannot grow the audit table without bound; the
// number of suppressed rows is carried on the next row written.
func (s *Server) deny(r *http.Request, deviceID, action string, e *apiError, extra map[string]any) {
	if !s.auditLim.Allow("audit") {
		s.suppressed.add()
		return
	}
	detail := map[string]any{"status": e.status, "code": string(e.code), "method": r.Method, "path": r.URL.Path}
	if n := s.suppressed.take(); n > 0 {
		detail["suppressed_before"] = n
	}
	for k, v := range extra {
		detail[k] = v
	}
	result := "denied"
	if e.code == contract.ErrorCodeRateLimited {
		result = "rate_limited"
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 2*time.Second)
	defer cancel()
	if err := s.auth.RecordAttempt(ctx, auth.Attempt{DeviceID: deviceID, Action: action, Target: r.Method + " " + r.URL.Path, Result: result, Detail: detail, Origin: s.origin(r)}); err != nil {
		s.log.Warn("api: audit of refused request failed", "err", err)
	}
}

func (s *Server) notFound(w http.ResponseWriter, r *http.Request) {
	var allow []string
	for _, rt := range s.routes() {
		if matchPath(BasePath+rt.path, r.URL.EscapedPath()) {
			allow = append(allow, rt.method)
		}
	}
	if len(allow) > 0 {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeErr(w, &apiError{status: http.StatusMethodNotAllowed, code: contract.ErrorCodeBadRequest, msg: "method not allowed"})
		return
	}
	writeErr(w, errNotFound("no such route"))
}

// matchPath reports whether path matches a ServeMux-style pattern with {name} segments.
func matchPath(pattern, path string) bool {
	ps, xs := strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(strings.Trim(path, "/"), "/")
	if len(ps) != len(xs) {
		return false
	}
	for i := range ps {
		if strings.HasPrefix(ps[i], "{") && strings.HasSuffix(ps[i], "}") {
			if xs[i] == "" {
				return false
			}
			continue
		}
		if ps[i] != xs[i] {
			return false
		}
	}
	return true
}

// HTTPServer returns the http.Server the daemon runs the API on: loopback only (the caller validates addr), short read
// timeouts, and no server-wide WriteTimeout, because /stream is long-lived and sets its own per-write deadlines.
func HTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
}

func (s *Server) owner() string {
	if s.cfg.Owner != nil {
		return s.cfg.Owner()
	}
	return s.cfg.OwnerLogin
}
