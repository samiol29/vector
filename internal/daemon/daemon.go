// Package daemon composes Vector's subsystems into the running daemon (spec §4, §17, §18): it reads the configuration,
// builds every subsystem exactly once from the interfaces they already define, starts them in dependency order, and stops
// them in the reverse order. It adds no behaviour of its own beyond wiring; the lower packages never import it.
//
// Start order (nothing accepts work before what it needs exists):
//
//	config → data directories → store → auth/audit → subsystems constructed (sessions, presence, git, checks, notify,
//	live activity, arbiter, ingest, API, health) → ingest running → restart recovery (§6.4) → background workers →
//	hook socket → HTTP API/SSE → ready
//
// Shutdown order:
//
//	not ready → HTTP (SSE streams closed first) → held permission requests released → hook socket → checks (children
//	killed) → git → live activity / notifications → workers → ingest drained → clean-shutdown mark → store closed
package daemon

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/audit"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/adapter/claudehooks202610"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/gitc"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/liveactivity"
	"github.com/samiol29/vector/internal/notify"
	"github.com/samiol29/vector/internal/presence"
	"github.com/samiol29/vector/internal/runlock"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

// Options configure a Daemon. Everything but Env and Version is a seam for tests or for later phases; the zero value
// is the production wiring.
type Options struct {
	Env     config.Env
	Version string
	Logger  *slog.Logger

	PresenceSource presence.Source           // default: ioreg
	GitRunner      gitc.Runner               // default: real git/gh
	LoginEnv       []string                  // default: captured from `/bin/zsh -lc env` (falls back to PATH/HOME)
	Inspector      sessions.ProcessInspector // default: kill(pid,0) + kinfo_proc start time
	Tailscale      func(context.Context) health.Tailscale
	Secrets        auth.SecretStore // required: the macOS Keychain in production (never a plaintext file)
	APNsKeys       apns.KeySource   // default: the provider keys config.toml names, read from Secrets
	ClaudeSettings string           // default ~/.claude/settings.json
	ClaudeProjects string           // default ~/.claude/projects (names and mtimes only, §1)
	ListenOverride string           // tests: "127.0.0.1:0"
	HTTPShutdown   time.Duration    // default 10 s
}

// Daemon is the composed process.
type Daemon struct {
	opts  Options
	log   *slog.Logger
	paths config.Paths
	rt    config.RuntimeOptions
	cfgM  *config.Manager

	st       *store.Store
	secrets  auth.SecretStore
	lock     *runlock.Lock
	authSvc  *auth.Service
	audit    audit.Writer
	broker   *api.Broker
	emitter  ingest.Emitter
	sess     *sessions.Manager
	live     *sessions.Liveness
	pres     *presence.Monitor
	git      *gitc.Collector
	chk      *checks.Runner
	nsvc     *notify.Service
	caps     *notify.Capabilities
	laSvc    *liveactivity.Service
	arb      *arbiter.Arbiter
	pipe     *ingest.Pipeline
	apiSrv   *api.Server
	apnsC    *apns.Client
	apnsKeys *apns.StoreKeys
	rep      *health.Reporter
	settings *config.Settings

	runID     string
	startedAt time.Time

	ready    atomic.Bool
	lastWake atomic.Pointer[time.Time]

	ipcSrv  *ipc.Server
	httpSrv *http.Server
	httpLn  net.Listener

	laKick chan struct{}

	rootCtx    context.Context
	rootCancel context.CancelFunc
	workers    sync.WaitGroup
	pipeCancel context.CancelFunc
	started    bool
	stopped    bool
	mu         sync.Mutex
}

// New loads and validates the configuration and builds every subsystem. It starts nothing and listens on nothing.
func New(opts Options) (*Daemon, error) {
	if opts.Env == nil {
		opts.Env = os.Getenv
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	if opts.HTTPShutdown <= 0 {
		opts.HTTPShutdown = 10 * time.Second
	}
	if opts.Secrets == nil {
		return nil, errors.New("daemon: no secret store configured")
	}
	d := &Daemon{opts: opts, log: opts.Logger, laKick: make(chan struct{}, 1)}
	var err error
	if d.paths, err = config.ResolvePaths(opts.Env); err != nil {
		return nil, err
	}
	if d.rt, err = config.ParseRuntime(opts.Env); err != nil {
		return nil, err
	}
	d.cfgM = config.NewManager(d.paths.Config, d.paths.Home)
	cfg, err := d.cfgM.Load()
	if err != nil {
		return nil, fmt.Errorf("daemon: %w (%s)", err, d.paths.Config)
	}
	if opts.ListenOverride != "" {
		if err := config.ValidateListen(opts.ListenOverride); err != nil {
			return nil, err
		}
	}
	for _, dir := range []string{d.paths.Home, d.paths.Spool, d.paths.Logs} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("daemon: %w", err)
		}
	}
	if d.lock, err = runlock.Acquire(d.paths.Home); err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	d.startedAt = time.Now()
	d.runID = events.NewID(d.startedAt)
	d.settings = config.NewSettings(d.cfgM, d.paths.Settings)
	d.secrets = opts.Secrets

	if d.st, err = store.Open(context.Background(), store.Options{Path: d.paths.DB}); err != nil {
		d.lock.Release()
		return nil, fmt.Errorf("daemon: open store: %w", err)
	}
	if err := d.build(cfg); err != nil {
		_ = d.st.Close()
		d.lock.Release()
		return nil, err
	}
	return d, nil
}

// fan delivers one committed event to every observer. Observers must not block.
type fan struct{ d *Daemon }

func (f fan) Publish(e contract.EventEnvelope) {
	d := f.d
	d.broker.Publish(e)
	d.git.Observe(e)
	d.chk.Observe(e)
	d.nsvc.Observe(e)
	switch e.Type {
	case contract.EventTypeSessionStarted, contract.EventTypeSessionEnded, contract.EventTypeSessionProcessLost, contract.EventTypePermissionRequested,
		contract.EventTypePermissionDelivered, contract.EventTypePermissionReleased, contract.EventTypePermissionAbandoned, contract.EventTypeTurnCompleted, contract.EventTypeTurnFailed:
		d.kickLA()
	}
}

func (d *Daemon) kickLA() {
	select {
	case d.laKick <- struct{}{}:
	default:
	}
}

// lateIngest breaks the arbiter ↔ pipeline cycle: the arbiter records its frame through the pipeline, and the pipeline
// reports tool events to the arbiter.
type lateIngest struct {
	p atomic.Pointer[ingest.Pipeline]
}

func (l *lateIngest) Process(ctx context.Context, f ipc.Frame, m ipc.Meta) error {
	p := l.p.Load()
	if p == nil {
		return errors.New("daemon: ingest is not running")
	}
	return p.Process(ctx, f, m)
}

// lazyRoutes lets the arbiter ask the API server whether a phone is reachable before the server exists.
type lazyRoutes struct{ s atomic.Pointer[api.Server] }

func (l *lazyRoutes) Deliverable(ctx context.Context) bool {
	if s := l.s.Load(); s != nil {
		return s.Deliverable(ctx)
	}
	return false
}

func policy(c *config.Config) arbiter.Policy {
	return arbiter.Policy{HoldSeconds: c.Approval.HoldSeconds, HoldSecondsMax: c.Approval.HoldSecondsMax, NeverRemote: c.Approval.NeverRemote}
}

func timing(c *config.Config) liveactivity.Timing {
	s := func(n int) time.Duration { return time.Duration(n) * time.Second }
	l := c.LiveActivity
	return liveactivity.Timing{MinInterval: s(l.MinUpdateIntervalS), Heartbeat: s(l.HeartbeatS), StaleAfter: s(l.StaleAfterS), EndAfterIdle: s(l.EndAfterIdleS), EndAfterPresence: s(l.EndAfterPresenceS)}
}

func (d *Daemon) cur() *config.Config { return d.cfgM.Current() }

func (d *Daemon) build(cfg *config.Config) error {
	o := d.opts
	d.authSvc = auth.New(d.st, d.secrets, nil)
	d.audit = audit.Writer{Store: d.st}
	d.broker = api.NewBroker(api.BrokerConfig{Events: api.StoreEvents{Store: d.st}, Logger: d.log})
	pub := fan{d}
	d.emitter = ingest.Emitter{Store: d.st, Publisher: pub}
	d.caps = &notify.Capabilities{}

	// sessions, presence
	d.sess = sessions.NewManager(sessions.Config{Inspector: o.Inspector})
	src := o.PresenceSource
	if src == nil {
		src = presence.IOReg{}
	}
	d.pres = presence.New(presence.Config{Source: src, IdleThreshold: time.Duration(cfg.Approval.PresenceIdleSeconds) * time.Second, MarkerPath: cfg.Approval.PresenceMarker})

	// git
	runner := o.GitRunner
	if runner == nil {
		runner = &gitc.ExecRunner{}
	}
	d.git = gitc.New(gitc.Config{Store: d.st, Runner: runner, Publisher: pub, Logger: d.log, ProjectNames: cfg.ProjectNames()})

	// checks
	env := o.LoginEnv
	if env == nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		e, err := checks.CaptureLoginEnv(ctx, nil)
		cancel()
		if err != nil {
			d.log.Warn("could not capture the login environment; checks use the daemon's PATH", "err", err)
		}
		env = e
	}
	// APNs: dormant unless [apns] is configured; a key is never required to start
	if cfg.APNs != nil {
		keys := o.APNsKeys
		if keys == nil {
			d.apnsKeys = &apns.StoreKeys{Secrets: d.secrets, Identity: func() (apns.Identity, bool) {
				a := d.cur().APNs
				if a == nil {
					return apns.Identity{}, false
				}
				return apns.Identity{TeamID: a.TeamID, ProductionKeyID: a.ProductionKeyID, SandboxKeyID: a.SandboxKeyID}, true
			}}
			keys = d.apnsKeys
		}
		d.apnsC = apns.New(apns.Config{Keys: keys, URL: apns.FakeURL(o.Env)})
	}
	var sender interface {
		Send(context.Context, apns.Request) (apns.Response, error)
	}
	if d.apnsC != nil {
		sender = d.apnsC
	}
	var apnsState notify.APNsState
	if d.apnsC != nil {
		apnsState = d.apnsC
	}
	router := notify.Router{Caps: d.caps, Store: d.st, APNs: apnsState, Streams: d.broker.Streams}
	topic := ""
	if cfg.APNs != nil {
		topic = cfg.APNs.BundleID
	}
	d.nsvc = notify.New(notify.Config{Store: d.st, Sender: sendOrNil(sender), Keys: d.secrets, Presence: d.pres, Settings: d.settings, Routes: router, Caps: d.caps, Topic: topic, Publish: pub, Logger: d.log})
	d.chk = checks.New(checks.Config{Store: d.st, Env: env, Publisher: pub, Notifier: d.nsvc, Logger: d.log})
	d.laSvc = liveactivity.New(liveactivity.Config{Store: d.st, Sender: laSender(sender), Routes: router, Topic: topic, MacName: cfg.MacLabel, Logger: d.log, Timing: timing(cfg),
		Privacy: func() contract.LabelMode { return d.settings.View().Privacy.LiveActivityLabels },
		Alias: func(projectID string) string {
			if p, err := store.Projects.ByID(context.Background(), d.st.Read(), projectID); err == nil {
				return d.cur().Aliases()[p.Name]
			}
			return ""
		}})

	// arbiter and ingest
	late := &lateIngest{}
	routes := &lazyRoutes{}
	d.arb = arbiter.New(arbiter.Config{Store: d.st, Sessions: d.sess, Adapter: claudehooks202610.New(adapter.DefaultConfig()), Ingest: late, Presence: d.pres, Routes: routes,
		Inspector: o.Inspector, Policy: policy(cfg), Publisher: pub, OnChange: d.onChange, Notifier: d.nsvc, Logger: d.log})
	d.pipe = ingest.New(ingest.Config{Store: d.st, Adapter: claudehooks202610.New(adapter.DefaultConfig()), Sessions: d.sess, Resolver: d.git, Publisher: pub, ToolEvents: d.arb,
		OnChange: d.onChange, Logger: d.log})
	late.p.Store(d.pipe)
	d.live = &sessions.Liveness{Store: d.st, Manager: d.sess, Inspector: o.Inspector, Publisher: pub, Logger: d.log,
		OnLost: func(l sessions.LostInfo) { d.arb.Wake(l.Abandoned...) }, OnChange: d.onChange}

	// API and health
	d.rep = health.New(health.Deps{Store: d.st, Version: o.Version, StartedAt: d.startedAt, Presence: d.pres.State, LastWake: d.lastWake.Load, Config: d.cfgM, Settings: d.settings, SpoolDir: d.paths.Spool,
		Hooks: health.SettingsProbe(d.claudeSettings()), Tailscale: o.Tailscale, IPCServing: func() bool { return d.ipcSrv != nil }, Streams: d.broker.Total,
		Checks: func() int { return len(d.chk.Definitions()) }, APNs: apnsHealth(d.apnsC), APNsConfigured: func() bool { return d.cur().APNs != nil }, LiveActivityOn: func() bool { return d.cur().LiveActivityEnabled() }})
	d.apiSrv = api.New(api.Config{Store: d.st, Auth: d.authSvc, Arbiter: d.arb, Checks: d.chk, Emitter: d.emitter, Settings: d.settings, Health: d.rep, Broker: d.broker,
		Owner: func() string { return d.cur().OwnerLogin }, DevInsecureLocal: d.rt.DevInsecureLocal, APNsConfigured: cfg.APNs != nil, Version: o.Version, StartedAt: d.startedAt,
		Capabilities: capsFan{d}, AlertRoute: router.Route, Logger: d.log,
		OnDeviceRevoked: func(ctx context.Context, id string) { d.caps.Forget(id); d.laSvc.OnDeviceRevoked(ctx, id) }})
	routes.s.Store(d.apiSrv)

	d.cfgM.Register(&applier{d: d})
	return nil
}

func sendOrNil(s interface {
	Send(context.Context, apns.Request) (apns.Response, error)
}) notify.Sender {
	if s == nil {
		return nil
	}
	return s
}

func laSender(s interface {
	Send(context.Context, apns.Request) (apns.Response, error)
}) liveactivity.Sender {
	if s == nil {
		return nil
	}
	return s
}

func apnsHealth(c *apns.Client) health.APNsState {
	if c == nil {
		return nil
	}
	return c
}

func (d *Daemon) claudeSettings() string {
	if d.opts.ClaudeSettings != "" {
		return d.opts.ClaudeSettings
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude", "settings.json")
}

func (d *Daemon) claudeProjects() string {
	if d.opts.ClaudeProjects != "" {
		return d.opts.ClaudeProjects
	}
	h, _ := os.UserHomeDir()
	return filepath.Join(h, ".claude", "projects")
}

// onChange reacts to a session status transition after commit.
func (d *Daemon) onChange(c sessions.StatusChange) {
	d.arb.OnStatusChange(c)
	d.kickLA()
}

// capsFan forwards PUT /push/capabilities to everything that cares.
type capsFan struct{ d *Daemon }

func (c capsFan) OnCapabilities(deviceID string, caps contract.Capabilities) {
	c.d.caps.OnCapabilities(deviceID, caps)
	c.d.laSvc.OnCapabilities(deviceID, caps)
}

// Paths returns where the daemon keeps its files.
func (d *Daemon) Paths() config.Paths { return d.paths }

// Config returns the active configuration.
func (d *Daemon) Config() *config.Config { return d.cur() }

// Store exposes the store (tests, the CLI in phase 14).
func (d *Daemon) Store() *store.Store { return d.st }

// Auth exposes the auth service (the pairing CLI of phase 14).
func (d *Daemon) Auth() *auth.Service { return d.authSvc }

// Handler returns the API handler (tests drive it through httptest).
func (d *Daemon) Handler() http.Handler { return d.apiSrv }

// Ready reports whether startup completed and shutdown has not begun.
func (d *Daemon) Ready() bool { return d.ready.Load() }

// Addr is the API's listening address once started.
func (d *Daemon) Addr() string {
	if d.httpLn == nil {
		return ""
	}
	return d.httpLn.Addr().String()
}
