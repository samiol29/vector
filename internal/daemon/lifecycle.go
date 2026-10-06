package daemon

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/audit"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

func (d *Daemon) go_(f func(ctx context.Context)) {
	d.workers.Add(1)
	go func() {
		defer d.workers.Done()
		f(d.rootCtx)
	}()
}

// Start brings the daemon up in dependency order and returns once it is ready (or why it could not be).
// A failure at any step tears down what was already started.
func (d *Daemon) Start(ctx context.Context) (err error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.started {
		return errors.New("daemon: already started")
	}
	d.started = true
	d.rootCtx, d.rootCancel = context.WithCancel(context.Background())
	defer func() {
		if err != nil {
			_ = d.shutdownLocked(context.Background())
		}
	}()
	cfg := d.cur()

	// 1. ingest first: recovery replays the spool through it, and the arbiter records its frames through it
	pctx, pcancel := context.WithCancel(context.Background())
	d.pipeCancel = pcancel
	go d.pipe.Run(pctx)

	// 2. checks: stale runs of a previous daemon are cancelled, then the configured checks load
	if err := d.chk.Recover(ctx); err != nil {
		return fmt.Errorf("daemon: checks recover: %w", err)
	}
	if err := d.chk.Reload(ctx, cfg.CheckProjects()); err != nil {
		return fmt.Errorf("daemon: checks: %w", err)
	}

	// 3. restart recovery (§6.4): crash detection, release of pending requests, spool replay, liveness sweep, backfill
	res, err := ingest.Recover(ctx, ingest.RecoveryDeps{Store: d.st, Pipeline: d.pipe, Sessions: d.sess, Liveness: d.live,
		Backfill: &sessions.Backfill{Store: d.st, Manager: d.sess, Root: d.claudeProjects(), Resolver: d.git, Publisher: fan{d}},
		Emitter:  d.emitter, SpoolDir: d.paths.Spool, RunID: d.runID, Version: d.opts.Version, Logger: d.log})
	if err != nil {
		return fmt.Errorf("daemon: recovery: %w", err)
	}
	if res.Crashed {
		d.log.Warn("previous run did not shut down cleanly", "released_requests", len(res.Released))
	}

	// 4. workers
	d.go_(func(c context.Context) { d.pres.Run(c) })
	d.go_(func(c context.Context) { d.arb.Run(c) })
	d.go_(func(c context.Context) { d.live.Run(c, nil) })
	d.go_(func(c context.Context) { d.git.Run(c) })
	d.go_(func(c context.Context) { d.laSvc.Run(c) })
	d.go_(d.liveActivityLoop)
	d.go_(d.wakeLoop)
	d.go_(func(c context.Context) {
		d.st.RunMaintenance(c, store.MaintenanceOptions{Logger: d.log, Checkpoint: true, RetentionFn: d.retention})
	})

	// 5. the hook socket
	srv, err := ipc.Listen(d.paths.Socket, ipc.ServerOptions{Logger: d.log, Version: d.opts.Version})
	if err != nil {
		return fmt.Errorf("daemon: hook socket: %w", err)
	}
	d.ipcSrv = srv
	d.go_(func(c context.Context) { _ = srv.Serve(c, arbiter.Handler{Hooks: d.pipe, Arbiter: d.arb}) })

	// 6. the API, loopback only
	listen := cfg.Listen
	if d.opts.ListenOverride != "" {
		listen = d.opts.ListenOverride
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listen)
	if err != nil {
		return fmt.Errorf("daemon: listen %s: %w", listen, err)
	}
	if a, ok := ln.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
		_ = ln.Close()
		return fmt.Errorf("daemon: refusing to listen on non-loopback %s", ln.Addr())
	}
	d.httpLn = ln
	d.httpSrv = api.HTTPServer(listen, d.apiSrv)
	go func() {
		if err := d.httpSrv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			d.log.Error("http server stopped", "err", err)
		}
	}()

	d.ready.Store(true)
	d.log.Info("vector daemon ready", "addr", ln.Addr().String(), "socket", d.paths.Socket)
	return nil
}

func (d *Daemon) retention() store.Retention {
	r := store.DefaultRetention()
	r.EventsDays = d.cur().Privacy.RetentionEventsDays
	return r
}

// liveActivityLoop turns "something changed" into a Live Activity refresh, coalesced, and forwards presence to it.
func (d *Daemon) liveActivityLoop(ctx context.Context) {
	ch := d.pres.Subscribe()
	d.laSvc.OnPresence(d.pres.Active())
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			d.laSvc.OnPresence(a)
		case <-d.laKick:
			if err := d.laSvc.Refresh(ctx); err != nil && ctx.Err() == nil {
				d.log.Warn("live activity refresh", "err", err)
			}
		}
	}
}

// wakeLoop notices that the Mac slept (§6.3): daemon.wake_detected, an immediate liveness sweep.
func (d *Daemon) wakeLoop(ctx context.Context) {
	sessions.NewWakeDetector().Run(ctx, func(slept time.Duration) {
		now := time.Now()
		d.lastWake.Store(&now)
		secs := slept.Seconds()
		if _, err := d.emitter.Emit(ctx, contract.EventTypeDaemonWakeDetected, contract.DataDaemon{SleptSeconds: &secs}); err != nil {
			d.log.Warn("emit wake", "err", err)
		}
		if _, err := d.live.Sweep(ctx, now); err != nil && ctx.Err() == nil {
			d.log.Warn("liveness sweep after wake", "err", err)
		}
	})
}

// Shutdown stops the daemon in reverse dependency order and closes the store. It is safe to call twice.
func (d *Daemon) Shutdown(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.shutdownLocked(ctx)
}

func (d *Daemon) shutdownLocked(ctx context.Context) error {
	if d.stopped {
		return nil
	}
	d.stopped = true
	d.ready.Store(false)
	var first error
	keep := func(err error) {
		if err != nil && first == nil {
			first = err
		}
	}
	if d.started && d.rootCtx != nil {
		// announce, while the store and the broker still work
		v := d.opts.Version
		if _, err := d.emitter.Emit(ctx, contract.EventTypeDaemonStopping, contract.DataDaemon{Version: &v}); err != nil {
			d.log.Warn("emit daemon.stopping", "err", err)
		}
	}
	// 1. no new API work; SSE clients leave first (a stream never idles out), then the HTTP server drains
	d.broker.DisconnectAll()
	if d.httpSrv != nil {
		sctx, cancel := context.WithTimeout(ctx, d.opts.HTTPShutdown)
		keep(ignoreClosed(d.httpSrv.Shutdown(sctx)))
		cancel()
	}
	// 2. held permission requests go to the native prompt, then no new hooks are accepted
	d.arb.ReleaseAll(contract.ReleaseReasonDaemonRestart)
	if d.ipcSrv != nil {
		keep(d.ipcSrv.Close())
	}
	// 3. things that start processes or talk outward
	d.chk.Close()
	d.git.Close()
	d.nsvc.Wait()
	// 4. background workers
	if d.rootCancel != nil {
		d.rootCancel()
	}
	d.workers.Wait()
	d.arb.Close()
	// 5. ingest drains what it already accepted
	if d.pipeCancel != nil {
		d.pipeCancel()
		d.pipe.Wait()
	}
	// 6. a clean shutdown is recorded, then the store closes
	if d.started {
		if err := d.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.DaemonRuns.MarkCleanShutdown(ctx, tx, d.runID, time.Now().UnixMilli())
		}); err != nil {
			d.log.Warn("mark clean shutdown", "err", err)
		}
	}
	keep(d.st.Close())
	d.lock.Release()
	return first
}

func ignoreClosed(err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// Reload re-reads config.toml and applies it atomically (SIGHUP, `vector checks reload`). A failure changes nothing and
// is audited and shown in health.
func (d *Daemon) Reload(ctx context.Context) error {
	err := d.cfgM.Reload()
	d.refreshAPNsKeys() // `vector apns import` signals this too: a replaced key must take effect without a restart
	entry := audit.Entry{Actor: "daemon", Action: "config.reload", Target: d.paths.Config, Result: "ok"}
	if err != nil {
		entry.Result, entry.Detail = "error", map[string]any{"error": clip(err.Error(), 400)}
	}
	if aerr := d.audit.Record(ctx, entry); aerr != nil {
		d.log.Warn("audit config.reload", "err", aerr)
	}
	if err != nil {
		d.log.Warn("config reload failed; previous configuration kept", "err", err)
	} else {
		d.log.Info("configuration reloaded")
	}
	return err
}

func (d *Daemon) refreshAPNsKeys() {
	if d.apnsKeys != nil {
		d.apnsKeys.Invalidate()
	}
	if d.apnsC != nil {
		d.apnsC.ResetKey(contract.PushEnvironmentProduction)
		d.apnsC.ResetKey(contract.PushEnvironmentSandbox)
	}
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// Run starts the daemon, reloads on SIGHUP, and shuts down on SIGINT/SIGTERM or when ctx ends.
func (d *Daemon) Run(ctx context.Context) error {
	if err := d.Start(ctx); err != nil {
		return err
	}
	hup := make(chan os.Signal, 1)
	term := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	signal.Notify(term, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(hup)
	defer signal.Stop(term)
	for {
		select {
		case <-hup:
			_ = d.Reload(ctx)
		case <-term:
			return d.shutdown()
		case <-ctx.Done():
			return d.shutdown()
		}
	}
}

func (d *Daemon) shutdown() error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return d.Shutdown(ctx)
}

// ---------------------------------------------------------------- config reload

// applier adopts a new configuration in the subsystems that read it at construction. The one fallible step (the check
// runner mirrors definitions into the store) goes first; everything after it only swaps values.
type applier struct{ d *Daemon }

func (a *applier) Name() string { return "daemon" }

func (a *applier) Prepare(next *config.Config) error {
	if _, err := checksLoad(next); err != nil {
		return err
	}
	return nil
}

func (a *applier) Commit(_, next *config.Config) error {
	d := a.d
	if d.chk != nil && d.started {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := d.chk.Reload(ctx, next.CheckProjects()); err != nil {
			return err
		}
	}
	a.swap(next)
	return nil
}

func (a *applier) swap(c *config.Config) {
	d := a.d
	d.arb.SetPolicy(policy(c))
	d.git.SetProjectNames(c.ProjectNames())
	d.pres.SetThreshold(time.Duration(c.Approval.PresenceIdleSeconds) * time.Second)
	d.pres.SetMarker(c.Approval.PresenceMarker)
	d.laSvc.SetTiming(timing(c))
	d.kickLA()
}

func (a *applier) Rollback(old, _ *config.Config) {
	d := a.d
	if d.chk != nil && d.started {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := d.chk.Reload(ctx, old.CheckProjects()); err != nil {
			d.log.Error("could not restore the previous check definitions", "err", err)
		}
	}
	a.swap(old)
}

func checksLoad(c *config.Config) (int, error) {
	defs, err := checks.Load(c.CheckProjects())
	return len(defs), err
}
