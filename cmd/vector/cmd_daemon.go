package main

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"os"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/daemon"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/presence"
	"github.com/samiol29/vector/internal/runlock"
)

func init() {
	register(command{"daemon", "run the Vector daemon (config: $VECTOR_CONFIG or <home>/config.toml)", func(args []string, _, stderr io.Writer) int {
		return newApp(os.Stdout, stderr).cmdDaemon(args)
	}})
}

// cmdDaemon runs the daemon in the foreground until SIGTERM/SIGINT. SIGHUP reloads config.toml (handled by the daemon).
// Exit codes: 0 clean stop, 2 missing or invalid configuration, 3 another daemon already runs on this data directory,
// 1 anything else.
func (a *app) cmdDaemon(args []string) int {
	if len(args) != 0 {
		a.fail("daemon takes no arguments")
		return exitUsage
	}
	rt, err := config.ParseRuntime(a.env)
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	paths, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	cfg, code := a.loadConfig(paths)
	if code != exitOK {
		return code
	}
	level := slog.LevelInfo
	switch rt.LogLevel {
	case "debug":
		level = slog.LevelDebug
	case "warn":
		level = slog.LevelWarn
	}
	log := slog.New(slog.NewTextHandler(a.err, &slog.HandlerOptions{Level: level}))

	probe := &darwin.Probe{T: a.tailscale(), Target: func() string { return tailscaleTarget(cfg.Listen) }}
	var src presence.Source // nil = the real HID idle reading
	if rt.DevPresence != "" {
		src = fixedPresence(rt.DevPresence)
	}
	secrets := a.secrets(paths)
	if rt.DevMemorySecrets {
		secrets = &auth.MemSecrets{}
	}
	d, err := daemon.New(daemon.Options{Env: a.env, PresenceSource: src, Version: versionString(), Logger: log, Secrets: secrets,
		Tailscale: func(ctx context.Context) health.Tailscale { return tailscaleHealth(probe.Info(ctx)) }})
	if err != nil {
		a.fail("%v", err)
		switch {
		case errors.Is(err, runlock.ErrHeld):
			return exitNoDaemon
		case isConfigError(err):
			return exitUsage
		}
		return exitFail
	}
	ctx, stop := a.sigCtx()
	defer stop()
	if err := d.Run(ctx); err != nil {
		a.fail("%v", err)
		return exitFail
	}
	return exitOK
}

func isConfigError(err error) bool {
	var ce *config.Error
	return errors.As(err, &ce)
}

// tailscaleTarget is the loopback URL tailscale serve must proxy to for a configured listen address.
func tailscaleTarget(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "http://" + listen
	}
	return "http://" + net.JoinHostPort(host, port)
}

// fixedPresence is the dev-only presence source behind VECTOR_DEV_PRESENCE: "away" reads as a long idle time, "active" as none.
type fixedPresence string

func (f fixedPresence) Idle(context.Context) (time.Duration, error) {
	if f == "away" {
		return 24 * time.Hour, nil
	}
	return 0, nil
}
