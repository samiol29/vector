package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/runlock"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/version"

	"github.com/samiol29/vector/internal/contract"
)

type flagSet = flag.FlagSet

// Exit codes. Scripts can rely on them; they are documented in docs/cli.md.
const (
	exitOK        = 0
	exitFail      = 1 // the operation failed
	exitUsage     = 2 // bad usage, or the configuration is missing or invalid
	exitNoDaemon  = 3 // the command needs a running daemon (or one is already running, for `daemon`)
	exitVerifyBad = 4 // verification ran and found a problem (audit verify)
)

// app is everything a command touches outside its own arguments. Production wiring is newApp; tests replace the fields
// they need to fake (the process runner, the home directory, the clock, the secret store).
type app struct {
	out, err io.Writer
	in       io.Reader
	env      config.Env
	run      darwin.Runner
	exe      func() (string, error)
	userHome string
	now      func() time.Time
	secrets  func(config.Paths) auth.SecretStore // the Keychain in production
	settle   time.Duration                       // how long install waits for the daemon to come up
	stop     time.Duration                       // how long uninstall waits for the daemon to stop
	apnsURL  func(contract.PushEnvironment) string
	apnsHTTP *http.Client                                 // tests: trusts the fake APNs server
	tsBin    string                                       // "" = the fixed Tailscale locations
	sigCtx   func() (context.Context, context.CancelFunc) // SIGTERM/SIGINT in production
}

func newApp(out, errw io.Writer) *app {
	h, _ := os.UserHomeDir()
	a := &app{out: out, err: errw, in: os.Stdin, env: os.Getenv, run: darwin.ExecRunner{}, userHome: h, now: time.Now, settle: 20 * time.Second, stop: 40 * time.Second}
	a.exe = os.Executable
	a.apnsURL = apns.FakeURL(os.Getenv)
	a.sigCtx = func() (context.Context, context.CancelFunc) {
		return signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	}
	a.secrets = a.keychain
	return a
}

// ---------------------------------------------------------------- paths

func (a *app) paths() (config.Paths, error) { return config.ResolvePaths(a.env) }

func (a *app) defaultHome() string {
	return filepath.Join(a.userHome, "Library", "Application Support", "Vector")
}
func (a *app) plistPath() string {
	return filepath.Join(a.userHome, "Library", "LaunchAgents", darwin.LaunchdLabel+".plist")
}
func (a *app) logDir() string          { return filepath.Join(a.userHome, "Library", "Logs", "Vector") }
func (a *app) claudeSettings() string  { return filepath.Join(a.userHome, ".claude", "settings.json") }
func (a *app) launchd() darwin.Launchd { return darwin.NewLaunchd(a.run) }
func (a *app) tailscale() darwin.Tailscale {
	return darwin.Tailscale{Run: a.run, Bin: a.tsBin}
}

// keychain is the production secret store: the login Keychain, scoped to this data directory.
func (a *app) keychain(p config.Paths) auth.SecretStore {
	return &darwin.CachedKeychain{KC: darwin.Keychain{Run: a.run, Service: darwin.KeychainService(p.Home, a.defaultHome())}}
}

// binary resolves the vector executable the hooks and the LaunchAgent will name.
func (a *app) binary(explicit string) (string, error) {
	p := explicit
	if p == "" {
		e, err := a.exe()
		if err != nil {
			return "", fmt.Errorf("cannot locate the vector executable: %w", err)
		}
		if r, err := filepath.EvalSymlinks(e); err == nil {
			e = r
		}
		p = e
		if t := os.TempDir(); strings.HasPrefix(p, t+string(filepath.Separator)) || strings.Contains(p, "go-build") {
			return "", fmt.Errorf("%s is a temporary build; install the binary somewhere permanent (for example `sudo install -m 0755 dist/vector /usr/local/bin/vector`) and run it from there, or pass --binary", p)
		}
	}
	if !filepath.IsAbs(p) || filepath.Clean(p) != p || filepath.Base(p) != "vector" {
		return "", fmt.Errorf("--binary must be a clean absolute path ending in /vector, not %q", p)
	}
	if err := darwin.ValidateExecutable(p); err != nil {
		return "", err
	}
	return p, nil
}

// ---------------------------------------------------------------- output helpers

func (a *app) fail(format string, args ...any) { fmt.Fprintf(a.err, "vector: "+format+"\n", args...) }

func (a *app) flags(name string, args []string, setup func(*flag.FlagSet)) (*flag.FlagSet, bool) {
	fs := flag.NewFlagSet("vector "+name, flag.ContinueOnError)
	fs.SetOutput(a.err)
	if setup != nil {
		setup(fs)
	}
	if err := fs.Parse(args); err != nil {
		return fs, false
	}
	return fs, true
}

func (a *app) printJSON(v any) {
	b, _ := json.MarshalIndent(v, "", "  ")
	fmt.Fprintln(a.out, string(b))
}

// loadConfig reads the one authoritative config.toml. A missing or invalid file is a usage-class failure (exit 2).
func (a *app) loadConfig(p config.Paths) (*config.Config, int) {
	cfg, err := config.Load(p.Config, p.Home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			a.fail("no configuration at %s; run `vector install` first (or point VECTOR_CONFIG at your file)", p.Config)
		} else {
			a.fail("%v (%s)", err, p.Config)
		}
		return nil, exitUsage
	}
	return cfg, exitOK
}

// openRO opens the database read-only: it can run beside the daemon and changes nothing.
func (a *app) openRO(p config.Paths) (*store.Store, error) {
	st, err := store.OpenReadOnly(p.DB)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("there is no database at %s yet (the daemon creates it on first start)", p.DB)
		}
		return nil, err
	}
	return st, nil
}

// openRW opens the database for an admin write. It never sets a corrupt database aside (a running daemon owns that).
func (a *app) openRW(ctx context.Context, p config.Paths) (*store.Store, error) {
	if _, err := os.Stat(p.Config); err != nil {
		return nil, fmt.Errorf("no configuration at %s; run `vector install` first", p.Config)
	}
	return store.Open(ctx, store.Options{Path: p.DB, NoRecovery: true})
}

// signalDaemon sends sig to the daemon that holds the lock. It never signals a pid it did not read from a held lock.
func (a *app) signalDaemon(p config.Paths, sig syscall.Signal) error {
	info := runlock.Read(p.Home)
	if !info.Running || info.PID < 2 {
		return errors.New("the daemon is not running")
	}
	return syscall.Kill(info.PID, sig)
}

func ctxTimeout(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

func versionString() string { return version.String() }

// tailscaleHealth converts a Tailscale look into the health model; the daemon and `vector status` share it.
func tailscaleHealth(i darwin.Info) health.Tailscale {
	level, detail := i.Assess()
	t := health.Tailscale{Funnel: i.Funnel, MagicDNS: i.DNSName, Detail: detail}
	switch level {
	case darwin.LevelHealthy:
		t.State = contract.ComponentStateHealthy
	case darwin.LevelDegraded:
		t.State = contract.ComponentStateDegraded
	default:
		t.State = contract.ComponentStateUnavailable
	}
	switch {
	case i.ServeOurs:
		t.Serve = contract.ServeStateOk
	case !i.Installed || !i.DaemonReachable || (!i.ServeChecked && i.DaemonReachable):
		t.Serve = contract.ServeStateError
	default:
		t.Serve = contract.ServeStateNotConfigured
	}
	return t
}
