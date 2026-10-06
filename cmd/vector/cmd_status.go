package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/audit"
	"github.com/samiol29/vector/internal/claude/settings"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/runlock"
	"github.com/samiol29/vector/internal/store"
)

func init() {
	register(command{"status", "show what Vector is doing (add --json for machine-readable output)", func(args []string, out, errw io.Writer) int {
		return newApp(out, errw).cmdStatus(args)
	}})
	register(command{"doctor", "diagnose the installation and say how to fix each problem", func(args []string, out, errw io.Writer) int {
		return newApp(out, errw).cmdDoctor(args)
	}})
}

// facts are the things status and doctor both look at. Gathering them changes nothing.
type facts struct {
	paths config.Paths
	cfg   *config.Config
	cfgEr error

	lock      runlock.Info
	socket    string // listening | stale | absent
	apiUp     bool
	launchd   darwin.State
	launchErr error
	plistBin  string
	plistOK   bool

	hooksHave     []string
	hooksErr      error
	hooksDisabled bool
	bin           string

	ts   darwin.Info
	keys *apns.StoreKeys

	st    *store.Store
	dbErr error
}

func (a *app) gather(ctx context.Context, p config.Paths) *facts {
	f := &facts{paths: p}
	f.cfg, f.cfgEr = config.Load(p.Config, p.Home)
	f.lock = runlock.Read(p.Home)
	switch {
	case dialOK("unix", p.Socket):
		f.socket = "listening"
	default:
		if _, err := os.Lstat(p.Socket); err == nil {
			f.socket = "stale"
		} else {
			f.socket = "absent"
		}
	}
	listen := config.DefaultListen
	if f.cfg != nil {
		listen = f.cfg.Listen
	}
	f.apiUp = dialOK("tcp", listen)
	f.launchd, f.launchErr = a.launchd().Print(ctx)
	f.plistBin = plistBinary(a.plistPath())
	_, serr := os.Stat(a.plistPath())
	f.plistOK = serr == nil
	f.bin = f.plistBin
	if f.bin == "" {
		if e, err := a.binary(""); err == nil {
			f.bin = e
		}
	}
	if f.bin != "" {
		f.hooksHave, f.hooksErr = settings.Present(a.claudeSettings(), f.bin)
	}
	f.hooksDisabled = settings.HooksDisabled(a.claudeSettings())
	f.ts = a.tailscale().Status(ctx, tailscaleTarget(listen))

	sec := a.secrets(p)
	f.keys = &apns.StoreKeys{Secrets: sec, Identity: func() (apns.Identity, bool) {
		if f.cfg == nil || f.cfg.APNs == nil {
			return apns.Identity{}, false
		}
		x := f.cfg.APNs
		return apns.Identity{TeamID: x.TeamID, ProductionKeyID: x.ProductionKeyID, SandboxKeyID: x.SandboxKeyID}, true
	}}
	f.st, f.dbErr = a.openRO(p)
	return f
}

func (f *facts) close() {
	if f.st != nil {
		_ = f.st.Close()
	}
}

type keysAPNs struct{ k *apns.StoreKeys }

func (k keysAPNs) Configured(env contract.PushEnvironment) bool {
	return k.k.Status(env) == apns.KeyUsable
}
func (k keysAPNs) State(env contract.PushEnvironment) contract.APNsState {
	if k.k.Status(env) == apns.KeyUsable {
		return contract.APNsStateOk
	}
	return contract.APNsStateNotConfigured
}
func (keysAPNs) JWTAge(contract.PushEnvironment) (time.Duration, bool)  { return 0, false }
func (keysAPNs) LastSuccess(contract.PushEnvironment) (time.Time, bool) { return time.Time{}, false }

// ---------------------------------------------------------------- status

type statusDoc struct {
	Version string `json:"version"`
	Daemon  struct {
		Running bool   `json:"running"`
		PID     int    `json:"pid,omitempty"`
		Socket  string `json:"socket"`
		API     string `json:"api"`
		Listen  string `json:"listen,omitempty"`
	} `json:"daemon"`
	Config struct {
		Path  string `json:"path"`
		Valid bool   `json:"valid"`
		Error string `json:"error,omitempty"`
	} `json:"config"`
	Launchd struct {
		PlistInstalled bool   `json:"plist_installed"`
		Loaded         bool   `json:"loaded"`
		Running        bool   `json:"running"`
		State          string `json:"state,omitempty"`
		PID            int    `json:"pid,omitempty"`
	} `json:"launchd"`
	Hooks struct {
		Installed int      `json:"installed"`
		Expected  int      `json:"expected"`
		Missing   []string `json:"missing"`
		Disabled  bool     `json:"disabled,omitempty"`
	} `json:"hooks"`
	Tailscale struct {
		State   string `json:"state"`
		Detail  string `json:"detail,omitempty"`
		Serve   string `json:"serve"`
		Funnel  bool   `json:"funnel"`
		Host    string `json:"host,omitempty"`
		Control string `json:"control_plane,omitempty"`
	} `json:"tailscale"`
	APNs struct {
		Configured bool   `json:"configured"`
		Production string `json:"production"`
		Sandbox    string `json:"sandbox"`
	} `json:"apns"`
	Devices    []deviceDoc                         `json:"devices"`
	Audit      struct{ Rows int }                  `json:"audit"`
	Components map[string]contract.HealthComponent `json:"components"`
}

type deviceDoc struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Platform   string `json:"platform"`
	PairedAt   string `json:"paired_at"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
	Revoked    bool   `json:"revoked"`
}

func (a *app) cmdStatus(args []string) int {
	var asJSON bool
	fs, ok := a.flags("status", args, func(fs *flagSet) { fs.BoolVar(&asJSON, "json", false, "print JSON") })
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	f := a.gather(ctx, p)
	defer f.close()
	doc := a.statusDoc(ctx, f)
	if asJSON {
		a.printJSON(doc)
	} else {
		a.renderStatus(doc)
	}
	if !f.lock.Running {
		return exitNoDaemon
	}
	return exitOK
}

func (a *app) statusDoc(ctx context.Context, f *facts) statusDoc {
	var d statusDoc
	d.Version = versionString()
	d.Daemon.Running, d.Daemon.PID, d.Daemon.Socket = f.lock.Running, f.lock.PID, f.socket
	d.Daemon.API = "down"
	if f.apiUp {
		d.Daemon.API = "listening"
	}
	d.Config.Path, d.Config.Valid = f.paths.Config, f.cfg != nil
	if f.cfgEr != nil {
		d.Config.Error = redactLine(f.cfgEr.Error())
	}
	if f.cfg != nil {
		d.Daemon.Listen = f.cfg.Listen
	}
	d.Launchd.PlistInstalled, d.Launchd.Loaded, d.Launchd.Running, d.Launchd.State, d.Launchd.PID = f.plistOK, f.launchd.Loaded, f.launchd.Running, f.launchd.State, f.launchd.PID
	d.Hooks.Expected, d.Hooks.Installed = len(settings.Events), len(f.hooksHave)
	d.Hooks.Disabled = f.hooksDisabled
	have := map[string]bool{}
	for _, h := range f.hooksHave {
		have[h] = true
	}
	d.Hooks.Missing = []string{}
	for _, e := range settings.Events {
		if !have[e.Name] {
			d.Hooks.Missing = append(d.Hooks.Missing, e.Name)
		}
	}
	lvl, detail := f.ts.Assess()
	d.Tailscale.State, d.Tailscale.Detail, d.Tailscale.Funnel, d.Tailscale.Host, d.Tailscale.Control = string(lvl), detail, f.ts.Funnel, f.ts.DNSName, f.ts.ControlURL
	d.Tailscale.Serve = string(tailscaleHealth(f.ts).Serve)
	d.APNs.Configured = f.cfg != nil && f.cfg.APNs != nil
	d.APNs.Production, d.APNs.Sandbox = string(f.keys.Status(contract.PushEnvironmentProduction)), string(f.keys.Status(contract.PushEnvironmentSandbox))
	d.Devices = []deviceDoc{}
	d.Components = map[string]contract.HealthComponent{}
	if f.st != nil {
		if devs, err := store.Devices.List(ctx, f.st.Read()); err == nil {
			for _, v := range devs {
				x := deviceDoc{ID: v.ID, Name: v.Name, Platform: v.Platform, PairedAt: millis(v.PairedAt), Revoked: !v.Active()}
				if v.LastSeenAt != nil {
					x.LastSeenAt = millis(*v.LastSeenAt)
				}
				d.Devices = append(d.Devices, x)
			}
		}
		_ = f.st.Read().QueryRowContext(ctx, `SELECT count(*) FROM audit_log`).Scan(&d.Audit.Rows)
		var h contract.Health
		rep := health.New(health.Deps{Store: f.st, Version: versionString(), StartedAt: a.now(), SpoolDir: f.paths.Spool,
			Hooks:     func() (bool, []string) { return len(f.hooksHave) > 0, d.Hooks.Missing },
			Tailscale: func(context.Context) health.Tailscale { return tailscaleHealth(f.ts) },
			APNs:      keysAPNs{f.keys}, APNsConfigured: func() bool { return d.APNs.Configured },
			LiveActivityOn: func() bool { return f.cfg == nil || f.cfg.LiveActivityEnabled() },
			IPCServing:     func() bool { return f.socket == "listening" }})
		rep.Fill(ctx, &h)
		for k, v := range h.Components {
			d.Components[k] = v
		}
	}
	// the daemon-dependent components are what the CLI observed, not what an absent daemon would say
	state := func(up bool) contract.ComponentState {
		if up {
			return contract.ComponentStateHealthy
		}
		return contract.ComponentStateUnavailable
	}
	d.Components["daemon"] = contract.HealthComponent{State: state(f.lock.Running)}
	d.Components["ipc"] = contract.HealthComponent{State: state(f.socket == "listening")}
	d.Components["api"] = contract.HealthComponent{State: state(f.apiUp)}
	delete(d.Components, "sse") // stream counts only exist inside the daemon
	return d
}

func millis(ms int64) string { return contract.FromMillis(ms).Format(contract.TimeLayout) }

func redactLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}

func (a *app) renderStatus(d statusDoc) {
	w := a.out
	fmt.Fprintf(w, "Vector %s\n", d.Version)
	if d.Daemon.Running {
		fmt.Fprintf(w, "daemon      running (pid %d), hook socket %s, API %s %s\n", d.Daemon.PID, d.Daemon.Socket, d.Daemon.API, d.Daemon.Listen)
	} else {
		fmt.Fprintf(w, "daemon      NOT running (hook socket %s, API %s)\n", d.Daemon.Socket, d.Daemon.API)
	}
	if d.Config.Valid {
		fmt.Fprintf(w, "config      %s (valid)\n", d.Config.Path)
	} else {
		fmt.Fprintf(w, "config      %s INVALID: %s\n", d.Config.Path, d.Config.Error)
	}
	switch {
	case !d.Launchd.PlistInstalled:
		fmt.Fprintln(w, "launchd     not installed (run `vector install`)")
	case !d.Launchd.Loaded:
		fmt.Fprintln(w, "launchd     LaunchAgent installed but not loaded")
	default:
		fmt.Fprintf(w, "launchd     loaded, %s (pid %d)\n", d.Launchd.State, d.Launchd.PID)
	}
	fmt.Fprintf(w, "hooks       %d of %d installed", d.Hooks.Installed, d.Hooks.Expected)
	if d.Hooks.Disabled {
		fmt.Fprint(w, " (disableAllHooks is true!)")
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "tailscale   %s", d.Tailscale.State)
	if d.Tailscale.Detail != "" {
		fmt.Fprintf(w, ": %s", d.Tailscale.Detail)
	}
	if d.Tailscale.Host != "" {
		fmt.Fprintf(w, " [%s]", d.Tailscale.Host)
	}
	fmt.Fprintln(w)
	if d.APNs.Configured {
		fmt.Fprintf(w, "apns        production %s, sandbox %s\n", d.APNs.Production, d.APNs.Sandbox)
	} else {
		fmt.Fprintln(w, "apns        not configured (normal on a free Apple Personal Team)")
	}
	active := 0
	for _, v := range d.Devices {
		if !v.Revoked {
			active++
		}
	}
	fmt.Fprintf(w, "devices     %d paired\n", active)
	for _, v := range d.Devices {
		st := "active"
		if v.Revoked {
			st = "revoked"
		}
		seen := "never seen"
		if v.LastSeenAt != "" {
			seen = "last seen " + v.LastSeenAt
		}
		fmt.Fprintf(w, "  %s  %s (%s) %s, %s\n", v.ID, v.Name, v.Platform, st, seen)
	}
	fmt.Fprintf(w, "audit       %d records\n", d.Audit.Rows)
	names := make([]string, 0, len(d.Components))
	for n := range d.Components {
		names = append(names, n)
	}
	sort.Strings(names)
	fmt.Fprintln(w, "components:")
	for _, n := range names {
		c := d.Components[n]
		det := ""
		if c.Detail != nil && *c.Detail != "" {
			det = " - " + *c.Detail
		}
		fmt.Fprintf(w, "  %-14s %s%s\n", n, c.State, det)
	}
}

// ---------------------------------------------------------------- doctor

type checkResult struct {
	Name   string `json:"name"`
	Status string `json:"status"` // ok | warn | fail
	Detail string `json:"detail"`
	Hint   string `json:"hint,omitempty"`
}

func (a *app) cmdDoctor(args []string) int {
	var asJSON bool
	fs, ok := a.flags("doctor", args, func(fs *flagSet) { fs.BoolVar(&asJSON, "json", false, "print JSON") })
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(90 * time.Second)
	defer cancel()
	f := a.gather(ctx, p)
	defer f.close()
	results := a.diagnose(ctx, f)
	failed, warned := 0, 0
	for _, r := range results {
		switch r.Status {
		case "fail":
			failed++
		case "warn":
			warned++
		}
	}
	if asJSON {
		a.printJSON(map[string]any{"ok": failed == 0, "failures": failed, "warnings": warned, "checks": results})
	} else {
		for _, r := range results {
			mark := map[string]string{"ok": "ok  ", "warn": "WARN", "fail": "FAIL"}[r.Status]
			fmt.Fprintf(a.out, "[%s] %-16s %s\n", mark, r.Name, r.Detail)
			if r.Hint != "" && r.Status != "ok" {
				fmt.Fprintf(a.out, "       fix: %s\n", r.Hint)
			}
		}
		switch {
		case failed > 0:
			fmt.Fprintf(a.out, "\n%d problem(s) need fixing, %d warning(s).\n", failed, warned)
		case warned > 0:
			fmt.Fprintf(a.out, "\nNo failures; %d warning(s).\n", warned)
		default:
			fmt.Fprintln(a.out, "\nAll checks passed.")
		}
	}
	if failed > 0 {
		return exitFail
	}
	return exitOK
}

func (a *app) diagnose(ctx context.Context, f *facts) []checkResult {
	var out []checkResult
	add := func(name, status, detail, hint string) { out = append(out, checkResult{name, status, detail, hint}) }

	// binary
	if f.bin == "" {
		add("binary", "warn", "cannot tell which vector executable is installed", "run `vector install` from the installed binary")
	} else if err := darwin.ValidateExecutable(f.bin); err != nil {
		add("binary", "fail", f.bin+" does not exist or is not executable", "reinstall the binary, then run `vector install`")
	} else if f.bin != "/usr/local/bin/vector" {
		add("binary", "ok", f.bin+" (spec default is /usr/local/bin/vector)", "")
	} else {
		add("binary", "ok", f.bin, "")
	}

	// data directory
	if st, err := os.Stat(f.paths.Home); err != nil {
		add("data directory", "fail", f.paths.Home+" does not exist", "run `vector install`")
	} else if st.Mode().Perm()&0o077 != 0 {
		add("data directory", "fail", fmt.Sprintf("%s is accessible to other users (mode %o)", f.paths.Home, st.Mode().Perm()), "chmod 700 '"+f.paths.Home+"'")
	} else {
		add("data directory", "ok", f.paths.Home+" (private)", "")
	}

	// config
	if f.cfgEr != nil {
		add("config", "fail", redactLine(f.cfgEr.Error()), "edit "+f.paths.Config+" (or run `vector install` to create it)")
	} else {
		add("config", "ok", f.paths.Config+" is valid", "")
	}
	if n := len(f.paths.Socket); n > 100 {
		add("socket path", "fail", fmt.Sprintf("%d bytes; macOS limits Unix socket paths to 104", n), "use a shorter VECTOR_HOME")
	}
	if f.cfg != nil {
		if host, _, err := net.SplitHostPort(f.cfg.Listen); err != nil || !net.ParseIP(host).IsLoopback() {
			add("listen address", "fail", "the daemon must listen on loopback only, not "+f.cfg.Listen, "set listen = \"127.0.0.1:7317\"")
		}
	}

	// launchd
	switch {
	case f.launchErr != nil:
		add("launchd", "fail", redactLine(f.launchErr.Error()), "check that you are logged in to a graphical session")
	case !f.plistOK:
		add("launchd", "fail", "the LaunchAgent is not installed", "run `vector install`")
	case !f.launchd.Loaded:
		add("launchd", "fail", "the LaunchAgent is installed but not loaded", "run `vector install` (or `launchctl bootstrap gui/$(id -u) "+a.plistPath()+"`)")
	case !f.launchd.Running:
		add("launchd", "fail", "the LaunchAgent is loaded but the daemon is not running ("+f.launchd.State+")", "see "+a.logDir()+"/daemon.err.log")
	default:
		add("launchd", "ok", fmt.Sprintf("loaded, running as pid %d", f.launchd.PID), "")
	}

	// daemon
	switch {
	case f.lock.Running && f.socket == "listening" && f.apiUp:
		add("daemon", "ok", fmt.Sprintf("running (pid %d); hook socket and API listening", f.lock.PID), "")
	case f.lock.Running:
		add("daemon", "fail", "running but not accepting connections (socket "+f.socket+")", "restart it: `launchctl kickstart -k gui/$(id -u)/dev.vector.daemon`")
	case f.socket == "stale":
		add("daemon", "fail", "not running; a stale socket file is left behind (it is removed on the next start)", "run `vector install` or start the daemon")
	default:
		add("daemon", "fail", "not running", "run `vector install` or `launchctl kickstart gui/$(id -u)/dev.vector.daemon`")
	}

	// hooks
	switch {
	case f.hooksDisabled:
		add("hooks", "fail", "\"disableAllHooks\" is true in ~/.claude/settings.json", "remove it; Vector will not change it for you")
	case f.hooksErr != nil:
		add("hooks", "fail", "~/.claude/settings.json is unreadable or not valid JSON", "fix the file, then run `vector install`")
	case len(f.hooksHave) == len(settings.Events):
		add("hooks", "ok", fmt.Sprintf("all %d hook events point at %s", len(settings.Events), f.bin), "")
	default:
		add("hooks", "fail", fmt.Sprintf("%d of %d hook events installed", len(f.hooksHave), len(settings.Events)), "run `vector install`")
	}

	// database and audit
	if f.dbErr != nil {
		add("database", "warn", redactLine(f.dbErr.Error()), "start the daemon once")
	} else {
		if err := f.st.QuickCheck(ctx); err != nil {
			add("database", "fail", "integrity check failed: "+redactLine(err.Error()), "stop the daemon; it sets a damaged database aside on the next start")
		} else {
			add("database", "ok", f.st.Path()+" passes its integrity check", "")
		}
		if rep, err := audit.VerifyStore(ctx, f.st.Read()); err != nil {
			add("audit", "warn", "could not verify: "+redactLine(err.Error()), "")
		} else if !rep.OK() {
			add("audit", "fail", fmt.Sprintf("%d of %d signed decisions do not verify", len(rep.Failures), rep.Signed), "run `vector audit verify` for the list")
		} else {
			add("audit", "ok", fmt.Sprintf("%d signed decisions verify", rep.Verified), "")
		}
	}

	// Keychain and old plaintext secrets
	a.diagnoseKeychain(f, add)

	// APNs
	a.diagnoseAPNs(ctx, f, add)

	// Tailscale
	a.diagnoseTailscale(f, add)
	return out
}

func (a *app) diagnoseKeychain(f *facts, add func(name, status, detail, hint string)) {
	kc := darwin.Keychain{Run: a.run, Service: darwin.KeychainService(f.paths.Home, a.defaultHome())}
	ref := "doctor/selftest"
	if err := kc.Put(ref, []byte("vector-doctor")); err != nil {
		add("keychain", "fail", "cannot write to the login Keychain: "+redactLine(err.Error()), "unlock your login Keychain (open Keychain Access)")
	} else if v, err := kc.Get(ref); err != nil || string(v) != "vector-doctor" {
		add("keychain", "fail", "the login Keychain did not return what was stored", "unlock your login Keychain")
	} else {
		add("keychain", "ok", "the login Keychain stores and returns secrets", "")
	}
	_ = kc.Delete(ref)
	if entries, err := os.ReadDir(f.paths.Secrets); err == nil && len(entries) > 0 {
		add("plaintext secrets", "fail", fmt.Sprintf("%s still holds %d file(s)", f.paths.Secrets, len(entries)), "run `vector install` to move them into the Keychain")
	}
}

func (a *app) diagnoseAPNs(ctx context.Context, f *facts, add func(name, status, detail, hint string)) {
	if f.cfg == nil || f.cfg.APNs == nil {
		add("apns", "ok", "not configured (free Apple Personal Team): normal; Claude Remote Control covers closed-app alerts", "")
		return
	}
	any := false
	for _, env := range []contract.PushEnvironment{contract.PushEnvironmentProduction, contract.PushEnvironmentSandbox} {
		id := apns.Identity{ProductionKeyID: f.cfg.APNs.ProductionKeyID, SandboxKeyID: f.cfg.APNs.SandboxKeyID}.KeyID(env)
		name := "apns " + string(env)
		if id == "" {
			continue
		}
		switch f.keys.Status(env) {
		case apns.KeyMissing:
			add(name, "fail", "key "+id+" is configured but not imported", fmt.Sprintf("vector apns import --env %s AuthKey_%s.p8", env, id))
			continue
		case apns.KeyInvalid:
			add(name, "fail", "the stored key "+id+" is not a usable provider key", fmt.Sprintf("vector apns import --env %s AuthKey_%s.p8", env, id))
			continue
		}
		any = true
		key, _ := f.keys.Key(env)
		if _, err := apns.ValidateKey(pemOf(f.keys, env), key.ID, key.TeamID); err != nil {
			add(name, "fail", "the key fails its signing self-test: "+redactLine(err.Error()), "re-import the key")
			continue
		}
		c := apns.New(apns.Config{Keys: f.keys, URL: a.apnsURL, HTTP: a.apnsHTTP, Retry: []time.Duration{}})
		cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
		resp, err := c.Send(cctx, apns.Request{Env: env, Token: strings.Repeat("0", 64), Topic: f.cfg.APNs.BundleID, PushType: "alert", Priority: 5, Payload: []byte(`{"aps":{"content-available":1}}`)})
		cancel()
		switch {
		case err != nil && strings.Contains(err.Error(), "rejected"):
			add(name, "fail", "Apple rejected the provider key (wrong key/team id, or revoked)", fmt.Sprintf("create a new key and `vector apns import --env %s`", env))
		case err != nil:
			add(name, "warn", "could not reach Apple to test the key: "+redactLine(err.Error()), "check the network; the key itself passed its local self-test")
		case resp.Status == 400 && resp.Reason == "BadDeviceToken", resp.Status == 200:
			add(name, "ok", "key "+id+" signs a token Apple accepts", "")
		default:
			add(name, "warn", fmt.Sprintf("Apple answered %d %s to the test request", resp.Status, resp.Reason), "")
		}
	}
	if !any {
		add("apns", "fail", "[apns] is configured but no provider key is imported", "vector apns import --env production|sandbox AuthKey_XXXXXXXXXX.p8")
	}
}

// pemOf re-reads the stored key for the self-test. It never leaves this process or reaches any output.
func pemOf(k *apns.StoreKeys, env contract.PushEnvironment) []byte {
	b, _ := k.Raw(env)
	return b
}

func (a *app) diagnoseTailscale(f *facts, add func(name, status, detail, hint string)) {
	t := f.ts
	switch {
	case !t.Installed:
		add("tailscale", "fail", "tailscale is not installed", "install Tailscale from https://tailscale.com/download")
		return
	case !t.DaemonReachable:
		add("tailscale", "fail", "the Tailscale service is not running or not reachable: "+strings.Join(t.ProbeErrors, "; "), "open the Tailscale app")
		return
	}
	switch {
	case !t.Connected:
		add("tailscale", "fail", "not connected ("+t.Backend+")", "open Tailscale and log in")
	default:
		add("tailscale", "ok", fmt.Sprintf("connected as %s on %s (Tailscale %s)", t.Login, t.DNSName, t.Version), "")
	}
	switch {
	case !t.ControlChecked:
		add("control plane", "warn", "could not read `tailscale debug prefs`", "")
	case !t.ControlStandard:
		add("control plane", "fail", "ControlURL is "+t.ControlURL+", not Tailscale's standard control plane; HTTPS certificates for ts.net names need it", "tailscale up --login-server=https://controlplane.tailscale.com --reset")
	default:
		add("control plane", "ok", t.ControlURL, "")
	}
	if !t.MagicDNS {
		add("magicdns", "fail", "MagicDNS is off for this tailnet", "enable MagicDNS in the Tailscale admin console")
	} else {
		add("magicdns", "ok", t.DNSName, "")
	}
	if !t.HTTPSCert {
		add("https cert", "fail", "this node has no HTTPS certificate domain", "enable HTTPS certificates in the Tailscale admin console (DNS page)")
	} else {
		add("https cert", "ok", "certificates available for "+t.DNSName, "")
	}
	switch {
	case t.Funnel:
		add("funnel", "fail", "Funnel is ON: the daemon would be public", "tailscale funnel reset")
	case !t.ServeChecked:
		add("serve", "warn", "could not read the Serve configuration", "")
	case t.ServeOurs:
		add("serve", "ok", "https://"+t.DNSName+" -> "+t.Target+" (tailnet only)", "")
		add("funnel", "ok", "off", "")
	case t.ServeOther != "":
		add("serve", "fail", "https://"+t.DNSName+"/ already serves "+t.ServeOther+"; Vector will not replace it", "serve Vector on another port yourself, or remove the other route")
	default:
		add("serve", "fail", "tailscale serve is not set up for Vector", "run `vector install` (it runs `tailscale serve --bg --https=443 "+t.Target+"`)")
	}
	for _, w := range t.Warnings {
		add("tailscale health", "warn", w, "")
	}
}
