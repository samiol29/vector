package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/claude/settings"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/runlock"
	"github.com/samiol29/vector/internal/store"
)

func init() {
	register(command{"install", "set up Vector: data dir, config, Claude hooks, LaunchAgent, Tailscale Serve", func(args []string, out, errw io.Writer) int {
		return newApp(out, errw).cmdInstall(args)
	}})
	register(command{"uninstall", "reverse install (keeps your data and Keychain items unless --purge)", func(args []string, out, errw io.Writer) int {
		return newApp(out, errw).cmdUninstall(args)
	}})
}

func (a *app) step(ok bool, format string, args ...any) {
	mark := "ok  "
	if !ok {
		mark = "warn"
	}
	fmt.Fprintf(a.out, "  [%s] %s\n", mark, fmt.Sprintf(format, args...))
}

const configTemplate = `# Vector configuration (see docs/config.md). Edit this file, then run ` + "`vector checks reload`" + `.
# owner_login must equal the Tailscale login the daemon trusts (the Tailscale-User-Login header).
owner_login = %q
listen = "127.0.0.1:7317"
%smac_label = %q
`

// ensureConfig leaves an existing config.toml alone (it is the authority) and otherwise writes a minimal valid one.
func (a *app) ensureConfig(p config.Paths, owner string, ts darwin.Info) (created bool, err error) {
	if _, serr := os.Stat(p.Config); serr == nil {
		if _, err := config.Load(p.Config, p.Home); err != nil {
			return false, fmt.Errorf("%w (%s); fix it and run `vector install` again", err, p.Config)
		}
		return false, nil
	} else if !errors.Is(serr, os.ErrNotExist) {
		return false, serr
	}
	if owner == "" {
		owner = ts.Login
	}
	if owner == "" {
		return false, errors.New("cannot tell which Tailscale login owns this Mac (is Tailscale signed in?); run `vector install --owner you@example.com`")
	}
	host := ""
	if ts.DNSName != "" {
		host = fmt.Sprintf("public_host = %q\n", ts.DNSName)
	}
	label, _ := os.Hostname()
	if label == "" || len(label) > 64 {
		label = "Mac"
	}
	body := fmt.Sprintf(configTemplate, owner, host, label)
	if _, err := config.Parse([]byte(body), p.Home); err != nil {
		return false, fmt.Errorf("the generated configuration is not valid (%w); write %s yourself", err, p.Config)
	}
	if err := os.MkdirAll(filepath.Dir(p.Config), 0o700); err != nil {
		return false, err
	}
	f, err := os.OpenFile(p.Config, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // the resolved config path
	if err != nil {
		return false, err
	}
	if _, err := f.WriteString(body); err != nil {
		_ = f.Close()
		return false, err
	}
	return true, f.Close()
}

// migrateSecrets moves pre-Keychain per-device push keys into the Keychain. It is explicit: it only moves the keys of
// devices recorded in the database, then removes the old directory if (and only if) it is left empty.
func (a *app) migrateSecrets(p config.Paths) (moved int, leftover bool, err error) {
	entries, derr := os.ReadDir(p.Secrets)
	if derr != nil {
		return 0, false, nil //nolint:nilerr // no old secrets directory: nothing to migrate
	}
	if len(entries) == 0 {
		_ = os.Remove(p.Secrets)
		return 0, false, nil
	}
	var refs []string
	if st, oerr := store.OpenReadOnly(p.DB); oerr == nil {
		devs, lerr := store.Devices.List(context.Background(), st.Read())
		_ = st.Close()
		if lerr != nil {
			return 0, true, lerr
		}
		for _, d := range devs {
			if d.PushKeyRef != "" {
				refs = append(refs, d.PushKeyRef)
			}
		}
	}
	files := auth.FileSecrets{Dir: p.Secrets}
	kc := a.secrets(p)
	res := darwin.FileSecretMigration{Refs: refs, From: files, Del: files, To: kc}.Migrate()
	left, _ := os.ReadDir(p.Secrets)
	if len(left) == 0 {
		_ = os.Remove(p.Secrets)
	}
	if len(res.Failed) > 0 {
		return res.Moved, true, fmt.Errorf("%d secret(s) could not be moved to the Keychain; the old files are left in place", len(res.Failed))
	}
	return res.Moved, len(left) > 0, nil
}

func (a *app) cmdInstall(args []string) int {
	var binFlag, owner string
	fs, ok := a.flags("install", args, func(fs *flagSet) {
		fs.StringVar(&binFlag, "binary", "", "absolute path of the vector executable to install (default: this one)")
		fs.StringVar(&owner, "owner", "", "Tailscale login that owns this Mac (only needed to create config.toml when it cannot be detected)")
	})
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	bin, err := a.binary(binFlag)
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	paths, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(5 * time.Minute)
	defer cancel()

	fmt.Fprintf(a.out, "Installing Vector (%s)\n", bin)
	// 1. data directories
	for _, d := range []string{paths.Home, paths.Spool, paths.Logs} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			a.fail("%v", err)
			return exitFail
		}
	}
	if err := os.Chmod(paths.Home, 0o700); err != nil { //nolint:gosec // a directory: 0700 is the intended private mode
		a.fail("%v", err)
		return exitFail
	}
	if err := os.MkdirAll(a.logDir(), 0o700); err != nil {
		a.fail("%v", err)
		return exitFail
	}
	a.step(true, "data directory %s", paths.Home)

	// 2. configuration (before anything that would start a daemon that cannot run)
	ts := a.tailscale().Status(ctx, "http://127.0.0.1:7317")
	created, err := a.ensureConfig(paths, owner, ts)
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	cfg, code := a.loadConfig(paths)
	if code != exitOK {
		return code
	}
	if created {
		a.step(true, "wrote %s (owner %s)", paths.Config, cfg.OwnerLogin)
	} else {
		a.step(true, "kept existing %s", paths.Config)
	}

	// 3. secrets: from the old plaintext directory into the Keychain
	moved, leftover, merr := a.migrateSecrets(paths)
	switch {
	case merr != nil:
		a.step(false, "secrets: %v", merr)
	case moved > 0:
		a.step(true, "moved %d push key(s) into the Keychain and removed the old files", moved)
	}
	if merr == nil && leftover {
		a.step(false, "%s still holds files Vector does not recognise; inspect and remove them yourself", paths.Secrets)
	}

	// 4. Claude Code hooks
	res, err := settings.Install(settings.Options{Path: a.claudeSettings(), Binary: bin, Now: a.now})
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	if res.Changed {
		msg := fmt.Sprintf("hooks merged into %s (%d events)", a.claudeSettings(), len(res.Added))
		if res.Backup != "" {
			msg += "; backup " + res.Backup
		}
		a.step(true, "%s", msg)
	} else {
		a.step(true, "hooks already installed in %s", a.claudeSettings())
	}

	// 5. LaunchAgent
	plist, err := darwin.Plist(darwin.PlistParams{Binary: bin, LogDir: a.logDir(), Home: a.plistHome(paths), Config: a.plistConfig(paths)})
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	ld := a.launchd()
	before, err := ld.Print(ctx)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	changed, err := darwin.WritePlist(a.plistPath(), plist)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	switch {
	case before.Loaded && changed:
		// the job definition changed: unload the old one (the daemon stops gracefully), then load the new one
		if err := ld.Bootout(ctx); err != nil {
			a.fail("%v", err)
			return exitFail
		}
		if !a.waitStopped(paths, a.stop) {
			a.fail("the previous daemon did not stop within %s", a.stop)
			return exitFail
		}
		if err := ld.Bootstrap(ctx, a.plistPath()); err != nil {
			a.fail("%v", err)
			return exitFail
		}
		a.step(true, "LaunchAgent updated and reloaded (%s)", a.plistPath())
	case before.Loaded:
		// same definition: restart so a replaced binary takes effect
		if err := ld.Kickstart(ctx); err != nil {
			a.fail("%v", err)
			return exitFail
		}
		a.step(true, "LaunchAgent unchanged; daemon restarted")
	default:
		if err := ld.Bootstrap(ctx, a.plistPath()); err != nil {
			a.fail("%v", err)
			return exitFail
		}
		a.step(true, "LaunchAgent installed and started (%s)", a.plistPath())
	}

	// 6. Tailscale Serve: a problem here never stops the local daemon
	exit := exitOK
	target := tailscaleTarget(cfg.Listen)
	if changedServe, err := a.tailscale().EnsureServe(ctx, target); err != nil {
		a.step(false, "Tailscale Serve not configured: %v", err)
		a.step(false, "the daemon works locally; fix Tailscale and run `vector install` again (see `vector doctor`)")
	} else if changedServe {
		a.step(true, "Tailscale Serve: https://%s -> %s (tailnet only)", orDash(ts.DNSName), target)
	} else {
		a.step(true, "Tailscale Serve already points at %s", target)
	}

	// 7. verify the daemon really came up
	if err := a.verifyUp(paths, cfg); err != nil {
		a.fail("the daemon did not come up: %v (see %s)", err, filepath.Join(a.logDir(), "daemon.err.log"))
		return exitFail
	}
	a.step(true, "daemon running; hook socket and API listening on %s", cfg.Listen)
	fmt.Fprintln(a.out, "Done. Run `vector doctor` for a full check, `vector pair` to add your phone.")
	return exit
}

func orDash(s string) string {
	if s == "" {
		return "<this Mac>"
	}
	return s
}

// plistHome and plistConfig bake a non-default data directory or config path into the LaunchAgent, so the daemon
// launchd starts reads exactly the configuration `vector install` validated.
func (a *app) plistHome(p config.Paths) string {
	if p.Home == a.defaultHome() {
		return ""
	}
	return p.Home
}

func (a *app) plistConfig(p config.Paths) string {
	if p.Config == filepath.Join(p.Home, "config.toml") {
		return ""
	}
	return p.Config
}

func (a *app) waitStopped(p config.Paths, d time.Duration) bool {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if !runlock.Read(p.Home).Running {
			return true
		}
		time.Sleep(100 * time.Millisecond)
	}
	return !runlock.Read(p.Home).Running
}

// verifyUp waits for the daemon lock, the hook socket and the API listener.
func (a *app) verifyUp(p config.Paths, cfg *config.Config) error {
	deadline := time.Now().Add(a.settle)
	var last string
	for {
		last = ""
		switch {
		case !runlock.Read(p.Home).Running:
			last = "the daemon process is not running"
		case !dialOK("unix", p.Socket):
			last = "the hook socket is not accepting connections"
		case !dialOK("tcp", cfg.Listen):
			last = "the API is not listening on " + cfg.Listen
		}
		if last == "" {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New(last)
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func dialOK(network, addr string) bool {
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), network, addr)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// ---------------------------------------------------------------- uninstall

var programArgRE = regexp.MustCompile(`(?s)<key>ProgramArguments</key>\s*<array>\s*<string>([^<]+)</string>`)

// plistBinary reads the executable a Vector LaunchAgent names (so uninstall removes the hooks of the binary that was
// installed even when it is run from somewhere else).
func plistBinary(path string) string {
	b, err := os.ReadFile(path) //nolint:gosec // the fixed LaunchAgent path
	if err != nil || !strings.Contains(string(b), "<string>"+darwin.LaunchdLabel+"</string>") {
		return ""
	}
	if m := programArgRE.FindSubmatch(b); m != nil {
		return strings.NewReplacer("&amp;", "&", "&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'").Replace(string(m[1]))
	}
	return ""
}

func (a *app) cmdUninstall(args []string) int {
	var purge bool
	var binFlag string
	fs, ok := a.flags("uninstall", args, func(fs *flagSet) {
		fs.BoolVar(&purge, "purge", false, "also delete Vector's data directory and Keychain items (irreversible)")
		fs.StringVar(&binFlag, "binary", "", "absolute path of the installed vector executable whose hook entries to remove (default: the one named in the LaunchAgent, and this one)")
	})
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	paths, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(5 * time.Minute)
	defer cancel()
	fmt.Fprintln(a.out, "Uninstalling Vector")

	cfgListen := config.DefaultListen
	if cfg, err := config.Load(paths.Config, paths.Home); err == nil {
		cfgListen = cfg.Listen
	}
	exit := exitOK

	// 1. stop the daemon: unload the LaunchAgent (SIGTERM, graceful), then wait for the lock to clear
	ld := a.launchd()
	if err := ld.Bootout(ctx); err != nil {
		a.step(false, "launchd: %v", err)
		exit = exitFail
	} else {
		a.step(true, "LaunchAgent unloaded")
	}
	if !a.waitStopped(paths, a.stop) {
		a.step(false, "a daemon is still running on %s (not started by Vector's LaunchAgent?); stop it, then run uninstall again", paths.Home)
		exit = exitFail
	}

	// 2. hooks: exactly the entries written for the binary(ies) we know of
	bins := map[string]bool{}
	if binFlag != "" {
		bins[binFlag] = true
	}
	if b := plistBinary(a.plistPath()); b != "" {
		bins[b] = true
	}
	if e, err := a.binary(""); err == nil {
		bins[e] = true
	} else if exe, xerr := a.exe(); xerr == nil {
		if r, rerr := filepath.EvalSymlinks(exe); rerr == nil {
			exe = r
		}
		if filepath.Base(exe) == "vector" {
			bins[exe] = true
		}
	}
	removed := 0
	for b := range bins {
		res, err := settings.Uninstall(settings.Options{Path: a.claudeSettings(), Binary: b, Now: a.now})
		if err != nil {
			a.step(false, "hooks: %v", err)
			exit = exitFail
			continue
		}
		removed += len(res.Added)
		if res.Backup != "" {
			a.step(true, "settings backup %s", res.Backup)
		}
	}
	if removed > 0 {
		a.step(true, "removed %d Vector hook entries from %s", removed, a.claudeSettings())
	} else {
		a.step(true, "no Vector hook entries to remove")
	}

	// 3. the LaunchAgent file (Vector's own only)
	if gone, err := darwin.RemovePlist(a.plistPath()); err != nil {
		a.step(false, "LaunchAgent file: %v", err)
		exit = exitFail
	} else if gone {
		a.step(true, "removed %s", a.plistPath())
	}

	// 4. Tailscale Serve: only Vector's own route
	if gone, err := a.tailscale().RemoveServe(ctx, tailscaleTarget(cfgListen)); err != nil {
		a.step(false, "Tailscale Serve: %v", err)
	} else if gone {
		a.step(true, "removed Vector's Tailscale Serve route")
	}

	if !purge {
		fmt.Fprintf(a.out, "Kept %s and the Keychain items. Use `vector uninstall --purge` to delete them.\n", paths.Home)
		return exit
	}
	if runlock.Read(paths.Home).Running {
		a.fail("refusing to purge while a daemon is running")
		return exitFail
	}
	if err := a.purge(ctx, paths); err != nil {
		a.fail("purge: %v", err)
		return exitFail
	}
	return exit
}

// knownFiles are the only files directly inside the data directory that Vector creates.
var knownFiles = []string{"config.toml", "settings.json", "vector.db", "vector.db-wal", "vector.db-shm", "vector.lock", "vector.sock"}

// purge deletes Vector's Keychain items and the files Vector itself created. It never recurses: it removes named files,
// the regular files of the spool, logs and (old) secrets directories, then each directory only if it is empty. It
// refuses a directory that does not look like a Vector data directory.
func (a *app) purge(ctx context.Context, p config.Paths) error {
	if err := safePurgeTarget(p.Home, a.userHome); err != nil {
		return err
	}
	// Keychain items: every device's push key, and the configured APNs keys
	kc := a.secrets(p)
	n := 0
	if st, err := store.OpenReadOnly(p.DB); err == nil {
		if devs, err := store.Devices.List(ctx, st.Read()); err == nil {
			for _, d := range devs {
				if d.PushKeyRef != "" && kc.Delete(d.PushKeyRef) == nil {
					n++
				}
			}
		}
		_ = st.Close()
	}
	if cfg, err := config.Load(p.Config, p.Home); err == nil && cfg.APNs != nil {
		for env, id := range map[contract.PushEnvironment]string{contract.PushEnvironmentProduction: cfg.APNs.ProductionKeyID, contract.PushEnvironmentSandbox: cfg.APNs.SandboxKeyID} {
			if id != "" && kc.Delete(apns.KeyRef(env, id)) == nil {
				n++
			}
		}
	}
	fmt.Fprintf(a.out, "  [ok  ] removed %d Keychain item(s)\n", n)

	for _, f := range knownFiles {
		if err := os.Remove(filepath.Join(p.Home, f)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if p.Config != filepath.Join(p.Home, "config.toml") {
		fmt.Fprintf(a.out, "  [ok  ] left %s (outside the data directory)\n", p.Config)
	}
	for _, d := range []string{p.Spool, p.Logs, p.Secrets, a.logDir()} {
		if err := removeFilesThenDir(d); err != nil {
			return err
		}
	}
	if err := os.Remove(p.Home); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(a.out, "  [warn] %s still holds files Vector did not create; left in place\n", p.Home)
	} else {
		fmt.Fprintf(a.out, "  [ok  ] removed %s\n", p.Home)
	}
	return nil
}

// safePurgeTarget refuses anything that could be mistaken for something other than a Vector data directory.
func safePurgeTarget(home, userHome string) error {
	if home == "" || !filepath.IsAbs(home) || filepath.Clean(home) != home {
		return fmt.Errorf("refusing to purge %q: not a clean absolute path", home)
	}
	if home == "/" || home == userHome || strings.HasPrefix(userHome+string(filepath.Separator), home+string(filepath.Separator)) {
		return fmt.Errorf("refusing to purge %s: it is, or contains, your home directory", home)
	}
	if st, err := os.Lstat(home); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	} else if !st.IsDir() {
		return fmt.Errorf("refusing to purge %s: not a directory", home)
	}
	entries, err := os.ReadDir(home)
	if err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	for _, e := range entries {
		for _, k := range append(append([]string{}, knownFiles...), "spool", "logs", "secrets") {
			if e.Name() == k {
				return nil
			}
		}
	}
	return fmt.Errorf("refusing to purge %s: it does not look like a Vector data directory", home)
}

// removeFilesThenDir removes the regular files directly inside dir, then dir itself if nothing else is left. Symlinks,
// sub-directories and anything unexpected are never followed or deleted.
func removeFilesThenDir(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	for _, e := range entries {
		if e.Type().IsRegular() {
			if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
				return err
			}
		}
	}
	_ = os.Remove(dir) // only succeeds when empty
	return nil
}
