package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	neturl "net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/audit"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/qr"
	"github.com/samiol29/vector/internal/store"
)

func init() {
	register(command{"pair", "issue a one-time pairing code for your phone", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdPair(args) }})
	register(command{"rekey", "issue a code that lets a paired device replace its approval key", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdRekey(args) }})
	register(command{"revoke", "revoke a paired device: keys, tokens and push registrations", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdRevoke(args) }})
	register(command{"apns", "apns import: store an APNs provider key in the Keychain", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdAPNs(args) }})
	register(command{"audit", "audit export | audit verify: the signed audit trail", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdAudit(args) }})
	register(command{"checks", "checks reload: re-read config.toml in the running daemon", func(args []string, out, errw io.Writer) int { return newApp(out, errw).cmdChecks(args) }})
}

// admin opens the store for writing together with the auth service the daemon uses (same code, Keychain secrets).
func (a *app) admin(ctx context.Context) (config.Paths, *config.Config, *store.Store, *auth.Service, int) {
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return p, nil, nil, nil, exitUsage
	}
	cfg, code := a.loadConfig(p)
	if code != exitOK {
		return p, nil, nil, nil, code
	}
	st, err := a.openRW(ctx, p)
	if err != nil {
		a.fail("%v", err)
		return p, nil, nil, nil, exitFail
	}
	return p, cfg, st, auth.New(st, a.secrets(p), a.now), exitOK
}

func (a *app) baseURL(ctx context.Context, cfg *config.Config) string {
	switch {
	case cfg.PublicHost != "":
		return "https://" + cfg.PublicHost
	default:
		if i := a.tailscale().Status(ctx, tailscaleTarget(cfg.Listen)); i.DNSName != "" {
			return "https://" + i.DNSName
		}
	}
	return ""
}

func parseScopes(s string) ([]contract.Scope, error) {
	if s == "" {
		return nil, nil
	}
	var out []contract.Scope
	for _, part := range strings.Split(s, ",") {
		sc := contract.Scope(strings.TrimSpace(part))
		switch sc {
		case contract.ScopeObserve, contract.ScopeApprove, contract.ScopeChecks, contract.ScopeAdmin:
			out = append(out, sc)
		default:
			return nil, fmt.Errorf("unknown scope %q (observe, approve, checks, admin)", part)
		}
	}
	return out, nil
}

func (a *app) cmdPair(args []string) int {
	var scopes string
	var asJSON, noQR bool
	fs, ok := a.flags("pair", args, func(fs *flagSet) {
		fs.BoolVar(&noQR, "no-qr", false, "do not draw the QR code")
		fs.StringVar(&scopes, "scopes", "", "comma-separated scopes: observe,approve,checks,admin (default: all four)")
		fs.BoolVar(&asJSON, "json", false, "print JSON")
	})
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	sc, err := parseScopes(scopes)
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	_, cfg, st, svc, code := a.admin(ctx)
	if code != exitOK {
		return code
	}
	defer func() { _ = st.Close() }()
	issued, err := svc.NewPairingCode(ctx, sc)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	url := a.baseURL(ctx, cfg)
	uri := pairURI(url, issued.Code)
	if asJSON {
		a.printJSON(map[string]any{"code": issued.Code, "expires_at": issued.ExpiresAt.UTC().Format(contract.TimeLayout), "scopes": issued.Scopes, "url": url, "uri": uri})
		return exitOK
	}
	fmt.Fprintf(a.out, "Pairing code: %s\n", spaced(issued.Code))
	fmt.Fprintf(a.out, "Valid for %s, single use; creating a new code cancels this one.\n", time.Until(issued.ExpiresAt).Round(time.Second))
	if url != "" {
		fmt.Fprintf(a.out, "Mac address:  %s\n", url)
	}
	if uri != "" {
		if m, err := qr.Encode([]byte(uri)); err == nil && !noQR {
			fmt.Fprintln(a.out)
			fmt.Fprint(a.out, m.ANSI())
			fmt.Fprintln(a.out, "Scan this in the Vector app (Pair → Scan QR), or enter the address and code by hand.")
		}
	} else {
		fmt.Fprintln(a.out, "Enter the code in the Vector app on your phone.")
	}
	return exitOK
}

// pairURI is the pairing bootstrap the app scans: the Mac's https address and the one-time code, nothing else
// (no key, no token). The app validates it with the same rules as the manual form.
func pairURI(baseURL, code string) string {
	if baseURL == "" {
		return ""
	}
	return "vector://pair?u=" + neturl.QueryEscape(baseURL) + "&c=" + code
}

func spaced(code string) string {
	if len(code) == 10 {
		return code[:5] + "-" + code[5:]
	}
	return code
}

func (a *app) cmdRekey(args []string) int {
	fs, ok := a.flags("rekey", args, nil)
	if !ok || fs.NArg() != 1 {
		a.fail("usage: vector rekey <device-id>")
		return exitUsage
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	_, _, st, svc, code := a.admin(ctx)
	if code != exitOK {
		return code
	}
	defer func() { _ = st.Close() }()
	id := fs.Arg(0)
	dev, err := store.Devices.Get(ctx, st.Read(), id)
	if err != nil || !dev.Active() {
		a.fail("no active paired device %q (see `vector status`)", id)
		return exitFail
	}
	issued, err := svc.NewRekeyCode(ctx, id)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	fmt.Fprintf(a.out, "Re-key code for %s: %s\n", dev.Name, spaced(issued.Code))
	fmt.Fprintf(a.out, "Valid for %s, single use. Enter it in the app's approval-key screen.\n", time.Until(issued.ExpiresAt).Round(time.Second))
	return exitOK
}

func (a *app) cmdRevoke(args []string) int {
	var reason string
	fs, ok := a.flags("revoke", args, func(fs *flagSet) {
		fs.StringVar(&reason, "reason", "revoked from the Mac", "recorded in the audit trail")
	})
	if !ok || fs.NArg() != 1 {
		a.fail("usage: vector revoke [--reason TEXT] <device-id>")
		return exitUsage
	}
	if len(reason) > 200 || strings.ContainsAny(reason, "\x00\r\n") {
		a.fail("--reason must be one line of at most 200 characters")
		return exitUsage
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	_, _, st, svc, code := a.admin(ctx)
	if code != exitOK {
		return code
	}
	defer func() { _ = st.Close() }()
	id := fs.Arg(0)
	dev, err := store.Devices.Get(ctx, st.Read(), id)
	if err != nil {
		a.fail("no paired device %q (see `vector status`)", id)
		return exitFail
	}
	if !dev.Active() {
		fmt.Fprintf(a.out, "%s (%s) was already revoked.\n", dev.Name, id)
		return exitOK
	}
	if err := svc.RevokeDevice(ctx, id, reason); err != nil {
		a.fail("%v", err)
		return exitFail
	}
	fmt.Fprintf(a.out, "Revoked %s (%s): its keys, access tokens and push registrations are gone.\n", dev.Name, id)
	return exitOK
}

// ---------------------------------------------------------------- apns import

func (a *app) cmdAPNs(args []string) int {
	if len(args) == 0 || args[0] != "import" {
		a.fail("usage: vector apns import --env production|sandbox [--keep] AuthKey_XXXXXXXXXX.p8")
		return exitUsage
	}
	var envS string
	var keep bool
	fs, ok := a.flags("apns import", args[1:], func(fs *flagSet) {
		fs.StringVar(&envS, "env", "", "production or sandbox")
		fs.BoolVar(&keep, "keep", false, "keep the .p8 file (by default it is deleted after a verified import)")
	})
	if !ok || fs.NArg() != 1 || (envS != "production" && envS != "sandbox") {
		a.fail("usage: vector apns import --env production|sandbox [--keep] AuthKey_XXXXXXXXXX.p8")
		return exitUsage
	}
	env := contract.PushEnvironment(envS)
	file := fs.Arg(0)
	keyID, okName := apns.KeyIDFromFileName(file)
	if !okName {
		a.fail("the file must be named AuthKey_XXXXXXXXXX.p8 as Apple delivers it (the X's are the Key ID)")
		return exitUsage
	}
	st, err := os.Lstat(file)
	if err != nil || !st.Mode().IsRegular() || st.Size() == 0 || st.Size() > 8192 {
		a.fail("%s is not a readable regular .p8 file", file)
		return exitUsage
	}
	if st.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(a.err, "vector: note: %s is readable by other users; it will be deleted after import\n", file)
	}
	p8, err := os.ReadFile(file) //nolint:gosec // the file the user named, validated above
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	p, cfg, db, _, code := a.admin(ctx)
	if code != exitOK {
		return code
	}
	defer func() { _ = db.Close() }()
	w := audit.Writer{Store: db, Now: a.now}
	if cfg.APNs == nil {
		a.fail("config.toml has no [apns] section; add team_id, bundle_id and %s_key_id first (APNs needs a paid Apple Developer account)", env)
		return exitUsage
	}
	id := apns.Identity{TeamID: cfg.APNs.TeamID, ProductionKeyID: cfg.APNs.ProductionKeyID, SandboxKeyID: cfg.APNs.SandboxKeyID}
	sec := a.secrets(p)
	res, err := apns.ImportKey(sec, id, env, keyID, p8)
	for i := range p8 {
		p8[i] = 0
	}
	target := string(env) + "/" + keyID
	if err != nil {
		_ = w.Record(ctx, audit.Entry{Actor: "cli", Action: "apns.key_import", Target: target, Result: "invalid", Detail: map[string]any{"error": redactLine(err.Error())}})
		a.fail("%v", err)
		return exitFail
	}
	_ = w.Record(ctx, audit.Entry{Actor: "cli", Action: "apns.key_import", Target: target, Result: "ok", Detail: map[string]any{"key_id": res.KeyID, "team_id": res.TeamID, "fingerprint": res.Fingerprint, "replaced": res.Replaced}})
	verb := "Imported"
	if res.Replaced {
		verb = "Replaced"
	}
	fmt.Fprintf(a.out, "%s the %s APNs key %s (team %s, fingerprint %s) in the Keychain.\n", verb, env, res.KeyID, res.TeamID, res.Fingerprint)
	if keep {
		fmt.Fprintf(a.out, "Kept %s; delete it yourself when you no longer need it.\n", file)
	} else if err := os.Remove(file); err != nil {
		fmt.Fprintf(a.out, "Could not delete %s (%v); delete it yourself.\n", file, err)
	} else {
		fmt.Fprintf(a.out, "Deleted %s.\n", file)
	}
	if a.signalDaemon(p, syscall.SIGHUP) == nil {
		fmt.Fprintln(a.out, "The running daemon was told to pick up the key.")
	}
	return exitOK
}

// ---------------------------------------------------------------- audit

func (a *app) cmdAudit(args []string) int {
	if len(args) == 0 {
		a.fail("usage: vector audit export [--since 30d] [--out FILE] | vector audit verify [FILE|-]")
		return exitUsage
	}
	switch args[0] {
	case "export":
		return a.auditExport(args[1:])
	case "verify":
		return a.auditVerify(args[1:])
	}
	a.fail("unknown audit command %q (export, verify)", args[0])
	return exitUsage
}

func (a *app) auditExport(args []string) int {
	var since, outPath string
	fs, ok := a.flags("audit export", args, func(fs *flagSet) {
		fs.StringVar(&since, "since", "", "only rows from this far back: 30d, 12h, 90m, or an RFC 3339 time (default: everything)")
		fs.StringVar(&outPath, "out", "", "write to this file (default: standard output); an existing file is never overwritten")
	})
	if !ok || fs.NArg() != 0 {
		return exitUsage
	}
	now := a.now()
	t, err := audit.ParseSince(since, now)
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	st, err := a.openRO(p)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	defer func() { _ = st.Close() }()
	ctx, cancel := ctxTimeout(10 * time.Minute)
	defer cancel()
	if outPath == "" {
		if _, err := audit.Export(ctx, st.Read(), t, now, a.out); err != nil {
			a.fail("export failed: %v", err)
			return exitFail
		}
		return exitOK
	}
	// write beside the target and link it into place: a failed export never leaves a half file under the final name
	dir := filepath.Dir(outPath)
	tmp, err := os.CreateTemp(dir, ".vector-audit-*")
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_ = tmp.Chmod(0o600)
	bw := bufio.NewWriter(tmp)
	n, err := audit.Export(ctx, st.Read(), t, now, bw)
	if err == nil {
		err = bw.Flush()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		a.fail("export failed: %v", err)
		return exitFail
	}
	if err := os.Link(tmp.Name(), outPath); err != nil {
		a.fail("cannot create %s (does it already exist?): %v", outPath, err)
		return exitFail
	}
	fmt.Fprintf(a.err, "Wrote %d audit rows to %s\n", n, outPath)
	return exitOK
}

func (a *app) auditVerify(args []string) int {
	fs, ok := a.flags("audit verify", args, nil)
	if !ok || fs.NArg() > 1 {
		return exitUsage
	}
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	st, err := a.openRO(p)
	if err != nil {
		a.fail("%v", err)
		return exitFail
	}
	defer func() { _ = st.Close() }()
	ctx, cancel := ctxTimeout(10 * time.Minute)
	defer cancel()
	var rep audit.Report
	what := "stored audit trail"
	if fs.NArg() == 1 {
		var r io.Reader
		what = fs.Arg(0)
		if what == "-" {
			r = a.in
			what = "standard input"
		} else {
			f, err := os.Open(what) //nolint:gosec // the file the user named
			if err != nil {
				a.fail("%v", err)
				return exitFail
			}
			defer func() { _ = f.Close() }()
			r = f
		}
		rep, err = audit.VerifyExport(ctx, r, audit.StoreKeys{Q: st.Read()})
	} else {
		rep, err = audit.VerifyStore(ctx, st.Read())
	}
	if err != nil {
		if errors.Is(err, audit.ErrMalformed) {
			a.fail("%s is NOT a valid Vector audit export: %v", what, err)
			return exitVerifyBad
		}
		a.fail("verification could not complete: %v", err)
		return exitFail
	}
	fmt.Fprintf(a.out, "%s: %d rows, %d signed, %d signatures verified, %d rejected attempts recorded\n", what, rep.Rows, rep.Signed, rep.Verified, rep.RejectedAttempts)
	if rep.OK() {
		fmt.Fprintln(a.out, "OK: nothing was modified, removed, added or reordered, and every signature verifies.")
		return exitOK
	}
	for i, f := range rep.Failures {
		if i == 50 {
			fmt.Fprintf(a.out, "  ... and %d more\n", len(rep.Failures)-i)
			break
		}
		where := f.ID
		if f.Line > 0 {
			where = fmt.Sprintf("line %d", f.Line)
			if f.ID != "" {
				where += " (" + f.ID + ")"
			}
		}
		fmt.Fprintf(a.out, "  FAIL %s: %s\n", where, f.Reason)
	}
	fmt.Fprintf(a.out, "NOT OK: %d problem(s) found.\n", len(rep.Failures))
	return exitVerifyBad
}

// ---------------------------------------------------------------- checks reload

func (a *app) cmdChecks(args []string) int {
	if len(args) != 1 || args[0] != "reload" {
		a.fail("usage: vector checks reload")
		return exitUsage
	}
	p, err := a.paths()
	if err != nil {
		a.fail("%v", err)
		return exitUsage
	}
	// 1. validate here first: a bad file never reaches the daemon
	cfg, code := a.loadConfig(p)
	if code != exitOK {
		a.fail("nothing was sent to the daemon; it keeps its current configuration")
		return code
	}
	defs, err := checks.Load(cfg.CheckProjects())
	if err != nil {
		a.fail("the configured checks are invalid; the daemon keeps its current configuration: %v", err)
		return exitUsage
	}
	// 2. the daemon applies it atomically; its audit row is the confirmation
	st, err := a.openRO(p)
	if err != nil {
		a.fail("%v", err)
		return exitNoDaemon
	}
	defer func() { _ = st.Close() }()
	ctx, cancel := ctxTimeout(30 * time.Second)
	defer cancel()
	lastAt := func() int64 {
		var at *int64
		_ = st.Read().QueryRowContext(ctx, `SELECT max(at) FROM audit_log WHERE action='config.reload'`).Scan(&at)
		if at == nil {
			return 0
		}
		return *at
	}
	prev := lastAt()
	if err := a.signalDaemon(p, syscall.SIGHUP); err != nil {
		a.fail("%v; the configuration is valid and applies at the next start", err)
		return exitNoDaemon
	}
	for ctx.Err() == nil {
		var result, detail string
		var at int64
		err := st.Read().QueryRowContext(ctx, `SELECT at, result, detail FROM audit_log WHERE action='config.reload' AND at>? ORDER BY at DESC LIMIT 1`, prev).Scan(&at, &result, &detail)
		if err == nil {
			if result == "ok" {
				fmt.Fprintf(a.out, "Reloaded: %d check(s) across %d project(s).\n", len(defs), len(cfg.Projects))
				return exitOK
			}
			a.fail("the daemon rejected the new configuration and kept the previous one: %s", redactLine(detail))
			return exitFail
		}
		time.Sleep(100 * time.Millisecond)
	}
	a.fail("no confirmation from the daemon; check `vector status`")
	return exitFail
}
