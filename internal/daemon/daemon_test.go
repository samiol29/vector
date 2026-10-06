package daemon_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/daemon"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/runlock"
	"github.com/samiol29/vector/internal/store"
)

func (r *rig) waitAway(p *phone) {
	r.t.Helper()
	r.waitFor("presence to read away", func() bool {
		code, b := p.get("/health")
		var h contract.Health
		return code == 200 && json.Unmarshal(b, &h) == nil && h.Mac.Presence == contract.PresenceStateAway
	})
}

func TestStartIsReadyAndHealthReportsEverySubsystem(t *testing.T) {
	r := newRig(t, nil)
	if d, err := r.build(); err != nil {
		t.Fatal(err)
	} else {
		if d.Ready() || d.Addr() != "" {
			t.Fatal("a constructed daemon is not serving")
		}
		_ = d.Shutdown(bg)
	}
	d := r.start()
	if !d.Ready() || d.Addr() == "" {
		t.Fatal("not ready")
	}
	if code, _ := r.call("", "GET", "/health", nil, nil); code != 401 {
		t.Fatalf("health needs a bearer: %d", code)
	}
	p := r.pair()
	code, b := p.get("/health")
	var h contract.Health
	if code != 200 || json.Unmarshal(b, &h) != nil {
		t.Fatalf("%d %s", code, b)
	}
	for _, c := range []string{"store", "presence", "hooks", "ipc", "api", "sse", "sessions", "git", "gh", "checks", "notifications", "apns", "live_activity", "config", "audit", "devices", "retention", "permissions", "tailscale"} {
		if _, ok := h.Components[c]; !ok {
			t.Errorf("health lacks %s", c)
		}
	}
	if h.Components["apns"].State != contract.ComponentStateUnsupported || h.Components["live_activity"].State != contract.ComponentStateUnsupported {
		t.Fatalf("the free team: APNs and remote Live Activity are unsupported, not broken: %+v", h.Components)
	}
	if h.Components["store"].State != contract.ComponentStateHealthy || h.Components["ipc"].State != contract.ComponentStateHealthy || h.Daemon.Version != "test" || h.Push.APNS.Production != contract.APNsStateNotConfigured {
		t.Fatalf("%+v", h)
	}
	for _, c := range []string{"hooks", "tailscale"} { // not installed / not probed yet: phase 14 owns both
		if h.Components[c].State == contract.ComponentStateHealthy {
			t.Errorf("%s cannot be healthy before the installer exists", c)
		}
	}
	if strings.Contains(string(b), p.token) || strings.Contains(string(b), "PushKey") {
		t.Fatal("health leaks a credential")
	}
	if r.count(`SELECT count(*) FROM daemon_runs WHERE clean_shutdown_at IS NULL`) != 1 {
		t.Fatal("this run is recorded as started and not yet shut down")
	}
}

func TestStartTwiceAndSecondDaemonOnTheSameHome(t *testing.T) {
	r := newRig(t, nil)
	d := r.start()
	if err := d.Start(bg); err == nil {
		t.Fatal("double start")
	}
	d2, err := r.build()
	if err == nil {
		err = d2.Start(bg)
		_ = d2.Shutdown(bg)
	}
	if err == nil {
		t.Fatal("two daemons on one home must not both run")
	}
	if !d.Ready() {
		t.Fatal("a refused second daemon must not disturb the first")
	}
	if code, _ := r.call("", "GET", "/snapshot", nil, nil); code != 401 {
		t.Fatal("first daemon stopped answering")
	}
}

func TestInvalidConfigurationNeverStarts(t *testing.T) {
	for name, content := range map[string]string{
		"missing owner": "",
		"not loopback":  fmt.Sprintf("owner_login = %q\nlisten = \"0.0.0.0:7317\"", owner),
		"unknown key":   fmt.Sprintf("owner_login = %q\nbackdoor = true", owner),
		"shell check":   fmt.Sprintf("owner_login = %q\n[[project]]\npath = \"/tmp\"\nname = \"x\"\n[[project.check]]\nname = \"t\"\nargv = [\"sh\", \"-c\", \"id\"]\ntimeout_s = 5", owner),
		"malformed":     "owner_login = ",
	} {
		r := newRig(t, func(*rig) string { return content })
		if d, err := r.build(); err == nil {
			_ = d.Shutdown(bg)
			t.Errorf("%s: started", name)
		}
	}
	r := newRig(t, nil)
	_ = os.Remove(r.cfg)
	if _, err := r.build(); err == nil {
		t.Fatal("a missing config file")
	}
}

// §6.4 / §15 ordering: nothing is served before startup finished, and shutdown stops accepting work first.
func TestShutdownOrderAndCleanMark(t *testing.T) {
	r := newRig(t, nil)
	d := r.start()
	p := r.pair()
	s := p.stream("")
	addr, sock := d.Addr(), d.Paths().Socket
	if err := d.Shutdown(bg); err != nil {
		t.Fatal(err)
	}
	if d.Ready() {
		t.Fatal("ready after shutdown")
	}
	select { // the SSE client was disconnected before the HTTP server went away
	case <-s.done:
	case <-time.After(10 * time.Second):
		t.Fatal("the stream was not closed")
	}
	if _, err := net.DialTimeout("tcp", addr, time.Second); err == nil {
		t.Fatal("the API still listens")
	}
	if _, err := os.Stat(sock); err == nil {
		t.Fatal("the hook socket was left behind")
	}
	if err := d.Shutdown(bg); err != nil {
		t.Fatalf("shutdown twice must be harmless: %v", err)
	}
	st, err := store.Open(bg, store.Options{Path: d.Paths().DB})
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	var clean, stopping int
	_ = st.Read().QueryRowContext(bg, `SELECT count(*) FROM daemon_runs WHERE clean_shutdown_at IS NOT NULL`).Scan(&clean)
	_ = st.Read().QueryRowContext(bg, `SELECT count(*) FROM events WHERE type='daemon.stopping'`).Scan(&stopping)
	if clean != 1 || stopping != 1 {
		t.Fatalf("clean=%d stopping=%d", clean, stopping)
	}
}

func TestAPNsUnconfiguredIsNormalAndConfiguredWithoutKeyIsNotFatal(t *testing.T) {
	r := newRig(t, func(r *rig) string {
		return fmt.Sprintf("owner_login = %q\n[apns]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.vector\"\nsandbox_key_id = \"KEY7654321\"\n", owner)
	})
	r.start()
	p := r.pair()
	_, b := p.get("/health")
	var h contract.Health
	_ = json.Unmarshal(b, &h)
	if h.Components["apns"].State != contract.ComponentStateDegraded || !strings.Contains(*h.Components["apns"].Detail, "no provider key") {
		t.Fatalf("%+v", h.Components["apns"])
	}
	if h.Components["store"].State != contract.ComponentStateHealthy || h.Components["ipc"].State != contract.ComponentStateHealthy {
		t.Fatal("a missing APNs key must not take anything else down")
	}
	if code, _ := p.get("/snapshot"); code != 200 {
		t.Fatal("the daemon still serves")
	}
}

// ---------------------------------------------------------------- the permission path, end to end

func TestPermissionPathEndToEnd(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	p := r.pair()
	r.waitAway(p)
	stream := p.stream("") // an open authenticated stream is the `foreground` alert route
	if code, _ := r.call(p.token, "PUT", "/push/capabilities", contract.Capabilities{NotificationsAuthorized: true, ForegroundStream: true}, nil); code != 200 {
		t.Fatal(code)
	}

	fx := fixture(t, "PermissionRequest.Bash.json")
	hookOut := r.shim("PermissionRequest", fx)

	req := stream.next("permission.requested")
	var rd contract.DataPermissionRequested
	_ = json.Unmarshal(req.Data, &rd)
	if rd.Tool != "Bash" || rd.HoldSeconds != 60 {
		t.Fatalf("%+v", rd)
	}
	code, b := p.get("/permissions/" + rd.RequestID)
	var detail contract.PermissionDetail
	if code != 200 || json.Unmarshal(b, &detail) != nil || detail.Challenge == nil || detail.Permission.State != contract.PermissionStatePending {
		t.Fatalf("%d %s", code, b)
	}
	if got := len(detail.Permission.Offered); got != 4 { // Bash with an addRules suggestion in the fixture
		t.Fatalf("offered %v", detail.Permission.Offered)
	}
	if detail.Permission.ProjectName == nil || *detail.Permission.ProjectName != "MIL" {
		t.Fatalf("the session must be associated with the configured project: %+v", detail.Permission.ProjectName)
	}
	r.waitFor("the permission_needed notification record", func() bool { return r.count(`SELECT count(*) FROM notifications WHERE kind='permission_needed'`) == 1 })

	// an Allow signed with the device key is refused; the request stays pending
	if code, _ := p.decide(detail, contract.DecisionKindAllowOnce, contract.KeyPurposeDevice); code != 422 {
		t.Fatalf("allow with the device key: %d", code)
	}
	select {
	case out := <-hookOut:
		t.Fatalf("the hook was answered by a rejected decision: %q", out)
	default:
	}
	_, b = p.get("/permissions/" + rd.RequestID)
	_ = json.Unmarshal(b, &detail) // a fresh challenge: the rejected one was single use only for the attempt that consumed it
	if code, b := p.decide(detail, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	select {
	case out := <-hookOut:
		var o struct {
			H struct {
				Name string                    `json:"hookEventName"`
				D    struct{ Behavior string } `json:"decision"`
			} `json:"hookSpecificOutput"`
		}
		if json.Unmarshal([]byte(out), &o) != nil || o.H.Name != "PermissionRequest" || o.H.D.Behavior != "allow" {
			t.Fatalf("hook output %q", out)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the shim never received the decision")
	}
	// the same decision a second time: the request is resolved
	if code, _ := p.decide(detail, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval); code == 200 {
		// an exact replay (same idempotency key) is allowed to return the original; a new statement must not
		t.Log("replay returned the original result")
	}

	del := stream.next("permission.delivered")
	if req.Seq >= del.Seq {
		t.Fatalf("events out of order: %d then %d", req.Seq, del.Seq)
	}
	if r.count(`SELECT count(*) FROM permission_decisions`) != 1 {
		t.Fatal("exactly one durable decision")
	}
	if r.count(`SELECT count(*) FROM audit_log WHERE action='permission.decision' AND result='ok'`) != 1 || r.count(`SELECT count(*) FROM audit_log WHERE action='permission.decision' AND result<>'ok'`) < 1 {
		t.Fatal("accepted and rejected decisions must both be audited")
	}
	if r.count(`SELECT count(*) FROM sessions WHERE status='awaiting_permission'`) != 0 {
		t.Fatal("the session is still awaiting")
	}
}

func TestOwnerAtTheDeskIsNeverHeld(t *testing.T) {
	r := newRig(t, nil)
	r.pres.idle = time.Second // at the desk
	r.start()
	p := r.pair()
	p.stream("")
	start := time.Now()
	out := r.shimSync("PermissionRequest", fixture(t, "PermissionRequest.Bash.json"))
	if out != "" || time.Since(start) > 5*time.Second {
		t.Fatalf("%q after %v", out, time.Since(start))
	}
	if r.count(`SELECT count(*) FROM permission_requests WHERE state='released' AND release_reason='presence'`) != 1 {
		t.Fatal("recorded as released: presence")
	}
}

// ---------------------------------------------------------------- git and checks through the daemon

func writeScript(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestGitAndChecksEndToEnd(t *testing.T) {
	scripts := realDir(t)
	okS := writeScript(t, scripts, "ok", "echo fine")
	badS := writeScript(t, scripts, "bad", "echo broken; exit 3")
	r := newRig(t, func(r *rig) string {
		return fmt.Sprintf("owner_login = %q\n[[project]]\npath = %q\nname = \"MIL\"\n[[project.check]]\nname = \"good\"\nkind = \"test\"\nargv = [%q]\ntimeout_s = 30\n[[project.check]]\nname = \"bad\"\nkind = \"lint\"\nargv = [%q]\ntimeout_s = 30\n", owner, r.proj, okS, badS)
	})
	r.start()
	p := r.pair()
	stream := p.stream("")

	// a session in the repository: the project and repository associate, and the git collector runs
	_ = os.WriteFile(filepath.Join(r.proj, "dirty.txt"), []byte("x"), 0o644)
	r.shimSync("SessionStart", fixture(t, "SessionStart.startup.json"))
	g := stream.next("git.changed")
	var gd contract.DataGitChanged
	_ = json.Unmarshal(g.Data, &gd)
	if gd.Untracked != 1 || gd.Branch == nil || *gd.Branch != "main" {
		t.Fatalf("%+v", gd)
	}
	code, b := p.get("/projects")
	var pl contract.ProjectList
	_ = json.Unmarshal(b, &pl)
	if code != 200 || len(pl.Projects) != 1 || pl.Projects[0].Name != "MIL" || pl.Projects[0].Git == nil || pl.Projects[0].Git.Untracked != 1 {
		t.Fatalf("%d %s", code, b)
	}

	run := func(id string) contract.CheckRun {
		code, b := p.r.call(p.token, "POST", "/checks/"+strings.ReplaceAll(id, "/", "%2F")+"/run", map[string]any{}, map[string]string{"Idempotency-Key": "run-" + id})
		var rr contract.RunCheckResponse
		if code != 200 || json.Unmarshal(b, &rr) != nil {
			t.Fatalf("run %s: %d %s", id, code, b)
		}
		return rr.Run
	}
	good := run("MIL/good")
	fin := stream.next("check.finished")
	var fd contract.DataCheck
	_ = json.Unmarshal(fin.Data, &fd)
	if fd.State != contract.CheckStatePassed || good.State == "" {
		t.Fatalf("%+v", fd)
	}
	bad := run("MIL/bad")
	fin = stream.next("check.finished")
	_ = json.Unmarshal(fin.Data, &fd)
	if fd.State != contract.CheckStateFailed || fin.Severity != contract.SeverityWarning {
		t.Fatalf("%+v %v", fd, fin.Severity)
	}
	r.waitFor("the failure notification", func() bool { return r.count(`SELECT count(*) FROM notifications WHERE kind='check_failed'`) == 1 })
	if r.count(`SELECT count(*) FROM notifications WHERE kind='check_failed'`) != 1 {
		t.Fatal("exactly one notification for the failed run, none for the passing one")
	}
	_, b = p.get("/checks/" + strings.ReplaceAll("MIL/bad", "/", "%2F") + "/runs")
	var runs contract.CheckRunList
	_ = json.Unmarshal(b, &runs)
	if len(runs.Runs) != 1 || runs.Runs[0].ID != bad.ID || runs.Runs[0].OutputTail == nil || !strings.Contains(*runs.Runs[0].OutputTail, "broken") || runs.Runs[0].HeadOid == nil {
		t.Fatalf("%s", b)
	}
	// the phone cannot run what is not configured
	for _, id := range []string{"MIL/nope", "MIL/good; id", "/bin/sh", "../x"} {
		if code, _ := p.r.call(p.token, "POST", "/checks/"+strings.ReplaceAll(strings.ReplaceAll(id, "/", "%2F"), " ", "%20")+"/run", map[string]any{}, map[string]string{"Idempotency-Key": "k"}); code != 404 {
			t.Errorf("%q: %d", id, code)
		}
	}
}

// ---------------------------------------------------------------- reload

func TestReloadIsAtomicAuditedAndVisible(t *testing.T) {
	scripts := realDir(t)
	okS := writeScript(t, scripts, "ok", "echo fine")
	cfgWith := func(r *rig, extra string) string {
		return fmt.Sprintf("owner_login = %q\n[[project]]\npath = %q\nname = \"MIL\"\n[[project.check]]\nname = \"good\"\nargv = [%q]\ntimeout_s = 30\n%s", owner, r.proj, okS, extra)
	}
	r := newRig(t, func(r *rig) string { return cfgWith(r, "") })
	d := r.start()
	p := r.pair()
	before := d.Config()

	// a bad reload changes nothing, is audited, and shows in health
	r.writeConfig(cfgWith(r, "[[project.check]]\nname = \"evil\"\nargv = [\"bash\", \"-c\", \"id\"]\ntimeout_s = 5\n"))
	if err := d.Reload(bg); err == nil {
		t.Fatal("accepted")
	}
	if d.Config() != before {
		t.Fatal("the active configuration changed")
	}
	if code, _ := p.r.call(p.token, "POST", "/checks/MIL%2Fevil/run", map[string]any{}, map[string]string{"Idempotency-Key": "k"}); code != 404 {
		t.Fatalf("the rejected check is runnable: %d", code)
	}
	if r.count(`SELECT count(*) FROM audit_log WHERE action='config.reload' AND result='error'`) != 1 {
		t.Fatal("a failed reload must be audited")
	}
	_, b := p.get("/health")
	var h contract.Health
	_ = json.Unmarshal(b, &h)
	if h.Components["config"].State != contract.ComponentStateDegraded || !strings.Contains(*h.Components["config"].Detail, "previous configuration is still active") {
		t.Fatalf("%+v", h.Components["config"])
	}

	// a good reload: new owner, new hold policy, a new check
	r.writeConfig(cfgWith(r, "[approval]\nhold_seconds = 90\n") + "")
	newOwner := strings.Replace(cfgWith(r, "[approval]\nhold_seconds = 90\n"), owner, "someone@else.example", 1)
	r.writeConfig(newOwner)
	if err := d.Reload(bg); err != nil {
		t.Fatal(err)
	}
	if d.Config().Approval.HoldSeconds != 90 || d.Config().OwnerLogin != "someone@else.example" {
		t.Fatal("not applied")
	}
	if code, _ := r.call(p.token, "GET", "/health", nil, nil); code != 403 {
		t.Fatalf("the new owner applies at once: the old identity is now refused (%d)", code)
	}
	if r.count(`SELECT count(*) FROM audit_log WHERE action='config.reload' AND result='ok'`) != 1 {
		t.Fatal("a good reload is audited too")
	}
}

// ---------------------------------------------------------------- restart and recovery

func TestRestartRecovery(t *testing.T) {
	scripts := realDir(t)
	okS := writeScript(t, scripts, "ok", "echo fine")
	r := newRig(t, func(r *rig) string {
		return fmt.Sprintf("owner_login = %q\n[[project]]\npath = %q\nname = \"MIL\"\n[[project.check]]\nname = \"good\"\nargv = [%q]\ntimeout_s = 30\n", owner, r.proj, okS)
	})
	d1 := r.start()
	p := r.pair()
	s1 := p.stream("")
	r.shimSync("SessionStart", fixture(t, "SessionStart.startup.json"))
	last := s1.next("session.started").Seq
	// phone settings survive
	if code, _ := r.call(p.token, "PUT", "/settings/notifications", contract.NotificationSettings{TurnCompletedMinSeconds: 45, Kinds: map[string]bool{}}, nil); code != 200 {
		t.Fatal(code)
	}
	auditBefore := r.count(`SELECT count(*) FROM audit_log`)

	// simulate a crash: shut down, then forget that it was clean, and leave work half done in the database
	if err := d1.Shutdown(bg); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(bg, store.Options{Path: d1.Paths().DB})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := store.Sessions.ByClaudeID(bg, st.Read(), "00000000-0000-4000-8000-0000000000aa")
	now := time.Now().UnixMilli()
	chk := "MIL/good"
	proj := *sess.ProjectID
	if err := st.WriteNow(bg, func(ctx context.Context, tx *sql2) error {
		if _, err := tx.ExecContext(ctx, `UPDATE daemon_runs SET clean_shutdown_at=NULL`); err != nil {
			return err
		}
		if err := store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: "PENDING1", SessionID: sess.ID, ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStatePending,
			HoldSeconds: 60, RequestedAt: now, ExpiresAt: now + 60000}); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE sessions SET status='awaiting_permission' WHERE id=?`, sess.ID); err != nil {
			return err
		}
		return store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: "RUNNING1", CheckID: &chk, ProjectID: proj, Trigger: contract.CheckTriggerPhone, State: contract.CheckStateRunning, StartedAt: &now})
	}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	d2 := r.start()
	if r.count(`SELECT count(*) FROM events WHERE type='daemon.crash_recovered'`) != 1 {
		t.Fatal("the crash must be recognised")
	}
	var reason, state string
	_ = d2.Store().Read().QueryRowContext(bg, `SELECT state, release_reason FROM permission_requests WHERE id='PENDING1'`).Scan(&state, &reason)
	if state != "released" || reason != "daemon_restart" {
		t.Fatalf("pending request after a restart: %s/%s", state, reason)
	}
	var cs string
	_ = d2.Store().Read().QueryRowContext(bg, `SELECT state FROM check_runs WHERE id='RUNNING1'`).Scan(&cs)
	if cs != "cancelled" {
		t.Fatalf("a check the dead daemon was running: %s", cs)
	}
	if r.count(`SELECT count(*) FROM sessions WHERE status='awaiting_permission'`) != 0 {
		t.Fatal("the session still waits on a released request")
	}
	if r.count(`SELECT count(*) FROM audit_log`) < auditBefore {
		t.Fatal("audit continuity: nothing may disappear")
	}
	if got := d2.Config(); got == nil {
		t.Fatal("config")
	}
	// the phone's token still works after a restart (tokens live in the database) and its settings overlay survived
	p.login() // tokens survive too, but be independent of expiry
	_, b := p.get("/settings")
	var sv contract.SettingsView
	_ = json.Unmarshal(b, &sv)
	if sv.Notifications.TurnCompletedMinSeconds != 45 {
		t.Fatalf("%+v", sv.Notifications)
	}
	// SSE resume across the restart: nothing missed, ordered, no reset
	s2 := p.stream(fmt.Sprint(last))
	started := s2.next("daemon.started")
	if started.Seq <= last {
		t.Fatalf("%d <= %d", started.Seq, last)
	}
	select {
	case rs := <-s2.resets:
		t.Fatalf("unexpected reset %+v", rs)
	default:
	}
	// a cursor from a database that never existed is a reset
	s3 := p.stream("99999999")
	select {
	case rs := <-s3.resets:
		if rs.LastSeq < started.Seq {
			t.Fatal("reset last_seq")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("expected a reset")
	}
	// and the daemon works: the check runs again
	if code, _ := r.call(p.token, "POST", "/checks/MIL%2Fgood/run", map[string]any{}, map[string]string{"Idempotency-Key": "after-restart"}); code != 200 {
		t.Fatal(code)
	}
	s2.next("check.finished")
}

// shutdown with a running check kills it; with a held request releases it
func TestShutdownKillsChecksAndReleasesHeldRequests(t *testing.T) {
	scripts := realDir(t)
	pidf := filepath.Join(scripts, "pid")
	longS := writeScript(t, scripts, "long", "echo $$ > "+pidf+"\nsleep 300 &\nwait")
	r := newRig(t, func(r *rig) string {
		return fmt.Sprintf("owner_login = %q\n[[project]]\npath = %q\nname = \"MIL\"\n[[project.check]]\nname = \"long\"\nargv = [%q]\ntimeout_s = 600\n", owner, r.proj, longS)
	})
	d := r.start()
	p := r.pair()
	r.waitAway(p)
	p.stream("")
	r.call(p.token, "PUT", "/push/capabilities", contract.Capabilities{NotificationsAuthorized: true}, nil)
	if code, _ := r.call(p.token, "POST", "/checks/MIL%2Flong/run", map[string]any{}, map[string]string{"Idempotency-Key": "k"}); code != 200 {
		t.Fatal(code)
	}
	var pid int
	r.waitFor("the check to start", func() bool {
		b, err := os.ReadFile(pidf)
		if err != nil {
			return false
		}
		_, err = fmt.Sscan(strings.TrimSpace(string(b)), &pid)
		return err == nil
	})
	hook := r.shim("PermissionRequest", fixture(t, "PermissionRequest.Bash.json"))
	r.waitFor("the request to be held", func() bool { return r.count(`SELECT count(*) FROM permission_requests WHERE state='pending'`) == 1 })
	if err := d.Shutdown(bg); err != nil {
		t.Fatal(err)
	}
	select {
	case out := <-hook:
		if out != "" {
			t.Fatalf("shutdown must never turn into an approval: %q", out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the shim was left waiting")
	}
	r.waitFor("the check's process to die", func() bool { return !alive(pid) })
	st, _ := store.Open(bg, store.Options{Path: d.Paths().DB})
	defer st.Close()
	var ps, cs string
	_ = st.Read().QueryRowContext(bg, `SELECT state||'/'||COALESCE(release_reason,'') FROM permission_requests`).Scan(&ps)
	_ = st.Read().QueryRowContext(bg, `SELECT state FROM check_runs`).Scan(&cs)
	if ps != "released/daemon_restart" || cs != "cancelled" {
		t.Fatalf("%s %s", ps, cs)
	}
}

func TestHookSocketRefusesForeignFramesAndStaysUp(t *testing.T) {
	r := newRig(t, nil)
	d := r.start()
	c, err := net.Dial("unix", d.Paths().Socket)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("{\"v\":99,\"type\":\"hook\"}\nnot json\n"))
	_ = c.Close()
	big := make([]byte, ipc.MaxFrameBytes+10)
	if c, err := net.Dial("unix", d.Paths().Socket); err == nil {
		_, _ = c.Write(append(big, '\n'))
		_ = c.Close()
	}
	if out := r.shimSync("SessionStart", fixture(t, "SessionStart.startup.json")); out != "" {
		t.Fatal(out)
	}
	r.waitFor("the session", func() bool { return r.count(`SELECT count(*) FROM sessions`) == 1 })
}

func TestDaemonNeverListensPubliclyOrExposesExecution(t *testing.T) {
	r := newRig(t, nil)
	d := r.start()
	host, _, _ := net.SplitHostPort(d.Addr())
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		t.Fatalf("listening on %s", d.Addr())
	}
	p := r.pair()
	for _, path := range []string{"/exec", "/run", "/run-command", "/run-check", "/shell", "/git", "/gh", "/config", "/reload", "/prompt"} {
		for _, m := range []string{"GET", "POST", "PUT"} {
			if code, _ := r.call(p.token, m, path, map[string]any{"command": "id"}, nil); code != 404 {
				t.Errorf("%s %s answered %d", m, path, code)
			}
		}
	}
}

var _ = errors.New

// ---------------------------------------------------------------- phase 14: one daemon per data directory, secrets, keys

func TestSecondDaemonIsRefusedBeforeItTouchesAnything(t *testing.T) {
	r := newRig(t, nil)
	d := r.start()
	before, _ := os.ReadFile(filepath.Join(r.home, "vector.lock"))
	_, err := r.build()
	if !errors.Is(err, runlock.ErrHeld) {
		t.Fatalf("second New = %v, want runlock.ErrHeld", err)
	}
	if after, _ := os.ReadFile(filepath.Join(r.home, "vector.lock")); string(after) != string(before) {
		t.Fatal("the refused daemon rewrote the lock file")
	}
	if !d.Ready() {
		t.Fatal("the first daemon was disturbed")
	}
	// after a clean stop the directory is free again, and a crash (no Shutdown) never leaves a stale lock
	if err := d.Shutdown(bg); err != nil {
		t.Fatal(err)
	}
	d2, err := r.build()
	if err != nil {
		t.Fatalf("restart after a clean stop: %v", err)
	}
	_ = d2.Shutdown(bg)
	if runlock.Read(r.home).Running {
		t.Fatal("lock still held after shutdown")
	}
}

func TestDaemonRequiresASecretStore(t *testing.T) {
	r := newRig(t, nil)
	r.secrets = nil
	if _, err := daemon.New(daemon.Options{Env: r.env(), Version: "test"}); err == nil || !strings.Contains(err.Error(), "secret store") {
		t.Fatalf("%v", err)
	}
	if runlock.Read(r.home).Running {
		t.Fatal("a daemon that failed to build holds the lock")
	}
}

func TestImportedAPNsKeyIsUsedAndRefreshedOnSIGHUPReload(t *testing.T) {
	r := newRig(t, func(r *rig) string {
		return fmt.Sprintf("owner_login = %q\n[apns]\nteam_id = \"ABCDE12345\"\nbundle_id = \"dev.example.vector\"\nsandbox_key_id = \"KEY7654321\"\n", owner)
	})
	r.start()
	p := r.pair()
	apnsState := func() contract.ComponentState {
		_, b := p.get("/health")
		var h contract.Health
		_ = json.Unmarshal(b, &h)
		return h.Components["apns"].State
	}
	if s := apnsState(); s != contract.ComponentStateDegraded {
		t.Fatalf("before the import: %s", s)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	if err := r.secrets.Put("apns/sandbox/KEY7654321", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})); err != nil {
		t.Fatal(err)
	}
	if err := r.d.Reload(bg); err != nil { // what `vector apns import` triggers with SIGHUP
		t.Fatal(err)
	}
	if s := apnsState(); s != contract.ComponentStateHealthy {
		t.Fatalf("after the import and a reload the key must be in use: %s", s)
	}
	_, b := p.get("/health")
	var h contract.Health
	_ = json.Unmarshal(b, &h)
	if h.Push.APNS.Sandbox != contract.APNsStateOk || h.Push.APNS.Production != contract.APNsStateNotConfigured {
		t.Fatalf("%+v", h.Push.APNS)
	}
}

func TestTailscaleProblemsNeverBreakTheLocalDaemon(t *testing.T) {
	for name, ts := range map[string]health.Tailscale{
		"disconnected": {Serve: contract.ServeStateNotConfigured, State: contract.ComponentStateDegraded, Detail: "Tailscale is not connected (Stopped)"},
		"unavailable":  {Serve: contract.ServeStateError, State: contract.ComponentStateUnavailable, Detail: "tailscale is not installed"},
	} {
		r := newRig(t, nil)
		r.tailscale = func(context.Context) health.Tailscale { return ts }
		r.start()
		p := r.pair()
		_, b := p.get("/health")
		var h contract.Health
		_ = json.Unmarshal(b, &h)
		if got := h.Components["tailscale"]; got.State != ts.State || got.Detail == nil || *got.Detail != ts.Detail {
			t.Errorf("%s: %+v", name, got)
		}
		for _, c := range []string{"store", "ipc", "api", "git", "permissions"} {
			if h.Components[c].State == contract.ComponentStateUnavailable {
				t.Errorf("%s: %s went down with Tailscale", name, c)
			}
		}
		if code, _ := p.get("/snapshot"); code != 200 {
			t.Errorf("%s: the API stopped serving", name)
		}
		r.d.Shutdown(bg) //nolint:errcheck // cleanup runs again
	}
}
