package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

func TestPermissionDecisionsStoreSignedStatementsVerbatim(t *testing.T) {
	s := openTest(t)
	seedSession(t, s, "S1", "c1", contract.SessionStatusAwaitingPermission, t0)
	seedDevice(t, s, "D1")
	statement := []byte(`{"v":1,"typ":"vector.decision","device_id":"D1","key":"approval","request_id":"P1","kind":"allow_once","input_hash":"sha256:abc","note_sha256":null,"challenge":"q8Zr","issued_at":1759650000}`)
	sig := []byte{0x30, 0x45, 0x02, 0x20, 0x01}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for _, id := range []string{"P1", "P2"} {
			if err := store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: "S1", ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStateDelivered, HoldSeconds: 60, RequestedAt: t0, ExpiresAt: t0 + 1, ResolvedAt: store.I(t0)}); err != nil {
				return err
			}
			if err := store.Challenges.Insert(ctx, tx, store.Challenge{ID: "C-" + id, NonceHash: []byte("n" + id), DeviceID: store.S("D1"), Purpose: contract.ChallengePurposeDecision, TargetID: store.S(id), CreatedAt: t0, ExpiresAt: t0 + 90000}); err != nil {
				return err
			}
		}
		return store.PermissionDecisions.Insert(ctx, tx, store.PermissionDecision{ID: "X1", RequestID: "P1", Kind: contract.DecisionKindAllowOnce, DeviceID: "D1", SigningKeyID: "D1-approval",
			Statement: statement, Signature: sig, ChallengeID: "C-P1", HookOutput: `{"hookSpecificOutput":{}}`, DecidedAt: t0, IdempotencyKey: "idem-1"})
	})
	d, err := store.PermissionDecisions.ByRequest(ctx, s.Read(), "P1")
	if err != nil || string(d.Statement) != string(statement) || string(d.Signature) != string(sig) || d.Kind != contract.DecisionKindAllowOnce {
		t.Fatalf("statement/signature must round-trip byte for byte: %+v %v", d, err)
	}
	if byKey, err := store.PermissionDecisions.ByIdempotencyKey(ctx, s.Read(), "idem-1"); err != nil || byKey.ID != "X1" {
		t.Fatalf("%+v %v", byKey, err)
	}
	if _, err := store.PermissionDecisions.ByRequest(ctx, s.Read(), "P2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("%v", err)
	}
	n := 0
	if err := store.PermissionDecisions.All(ctx, s.Read(), func(store.PermissionDecision) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("All: %d %v", n, err)
	}
	// a second decision for the same request or the same idempotency key is rejected by the schema
	err = s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.PermissionDecisions.Insert(ctx, tx, store.PermissionDecision{ID: "X2", RequestID: "P1", Kind: contract.DecisionKindDeny, DeviceID: "D1", SigningKeyID: "D1-device",
			Statement: statement, Signature: sig, ChallengeID: "C-P2", HookOutput: `{}`, DecidedAt: t0, IdempotencyKey: "idem-2"})
	})
	if err == nil {
		t.Fatal("two decisions for one request")
	}
}

func TestAPNsRegistrationsSupersedeAndInvalidate(t *testing.T) {
	s := openTest(t)
	seedDevice(t, s, "D1")
	reg := func(id, kind, token string, la *string) store.APNsRegistration {
		var out store.APNsRegistration
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			var err error
			out, err = store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: id, DeviceID: "D1", Kind: kind, Token: token, Environment: contract.PushEnvironmentSandbox, Topic: "dev.x", LiveActivityID: la}, t0)
			return err
		})
		return out
	}
	a1 := reg("R1", "alert", "tok1", nil)
	same := reg("R1b", "alert", "tok1", nil) // re-registering on every launch is a no-op
	if same.ID != a1.ID {
		t.Fatalf("identical token re-registered as a new row: %s vs %s", same.ID, a1.ID)
	}
	reg("R2", "alert", "tok2", nil) // new token supersedes
	active, _ := store.APNsRegistrations.Active(ctx, s.Read(), "D1", "alert")
	if len(active) != 1 || active[0].Token != "tok2" {
		t.Fatalf("active=%+v", active)
	}
	// live-activity update tokens supersede per activity, not per device
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for _, id := range []string{"LA1", "LA2"} {
			if err := store.LiveActivities.Insert(ctx, tx, store.LiveActivity{ID: id, DeviceID: "D1", StartedVia: contract.StartedViaApp, State: "active", StartedAt: t0, RotateAt: t0 + 100}); err != nil {
				return err
			}
		}
		return nil
	})
	reg("U1", "la_update", "u1", store.S("LA1"))
	reg("U2", "la_update", "u2", store.S("LA2"))
	reg("U1b", "la_update", "u1b", store.S("LA1")) // rotates LA1's token only
	upd, _ := store.APNsRegistrations.Active(ctx, s.Read(), "D1", "la_update")
	if len(upd) != 2 {
		t.Fatalf("la_update active=%d", len(upd))
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.APNsRegistrations.RecordFailure(ctx, tx, "R2", "429"); err != nil {
			return err
		}
		if err := store.APNsRegistrations.RecordSuccess(ctx, tx, "R2", t0+5); err != nil {
			return err
		}
		return store.APNsRegistrations.Invalidate(ctx, tx, "R2", "Unregistered", t0+9)
	})
	if a, _ := store.APNsRegistrations.Active(ctx, s.Read(), "D1", "alert"); len(a) != 0 {
		t.Fatalf("invalidated registration still active: %+v", a)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		n, err := store.APNsRegistrations.InvalidateAllForDevice(ctx, tx, "D1", "device_revoked", t0+20)
		if n != 2 {
			t.Errorf("revocation invalidated %d", n)
		}
		return err
	})
}

func TestLiveActivityLifecycleAndNotificationDedupe(t *testing.T) {
	s := openTest(t)
	seedDevice(t, s, "D1")
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.LiveActivities.Insert(ctx, tx, store.LiveActivity{ID: "LA1", DeviceID: "D1", StartedVia: contract.StartedViaPushToStart, State: "starting", StartedAt: t0, RotateAt: t0 + 7*3600_000 + 45*60_000})
	})
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		a, err := store.LiveActivities.Get(ctx, tx, "LA1")
		if err != nil {
			return err
		}
		a.ActivityID, a.State, a.ContentHash, a.LastUpdateAt, a.LastPriority = store.S("act-1"), "active", store.S("hash1"), store.I(t0+30000), ptr(5)
		return store.LiveActivities.Update(ctx, tx, a)
	})
	got, err := store.LiveActivities.ActiveForDevice(ctx, s.Read(), "D1")
	if err != nil || got.State != "active" || *got.ContentHash != "hash1" || *got.LastPriority != 5 {
		t.Fatalf("%+v %v", got, err)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.LiveActivities.End(ctx, tx, "LA1", "idle", t0+1)
	})
	if _, err := store.LiveActivities.ActiveForDevice(ctx, s.Read(), "D1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("ended activity still active: %v", err)
	}

	n := store.Notification{ID: "N1", Kind: "daemon_crash", DedupeKey: "crash:1", Title: "Vector", Body: "restarted", CreatedAt: t0}
	var first, second bool
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if first, err = store.Notifications.InsertIfNew(ctx, tx, n); err != nil {
			return err
		}
		n.ID = "N2"
		second, err = store.Notifications.InsertIfNew(ctx, tx, n)
		return err
	})
	if !first || second {
		t.Fatalf("dedupe: first=%v second=%v", first, second)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.Notifications.RecordDelivery(ctx, tx, "N1", store.S("apns-id-1"), 200, nil, true); err != nil {
			return err
		}
		return store.Notifications.RecordDelivery(ctx, tx, "N1", nil, 410, store.S("Unregistered"), false)
	})
	got1, _ := store.Notifications.Get(ctx, s.Read(), "N1")
	if got1.DeliveredCount != 1 || got1.FailedCount != 1 || *got1.LastAPNsID != "apns-id-1" || *got1.LastAPNsReason != "Unregistered" || got1.InterruptionLevel != "active" {
		t.Fatalf("%+v", got1)
	}
	if c, _ := store.Notifications.CountSince(ctx, s.Read(), "daemon_crash", t0-1); c != 1 {
		t.Fatalf("crash rate-limit count=%d", c)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.Notifications.Suppress(ctx, tx, "N1", "rate_limit")
	})
	if c, _ := store.Notifications.CountSince(ctx, s.Read(), "daemon_crash", t0-1); c != 0 {
		t.Fatalf("suppressed notifications must not count toward the rate limit: %d", c)
	}
}

func TestAuditListFiltersByKindAndPagesNewestFirst(t *testing.T) {
	s := openTest(t)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for i, a := range []string{"permission.decision", "auth.session", "device.revoke", "permission.decision", "admin.settings", "auth.pair"} {
			rec := store.AuditRecord{ID: fmt.Sprint("A", i), At: t0 + int64(i)*10, ActorKind: "device", Action: a, Result: "ok", Detail: `{"i":` + fmt.Sprint(i) + `}`,
				RemoteAddr: store.S("100.75.130.92"), TSUserLogin: store.S("me@example.com")}
			if err := store.Audit.Insert(ctx, tx, rec); err != nil {
				return err
			}
		}
		return nil
	})
	all, _ := store.Audit.List(ctx, s.Read(), 0, 3, "")
	if len(all) != 3 || all[0].ID != "A5" || all[2].ID != "A3" {
		t.Fatalf("%v", all)
	}
	older, _ := store.Audit.List(ctx, s.Read(), all[2].At, 10, "")
	if len(older) != 3 || older[0].ID != "A2" {
		t.Fatalf("older page %v", older)
	}
	dec, _ := store.Audit.List(ctx, s.Read(), 0, 10, "decisions")
	auth, _ := store.Audit.List(ctx, s.Read(), 0, 10, "auth")
	if len(dec) != 2 || len(auth) != 2 {
		t.Fatalf("kinds: %d %d", len(dec), len(auth))
	}
	if _, err := store.Audit.List(ctx, s.Read(), 0, 10, "bogus"); err == nil {
		t.Fatal("unknown kind accepted")
	}
	n := 0
	_ = store.Audit.Since(ctx, s.Read(), t0+20, func(a store.AuditRecord) error { n++; return nil })
	if n != 4 {
		t.Fatalf("Since=%d", n)
	}
	g, err := store.Audit.Get(ctx, s.Read(), "A2")
	if err != nil || *g.RemoteAddr != "100.75.130.92" || *g.TSUserLogin != "me@example.com" {
		t.Fatalf("%+v %v", g, err)
	}
}

func TestGitStateUpsertKeepsPRWhenCollectorOmitsIt(t *testing.T) {
	s := openTest(t)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := store.Repositories.Upsert(ctx, tx, store.Repository{ID: "R1", RootPath: "/r", FirstSeenAt: t0, LastSeenAt: t0}); err != nil {
			return err
		}
		return store.GitStates.Upsert(ctx, tx, store.GitState{RepositoryID: "R1", Branch: store.S("main"), Ahead: ptr(2), Behind: ptr(0), Staged: 1, Unstaged: 2, CollectedAt: t0,
			PR: store.S(`{"number":7,"state":"OPEN"}`), ChangedFiles: `[{"path":"a.go","xy":".M"}]`})
	})
	write(t, s, func(ctx context.Context, tx *sql.Tx) error { // a local-only refresh (every 30 s) must not erase the 5-minute gh result
		return store.GitStates.Upsert(ctx, tx, store.GitState{RepositoryID: "R1", Branch: store.S("feat"), Staged: 0, Unstaged: 0, CollectedAt: t0 + 30000})
	})
	g, err := store.GitStates.ByRepository(ctx, s.Read(), "R1")
	if err != nil || *g.Branch != "feat" || g.PR == nil || *g.PR != `{"number":7,"state":"OPEN"}` || g.ChangedFiles != "[]" || g.Ahead != nil {
		t.Fatalf("%+v %v", g, err)
	}
	if _, err := store.GitStates.ByRepository(ctx, s.Read(), "none"); !errors.Is(err, store.ErrNotFound) {
		t.Fatal(err)
	}
}

func TestCheckDefinitionsReplaceKeepsReferencedAndRunsHistory(t *testing.T) {
	s := openTest(t)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P1", Name: "mil", Path: "/p", CreatedAt: t0, UpdatedAt: t0})
		return err
	})
	def := func(name string) store.CheckDefinition {
		return store.CheckDefinition{ID: "mil/" + name, ProjectID: "P1", Name: name, Kind: contract.CheckKindTest, ArgvJSON: `["npm","test"]`, TimeoutS: 600, RemoteTrigger: true, ConfigHash: "h-" + name}
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.CheckDefinitions.Replace(ctx, tx, []store.CheckDefinition{def("test"), def("lint"), def("build")})
	})
	// a run references "lint"; then lint and build are removed from the config
	run := func(id, check string, state contract.CheckState, started int64) store.CheckRun {
		r := store.CheckRun{ID: id, ProjectID: "P1", Trigger: contract.CheckTriggerPhone, State: state, StartedAt: store.I(started)}
		if check != "" {
			r.CheckID = store.S(check)
		}
		return r
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.CheckRuns.Insert(ctx, tx, run("r1", "mil/lint", contract.CheckStatePassed, t0)); err != nil {
			return err
		}
		return store.CheckDefinitions.Replace(ctx, tx, []store.CheckDefinition{def("test")})
	})
	defs, _ := store.CheckDefinitions.All(ctx, s.Read())
	ids := []string{}
	for _, d := range defs {
		ids = append(ids, d.ID)
	}
	if fmt.Sprint(ids) != "[mil/lint mil/test]" { // lint kept (history references it), build gone
		t.Fatalf("definitions: %v", ids)
	}
	// latest-per-check, active runs, interrupted-run cleanup
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for _, r := range []store.CheckRun{run("r2", "mil/test", contract.CheckStateFailed, t0+1000), run("r3", "mil/test", contract.CheckStatePassed, t0+2000),
			run("r4", "mil/test", contract.CheckStateRunning, t0+3000), run("obs", "", contract.CheckStateObserved, t0+4000)} {
			if err := store.CheckRuns.Insert(ctx, tx, r); err != nil {
				return err
			}
		}
		obs, _ := store.CheckRuns.Get(ctx, tx, "obs")
		obs.Trigger = contract.CheckTriggerObservedClaude
		_, err := tx.ExecContext(ctx, `UPDATE check_runs SET trigger='observed_claude' WHERE id='obs'`)
		_ = obs
		return err
	})
	latest, _ := store.CheckRuns.LatestPerCheck(ctx, s.Read(), "P1")
	got := map[string]string{}
	for _, r := range latest {
		got[*r.CheckID] = r.ID
	}
	if got["mil/test"] != "r4" || got["mil/lint"] != "r1" || len(latest) != 2 {
		t.Fatalf("latest=%v", got)
	}
	if act, _ := store.CheckRuns.Active(ctx, s.Read(), "P1"); len(act) != 1 || act[0].ID != "r4" {
		t.Fatalf("active=%v", act)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		n, err := store.CheckRuns.FailInterrupted(ctx, tx, t0+9000)
		if n != 1 {
			t.Errorf("interrupted=%d", n)
		}
		return err
	})
	r4, _ := store.CheckRuns.Get(ctx, s.Read(), "r4")
	obs, _ := store.CheckRuns.Get(ctx, s.Read(), "obs")
	if r4.State != contract.CheckStateCancelled || obs.State != contract.CheckStateObserved {
		t.Fatalf("r4=%s obs=%s (observed runs must be left alone)", r4.State, obs.State)
	}
	hist, _ := store.CheckRuns.ByCheck(ctx, s.Read(), "mil/test", 2)
	if len(hist) != 2 || hist[0].ID != "r4" || hist[1].ID != "r3" {
		t.Fatalf("history order %v", hist)
	}
}

func TestSubagentsModeObservationsRepositoriesAndDaemonRuns(t *testing.T) {
	s := openTest(t)
	seedSession(t, s, "S1", "c1", contract.SessionStatusWorking, t0)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.Subagents.Start(ctx, tx, store.Subagent{ID: "SA1", SessionID: "S1", AgentID: "a1", AgentType: store.S("general-purpose"), StartedAt: t0}); err != nil {
			return err
		}
		if err := store.Subagents.Start(ctx, tx, store.Subagent{ID: "SA1dup", SessionID: "S1", AgentID: "a1", StartedAt: t0 + 1}); err != nil { // duplicate start ignored
			return err
		}
		return store.Subagents.Start(ctx, tx, store.Subagent{ID: "SA2", SessionID: "S1", AgentID: "a2", StartedAt: t0 + 2})
	})
	run1, _ := store.Subagents.IsRunning(ctx, s.Read(), "S1", "a1")
	never, _ := store.Subagents.IsRunning(ctx, s.Read(), "S1", "internal-untyped")
	if !run1 || never {
		t.Fatalf("IsRunning %v %v (the internal SubagentStop filter depends on this)", run1, never)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		ok, err := store.Subagents.Stop(ctx, tx, "S1", "a1", t0+10)
		if !ok || err != nil {
			t.Errorf("stop: %v %v", ok, err)
		}
		ok, _ = store.Subagents.Stop(ctx, tx, "S1", "ghost", t0+10)
		if ok {
			t.Error("stopped a subagent that never started")
		}
		n, err := store.Subagents.MarkPartial(ctx, tx, "S1", t0+20)
		if n != 1 {
			t.Errorf("partial=%d", n)
		}
		return err
	})
	subs, _ := store.Subagents.BySession(ctx, s.Read(), "S1")
	if len(subs) != 2 || subs[0].Status != contract.SubagentStatusCompleted || subs[1].Status != contract.SubagentStatusPartial {
		t.Fatalf("%+v", subs)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for i, m := range []string{"default", "default", "acceptEdits"} {
			if err := store.ModeObservations.Insert(ctx, tx, store.ModeObservation{ID: fmt.Sprint("M", i), SessionID: "S1", Mode: m, ObservedAt: t0 + int64(i), ViaEvent: "PreToolUse", Changed: i == 2}); err != nil {
				return err
			}
		}
		return nil
	})
	obs, _ := store.ModeObservations.Recent(ctx, s.Read(), "S1", 2)
	if len(obs) != 2 || obs[0].Mode != "acceptEdits" || !obs[0].Changed {
		t.Fatalf("%+v", obs)
	}
	// repositories: upsert is keyed by root path and keeps the canonical id
	var a, b store.Repository
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		if a, err = store.Repositories.Upsert(ctx, tx, store.Repository{ID: "R1", RootPath: "/r", DefaultBranch: store.S("main"), FirstSeenAt: t0, LastSeenAt: t0}); err != nil {
			return err
		}
		b, err = store.Repositories.Upsert(ctx, tx, store.Repository{ID: "R2", RootPath: "/r", FirstSeenAt: t0 + 5, LastSeenAt: t0 + 5})
		return err
	})
	if a.ID != "R1" || b.ID != "R1" || *b.DefaultBranch != "main" || b.LastSeenAt != t0+5 || b.FirstSeenAt != t0 {
		t.Fatalf("%+v %+v", a, b)
	}
	// daemon runs: crash detection reads the previous run
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.DaemonRuns.Start(ctx, tx, store.DaemonRun{ID: "run1", Version: "1.0.0", StartedAt: t0}); err != nil {
			return err
		}
		return store.DaemonRuns.Start(ctx, tx, store.DaemonRun{ID: "run2", Version: "1.0.0", StartedAt: t0 + 100})
	})
	prev, err := store.DaemonRuns.Previous(ctx, s.Read(), "run2")
	if err != nil || prev.ID != "run1" || prev.CleanShutdownAt != nil {
		t.Fatalf("previous run should look crashed: %+v %v", prev, err)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.DaemonRuns.MarkCleanShutdown(ctx, tx, "run1", t0+50)
	})
	prev, _ = store.DaemonRuns.Previous(ctx, s.Read(), "run2")
	if prev.CleanShutdownAt == nil {
		t.Fatal("clean shutdown not recorded")
	}
}

func TestRawHookFramesAreCappedByRowCountOnTopOfTheTimeWindow(t *testing.T) {
	s := openTest(t)
	now := time.UnixMilli(t0)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for i := 0; i < 25; i++ {
			if err := store.RawHookEvents.Insert(ctx, tx, store.RawHookEvent{ID: fmt.Sprintf("r%02d", i), ReceivedAt: t0 - int64(25-i)*1000, HookEvent: "Stop", Frame: "{}", ParseStatus: "ok"}); err != nil {
				return err
			}
		}
		return nil
	})
	stats, err := s.Prune(ctx, now, store.Retention{RawHookMaxRows: 10, Batch: 4})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	_ = s.Read().QueryRowContext(ctx, `SELECT count(*) FROM raw_hook_events`).Scan(&n)
	var oldest string
	_ = s.Read().QueryRowContext(ctx, `SELECT id FROM raw_hook_events ORDER BY received_at LIMIT 1`).Scan(&oldest)
	if n != 10 || oldest != "r15" || stats["raw_hook_events_cap"] != 15 {
		t.Fatalf("rows=%d oldest=%s stats=%v (the newest 10 must survive)", n, oldest, stats)
	}
}

func TestRetentionPrunesExpiredDataAndNeverTouchesProtectedTables(t *testing.T) {
	s := openTest(t)
	now := time.UnixMilli(t0 + 400*24*3600_000) // "now" is >1 year after the seeded data
	day := int64(24 * 3600_000)
	old := t0 // ancient
	fresh := now.UnixMilli() - 1000
	seedDevice(t, s, "D1")
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		// sessions: S-old (ended, no perms) -> deleted with its events; S-perm (ended, has permission request) -> tombstone; S-new (ended recently) -> kept
		for _, sess := range []store.Session{
			{ID: "S-old", ClaudeSessionID: "c-old", Status: contract.SessionStatusEnded, StartedAt: old, LastEventAt: old, EndedAt: store.I(old)},
			{ID: "S-perm", ClaudeSessionID: "c-perm", Status: contract.SessionStatusEnded, StartedAt: old, LastEventAt: old, EndedAt: store.I(old)},
			{ID: "S-new", ClaudeSessionID: "c-new", Status: contract.SessionStatusEnded, StartedAt: fresh, LastEventAt: fresh, EndedAt: store.I(fresh)},
			{ID: "S-succ", ClaudeSessionID: "c-succ", Status: contract.SessionStatusIdle, StartedAt: fresh, LastEventAt: fresh, PredecessorSessionID: store.S("S-old")},
		} {
			if err := store.Sessions.Insert(ctx, tx, sess); err != nil {
				return err
			}
		}
		mkEv := func(sess string, at int64) events.Event {
			e, _ := events.New(contract.EventTypeToolStarted, contract.DataToolStarted{Tool: "x", Summary: "y"}, events.WithSession(sess), events.WithTimes(time.UnixMilli(at), time.UnixMilli(at)))
			return e
		}
		for _, e := range []events.Event{mkEv("S-old", old), mkEv("S-perm", old), mkEv("S-new", fresh), mkEv("S-new", old)} {
			if _, err := store.Events.Insert(ctx, tx, e); err != nil {
				return err
			}
		}
		if err := store.Subagents.Start(ctx, tx, store.Subagent{ID: "sa", SessionID: "S-old", AgentID: "a", StartedAt: old}); err != nil {
			return err
		}
		if err := store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: "P-old", SessionID: "S-perm", ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStateDelivered, HoldSeconds: 60, RequestedAt: old, ExpiresAt: old + 1, ResolvedAt: store.I(old)}); err != nil {
			return err
		}
		if err := store.Challenges.Insert(ctx, tx, store.Challenge{ID: "C-dec", NonceHash: []byte("cd"), DeviceID: store.S("D1"), Purpose: contract.ChallengePurposeDecision, TargetID: store.S("P-old"), CreatedAt: old, ExpiresAt: old + 1}); err != nil {
			return err
		}
		if err := store.Challenges.Insert(ctx, tx, store.Challenge{ID: "C-plain", NonceHash: []byte("cp"), DeviceID: store.S("D1"), Purpose: contract.ChallengePurposeSession, CreatedAt: old, ExpiresAt: old + 1}); err != nil {
			return err
		}
		if err := store.PermissionDecisions.Insert(ctx, tx, store.PermissionDecision{ID: "X", RequestID: "P-old", Kind: contract.DecisionKindDeny, DeviceID: "D1", SigningKeyID: "D1-device", Statement: []byte("{}"), Signature: []byte{1}, ChallengeID: "C-dec", HookOutput: `{}`, DecidedAt: old, IdempotencyKey: "k"}); err != nil {
			return err
		}
		// revoked key and old audit rows must survive
		if err := store.DeviceKeys.Revoke(ctx, tx, "D1-approval", "rekey", old); err != nil {
			return err
		}
		if err := store.Audit.Insert(ctx, tx, store.AuditRecord{ID: "A-old", At: old, ActorKind: "cli", Action: "device.paired", Result: "ok"}); err != nil {
			return err
		}
		if err := store.RawHookEvents.Insert(ctx, tx, store.RawHookEvent{ID: "raw-old", ReceivedAt: now.UnixMilli() - 100*3600_000, HookEvent: "Stop", Frame: "{}", ParseStatus: "ok"}); err != nil {
			return err
		}
		if err := store.RawHookEvents.Insert(ctx, tx, store.RawHookEvent{ID: "raw-new", ReceivedAt: fresh, HookEvent: "Stop", Frame: "{}", ParseStatus: "ok"}); err != nil {
			return err
		}
		if err := store.AccessTokens.Insert(ctx, tx, store.AccessToken{ID: "T-old", DeviceID: "D1", TokenHash: []byte("t"), CreatedAt: old, ExpiresAt: old + 1}); err != nil {
			return err
		}
		if _, err := store.Notifications.InsertIfNew(ctx, tx, store.Notification{ID: "N-old", Kind: "x", DedupeKey: "o", Title: "t", Body: "b", CreatedAt: old}); err != nil {
			return err
		}
		if _, err := store.Notifications.InsertIfNew(ctx, tx, store.Notification{ID: "N-new", Kind: "x", DedupeKey: "n", Title: "t", Body: "b", CreatedAt: fresh}); err != nil {
			return err
		}
		if _, err := store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: "AR", DeviceID: "D1", Kind: "alert", Token: "x", Environment: contract.PushEnvironmentSandbox, Topic: "t"}, old); err != nil {
			return err
		}
		if err := store.APNsRegistrations.Invalidate(ctx, tx, "AR", "Unregistered", old); err != nil {
			return err
		}
		if err := store.LiveActivities.Insert(ctx, tx, store.LiveActivity{ID: "LA-old", DeviceID: "D1", StartedVia: contract.StartedViaApp, State: "ended", StartedAt: old, RotateAt: old, EndedAt: store.I(old)}); err != nil {
			return err
		}
		// check runs: 5 old runs of one check, keep newest 2 by count rule even though all are older than 90 days
		if err := store.CheckDefinitions.Replace(ctx, tx, nil); err != nil {
			return err
		}
		if _, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P1", Name: "p", Path: "/p", CreatedAt: old, UpdatedAt: old}); err != nil {
			return err
		}
		if err := store.CheckDefinitions.Replace(ctx, tx, []store.CheckDefinition{{ID: "p/t", ProjectID: "P1", Name: "t", Kind: contract.CheckKindTest, ArgvJSON: `["x"]`, TimeoutS: 1, ConfigHash: "h"}}); err != nil {
			return err
		}
		for i := 0; i < 5; i++ {
			if err := store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: fmt.Sprint("cr", i), CheckID: store.S("p/t"), ProjectID: "P1", SessionID: store.S("S-old"), Trigger: contract.CheckTriggerCLI, State: contract.CheckStatePassed, StartedAt: store.I(old + int64(i)*day)}); err != nil {
				return err
			}
		}
		return nil
	})

	stats, err := s.Prune(ctx, now, store.Retention{CheckRunsKeep: 2, Batch: 2}) // tiny batch exercises the multi-round loop
	if err != nil {
		t.Fatal(err)
	}
	count := func(q string) (n int) {
		_ = s.Read().QueryRowContext(ctx, q).Scan(&n)
		return n
	}
	for q, want := range map[string]int{
		`SELECT count(*) FROM sessions WHERE id='S-old'`:                         0, // deleted
		`SELECT count(*) FROM sessions WHERE id='S-perm'`:                        1, // tombstone: permission records live forever
		`SELECT count(*) FROM events WHERE session_id='S-perm'`:                  0, // but its events are gone
		`SELECT count(*) FROM sessions WHERE id='S-new'`:                         1,
		`SELECT count(*) FROM events WHERE session_id='S-new'`:                   1, // old event of a young session pruned by the 30-day rule, new one kept
		`SELECT count(*) FROM subagents`:                                         0,
		`SELECT count(*) FROM sessions WHERE predecessor_session_id IS NOT NULL`: 0, // dangling lineage cleared before delete
		`SELECT count(*) FROM permission_requests`:                               1,
		`SELECT count(*) FROM permission_decisions`:                              1,
		`SELECT count(*) FROM auth_challenges WHERE id='C-dec'`:                  1, // referenced by a decision: kept forever
		`SELECT count(*) FROM auth_challenges WHERE id='C-plain'`:                0,
		`SELECT count(*) FROM device_keys WHERE revoked_at IS NOT NULL`:          1, // revoked keys are kept to re-verify old signatures
		`SELECT count(*) FROM audit_log`:                                         1,
		`SELECT count(*) FROM raw_hook_events`:                                   1,
		`SELECT count(*) FROM access_tokens`:                                     0,
		`SELECT count(*) FROM notifications`:                                     1,
		`SELECT count(*) FROM apns_registrations`:                                0,
		`SELECT count(*) FROM live_activities`:                                   0,
		`SELECT count(*) FROM check_runs`:                                        2, // newest two of the five survive the age rule
		`SELECT count(*) FROM check_runs WHERE session_id IS NOT NULL`:           0, // detached from the pruned session
	} {
		if got := count(q); got != want {
			t.Errorf("%s = %d, want %d", q, got, want)
		}
	}
	if stats["sessions"] != 1 || stats["events"] < 3 {
		t.Fatalf("stats=%v", stats)
	}
	// a second pass is a no-op (tombstones must not be re-processed forever)
	stats2, err := s.Prune(ctx, now, store.Retention{CheckRunsKeep: 2, Batch: 2})
	if err != nil {
		t.Fatal(err)
	}
	var total int64
	for _, v := range stats2 {
		total += v
	}
	if total != 0 {
		t.Fatalf("second prune deleted %v", stats2)
	}
}
