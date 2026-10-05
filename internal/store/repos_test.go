package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

var ctx = context.Background()

const t0 = int64(1_759_650_000_000) // fixed "now" for deterministic data

func seedSession(t testing.TB, s *store.Store, id, claude string, status contract.SessionStatus, lastEvent int64) store.Session {
	t.Helper()
	sess := store.Session{ID: id, ClaudeSessionID: claude, Status: status, StartedAt: lastEvent, LastEventAt: lastEvent}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error { return store.Sessions.Insert(ctx, tx, sess) })
	return sess
}

func TestSessionsLifecycleListPaginationAndProcessLookup(t *testing.T) {
	s := openTest(t)
	var proj store.Project
	var repo store.Repository
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		repo, err = store.Repositories.Upsert(ctx, tx, store.Repository{ID: "R1", RootPath: "/r/app", FirstSeenAt: t0, LastSeenAt: t0})
		if err != nil {
			return err
		}
		proj, err = store.Projects.Upsert(ctx, tx, store.Project{ID: "P1", Name: "app", Path: "/r/app", RepositoryID: &repo.ID, CreatedAt: t0, UpdatedAt: t0})
		return err
	})
	for i := 0; i < 5; i++ {
		seedSession(t, s, fmt.Sprintf("S%d", i), fmt.Sprintf("c%d", i), contract.SessionStatusIdle, t0+int64(i)*1000)
	}
	// duplicate claude id is rejected (unique)
	if err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.Sessions.Insert(ctx, tx, store.Session{ID: "SX", ClaudeSessionID: "c0", Status: contract.SessionStatusIdle, StartedAt: t0, LastEventAt: t0})
	}); err == nil {
		t.Fatal("duplicate claude_session_id accepted")
	}
	// update: status, mode, bridge latch, process binding
	mode := contract.PermissionModeAcceptEdits
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		sess, err := store.Sessions.ByClaudeID(ctx, tx, "c2")
		if err != nil {
			return err
		}
		sess.Status, sess.PermissionMode, sess.PermissionModeObservedAt = contract.SessionStatusWorking, &mode, store.I(t0+5)
		sess.PID, sess.PIDStartUS, sess.BridgeSessionID, sess.ProjectID = store.I(4242), store.I(1759650000000000), store.S("session_01Ug"), &proj.ID
		sess.LastEventAt = t0 + 9000
		return store.Sessions.Update(ctx, tx, sess)
	})
	got, err := store.Sessions.ByID(ctx, s.Read(), "S2")
	if err != nil || got.Status != contract.SessionStatusWorking || *got.PermissionMode != mode || *got.BridgeSessionID != "session_01Ug" || *got.PID != 4242 {
		t.Fatalf("%+v %v", got, err)
	}
	byProc, _ := store.Sessions.ByProcess(ctx, s.Read(), 4242, 1759650000000000)
	if len(byProc) != 1 || byProc[0].ID != "S2" {
		t.Fatalf("ByProcess=%v", byProc)
	}
	// keyset pagination, newest first
	var seen []string
	var cur *int64
	curID := ""
	for {
		page, err := store.Sessions.List(ctx, s.Read(), store.SessionFilter{Limit: 2, CursorAt: cur, CursorID: curID})
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range page {
			seen = append(seen, p.ID)
		}
		if len(page) < 2 {
			break
		}
		last := page[len(page)-1]
		cur, curID = &last.LastEventAt, last.ID
	}
	if fmt.Sprint(seen) != "[S2 S4 S3 S1 S0]" {
		t.Fatalf("pagination order %v", seen)
	}
	byStatus, _ := store.Sessions.List(ctx, s.Read(), store.SessionFilter{Statuses: []contract.SessionStatus{contract.SessionStatusWorking}})
	byProject, _ := store.Sessions.List(ctx, s.Read(), store.SessionFilter{ProjectID: "P1"})
	if len(byStatus) != 1 || len(byProject) != 1 {
		t.Fatalf("filters: %d %d", len(byStatus), len(byProject))
	}
	counts, _ := store.Sessions.CountByStatus(ctx, s.Read())
	if counts[contract.SessionStatusIdle] != 4 || counts[contract.SessionStatusWorking] != 1 {
		t.Fatalf("counts=%v", counts)
	}
	ne, _ := store.Sessions.NotEnded(ctx, s.Read())
	if len(ne) != 5 {
		t.Fatalf("NotEnded=%d", len(ne))
	}
	if _, err := store.Sessions.ByID(ctx, s.Read(), "nope"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
}

func TestProjectUpsertKeepsUserSettingsAndLockdownFlipsPolicy(t *testing.T) {
	s := openTest(t)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P1", Name: "old", Path: "/p", CreatedAt: t0, UpdatedAt: t0}); err != nil {
			return err
		}
		native := contract.ApprovalPolicyNativeOnly
		yes := true
		return store.Projects.UpdateSettings(ctx, tx, "P1", store.ProjectSettings{Pinned: &yes, ApprovalPolicy: &native}, t0+1)
	})
	write(t, s, func(ctx context.Context, tx *sql.Tx) error { // sight of the same path again, new name
		_, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P-other", Name: "renamed", Path: "/p", CreatedAt: t0 + 5, UpdatedAt: t0 + 5})
		return err
	})
	p, err := store.Projects.ByPath(ctx, s.Read(), "/p")
	if err != nil || p.ID != "P1" || p.Name != "renamed" || !p.Pinned || p.ApprovalPolicy != contract.ApprovalPolicyNativeOnly {
		t.Fatalf("%+v %v", p, err)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P2", Name: "b", Path: "/q", CreatedAt: t0, UpdatedAt: t0})
		if err != nil {
			return err
		}
		n, err := store.Projects.SetAllApprovalPolicy(ctx, tx, contract.ApprovalPolicyNativeOnly, t0+9)
		if n != 2 {
			return fmt.Errorf("lockdown touched %d projects", n)
		}
		return err
	})
	all, _ := store.Projects.List(ctx, s.Read())
	for _, p := range all {
		if p.ApprovalPolicy != contract.ApprovalPolicyNativeOnly {
			t.Fatalf("%s not native_only after lockdown", p.Name)
		}
	}
	if err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.Projects.UpdateSettings(ctx, tx, "missing", store.ProjectSettings{Pinned: new(bool)}, t0)
	}); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("update missing: %v", err)
	}
}

func TestEventsInsertCursorFiltersAndPruningKeepSequenceMonotonic(t *testing.T) {
	s := openTest(t)
	seedSession(t, s, "S1", "c1", contract.SessionStatusWorking, t0)
	mk := func(typ string, data any, at int64, sess string) events.Event {
		e, err := events.New(typ, data, events.WithSession(sess), events.WithTimes(time.UnixMilli(at), time.UnixMilli(at+5)),
			events.WithSource(contract.EventSource{Kind: contract.SourceKindClaudeHook, Name: "PreToolUse", Adapter: store.S("claudehooks/2026-10")}))
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	var seqs []int64
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for i := 0; i < 6; i++ {
			typ, data := contract.EventTypeToolStarted, any(contract.DataToolStarted{Tool: "Bash", Summary: fmt.Sprint("cmd", i)})
			if i%3 == 0 {
				typ, data = contract.EventTypeToolFailed, contract.DataToolFailed{Tool: "Bash", ErrorPreview: "x"}
			}
			sess := "S1"
			if i == 5 {
				sess = ""
			}
			seq, err := store.Events.Insert(ctx, tx, mk(typ, data, t0+int64(i)*1000, sess))
			if err != nil {
				return err
			}
			seqs = append(seqs, seq)
		}
		return nil
	})
	for i := 1; i < len(seqs); i++ {
		if seqs[i] != seqs[i-1]+1 {
			t.Fatalf("seq not dense/monotonic: %v", seqs)
		}
	}
	// invalid events never reach the table
	if err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		bad := mk(contract.EventTypeToolStarted, contract.DataToolStarted{Tool: "x", Summary: "y"}, t0, "S1")
		bad.Type = "tool.exploded"
		_, err := store.Events.Insert(ctx, tx, bad)
		return err
	}); !errors.Is(err, events.ErrUnknownType) {
		t.Fatalf("invalid event: %v", err)
	}
	ev, err := store.Events.Get(ctx, s.Read(), seqs[1])
	if err != nil || ev.Source.ClaudeSessionID == nil || *ev.Source.ClaudeSessionID != "c1" || ev.SessionID == nil || ev.UnknownFields == nil {
		t.Fatalf("%+v %v", ev, err)
	}
	if ev.Source.Adapter == nil || *ev.Source.Adapter != "claudehooks/2026-10" || ev.OccurredAt.UnixMilli() != t0+1000 {
		t.Fatalf("source/time round trip: %+v", ev)
	}
	bySession, _ := store.Events.List(ctx, s.Read(), store.EventFilter{SessionID: "S1"})
	failed, _ := store.Events.List(ctx, s.Read(), store.EventFilter{Types: []string{contract.EventTypeToolFailed}})
	warn, _ := store.Events.List(ctx, s.Read(), store.EventFilter{MinSev: contract.SeverityWarning})
	if len(bySession) != 5 || len(failed) != 2 || len(warn) != 2 {
		t.Fatalf("filters: %d %d %d", len(bySession), len(failed), len(warn))
	}
	page, _ := store.Events.List(ctx, s.Read(), store.EventFilter{BeforeSeq: seqs[3], Limit: 2})
	if len(page) != 2 || page[0].Seq != seqs[2] || page[1].Seq != seqs[1] {
		t.Fatalf("before_seq paging: %v", page)
	}
	since, _ := store.Events.Since(ctx, s.Read(), seqs[3], 100)
	if len(since) != 2 || since[0].Seq != seqs[4] || since[1].Seq != seqs[5] {
		t.Fatalf("Since ascending: %v", since)
	}
	oldest, newest, _ := store.Events.Bounds(ctx, s.Read())
	if oldest != seqs[0] || newest != seqs[5] {
		t.Fatalf("bounds %d %d", oldest, newest)
	}
	// prune everything: the cursor must not go backwards after deletion (AUTOINCREMENT)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.Events.DeleteBefore(ctx, tx, t0+10_000_000, 100)
		return err
	})
	last, _ := store.Events.LastSeq(ctx, s.Read())
	if last != seqs[5] {
		t.Fatalf("LastSeq after prune = %d, want %d", last, seqs[5])
	}
	var next int64
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		next, err = store.Events.Insert(ctx, tx, mk(contract.EventTypeToolStarted, contract.DataToolStarted{Tool: "x", Summary: "y"}, t0, "S1"))
		return err
	})
	if next != seqs[5]+1 {
		t.Fatalf("seq reused after prune: %d", next)
	}
}

func TestPermissionTransitionIsExactlyOnceUnderConcurrency(t *testing.T) {
	s := openTest(t)
	seedSession(t, s, "S1", "c1", contract.SessionStatusAwaitingPermission, t0)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: "P1", SessionID: "S1", ToolName: "Bash", InputSummary: `{"command":"ls"}`, InputHash: "sha256:abc",
			State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: t0, ExpiresAt: t0 + 60000})
	})
	var won atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
				to, reason := contract.PermissionStateDelivered, (*contract.ReleaseReason)(nil)
				if i%2 == 1 {
					to, reason = contract.PermissionStateReleased, ptr(contract.ReleaseReasonTimeout)
				}
				ok, err := store.PermissionRequests.Transition(ctx, tx, "P1", to, reason, t0+int64(i))
				if ok {
					won.Add(1)
				}
				return err
			})
		}()
	}
	wg.Wait()
	if won.Load() != 1 {
		t.Fatalf("%d transitions won the compare-and-set", won.Load())
	}
	p, _ := store.PermissionRequests.Get(ctx, s.Read(), "P1")
	if p.State == contract.PermissionStatePending || p.ResolvedAt == nil {
		t.Fatalf("%+v", p)
	}
	if p.State == contract.PermissionStateDelivered && p.ReleaseReason != nil {
		t.Fatal("delivered request must not carry a release reason")
	}
	// a resolved request cannot be transitioned again, and 'pending' is not a legal target
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		ok, err := store.PermissionRequests.Transition(ctx, tx, "P1", contract.PermissionStateAbandoned, nil, t0)
		if ok || err != nil {
			t.Errorf("second transition: %v %v", ok, err)
		}
		return nil
	})
	if err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.PermissionRequests.Transition(ctx, tx, "P1", contract.PermissionStatePending, nil, t0)
		return err
	}); err == nil {
		t.Fatal("transition to pending accepted")
	}
}

func ptr[T any](v T) *T { return &v }

func TestPermissionCorrelationAndRestartRelease(t *testing.T) {
	s := openTest(t)
	seedSession(t, s, "S1", "c1", contract.SessionStatusWorking, t0)
	ins := func(id, hash string, state contract.PermissionState, reason *contract.ReleaseReason, resolved *int64) {
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: "S1", ToolName: "Bash", InputSummary: `{}`, InputHash: hash, State: state,
				ReleaseReason: reason, HoldSeconds: 60, RequestedAt: t0, ExpiresAt: t0 + 60000, ResolvedAt: resolved})
		})
	}
	ins("PEND", "h1", contract.PermissionStatePending, nil, nil)
	ins("DELIV", "h2", contract.PermissionStateDelivered, nil, store.I(t0+1000))
	ins("NATIVE", "h3", contract.PermissionStateReleased, ptr(contract.ReleaseReasonNativeAnswered), store.I(t0+2000))
	ins("TIMEOUT", "h4", contract.PermissionStateReleased, ptr(contract.ReleaseReasonTimeout), store.I(t0+3000))

	m, _ := store.PermissionRequests.PendingMatching(ctx, s.Read(), "S1", "Bash", "h1")
	if len(m) != 1 || m[0].ID != "PEND" {
		t.Fatalf("PendingMatching=%v", m)
	}
	for _, hash := range []string{"h2", "h3"} { // delivered, and released because the owner answered natively
		p, err := store.PermissionRequests.AwaitingOutcome(ctx, s.Read(), "S1", "Bash", hash, t0)
		if err != nil {
			t.Fatalf("%s: %v", hash, err)
		}
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			ok, err := store.PermissionRequests.SetOutcome(ctx, tx, p.ID, contract.PermissionOutcomeSucceeded)
			if !ok || err != nil {
				t.Errorf("SetOutcome %s: %v %v", p.ID, ok, err)
			}
			ok, _ = store.PermissionRequests.SetOutcome(ctx, tx, p.ID, contract.PermissionOutcomeFailed) // outcome is write-once
			if ok {
				t.Errorf("outcome overwritten for %s", p.ID)
			}
			return nil
		})
		if _, err := store.PermissionRequests.AwaitingOutcome(ctx, s.Read(), "S1", "Bash", hash, t0); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("%s still awaiting after outcome: %v", hash, err)
		}
	}
	if _, err := store.PermissionRequests.AwaitingOutcome(ctx, s.Read(), "S1", "Bash", "h4", t0); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a timed-out request must not be correlated to a tool outcome")
	}
	if _, err := store.PermissionRequests.AwaitingOutcome(ctx, s.Read(), "S1", "Bash", "h2", t0+99_999_999); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("window not applied")
	}
	var released []string
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		released, err = store.PermissionRequests.ReleaseAllPending(ctx, tx, contract.ReleaseReasonDaemonRestart, t0+9)
		return err
	})
	if len(released) != 1 || released[0] != "PEND" {
		t.Fatalf("released=%v", released)
	}
	p, _ := store.PermissionRequests.Get(ctx, s.Read(), "PEND")
	if p.State != contract.PermissionStateReleased || *p.ReleaseReason != contract.ReleaseReasonDaemonRestart {
		t.Fatalf("%+v", p)
	}
	if pend, _ := store.PermissionRequests.Pending(ctx, s.Read()); len(pend) != 0 {
		t.Fatal("pending left after restart release")
	}
}

func seedDevice(t testing.TB, s *store.Store, id string) {
	t.Helper()
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.Devices.Insert(ctx, tx, store.Device{ID: id, Name: "iPhone", ScopesJSON: `["observe","approve"]`, PushKeyRef: "kc:" + id, PairedAt: t0}); err != nil {
			return err
		}
		for _, p := range []contract.KeyPurpose{contract.KeyPurposeDevice, contract.KeyPurposeApproval} {
			if err := store.DeviceKeys.Insert(ctx, tx, store.DeviceKey{ID: id + "-" + string(p), DeviceID: id, Purpose: p, PublicKey: append([]byte{4}, make([]byte, 64)...), AccessControl: "privateKeyUsage", CreatedAt: t0}); err != nil {
				return err
			}
		}
		return nil
	})
}

func TestChallengeConsumeIsSingleUseAndExplainsFailures(t *testing.T) {
	s := openTest(t)
	seedDevice(t, s, "D1")
	seedDevice(t, s, "D2")
	ch := func(id string, device *string, purpose contract.ChallengePurpose, target *string, expires int64) {
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			return store.Challenges.Insert(ctx, tx, store.Challenge{ID: id, NonceHash: []byte(id), DeviceID: device, Purpose: purpose, TargetID: target, CreatedAt: t0, ExpiresAt: expires})
		})
	}
	ch("C1", store.S("D1"), contract.ChallengePurposeDecision, store.S("P1"), t0+90_000)
	ch("C2", store.S("D1"), contract.ChallengePurposeDecision, store.S("P1"), t0+10)
	ch("C3", nil, contract.ChallengePurposePair, nil, t0+60_000)
	spec := func(id string, dev, target string, now int64, purpose contract.ChallengePurpose) store.ConsumeSpec {
		return store.ConsumeSpec{NonceHash: []byte(id), Purpose: purpose, DeviceID: dev, TargetID: target, Now: now}
	}
	try := func(sp store.ConsumeSpec) error {
		return s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := store.Challenges.Consume(ctx, tx, sp)
			return err
		})
	}
	// mismatches do not burn the challenge
	for name, sp := range map[string]store.ConsumeSpec{
		"other device":  spec("C1", "D2", "P1", t0+1, contract.ChallengePurposeDecision),
		"other target":  spec("C1", "D1", "P2", t0+1, contract.ChallengePurposeDecision),
		"other purpose": spec("C1", "D1", "P1", t0+1, contract.ChallengePurposeAdmin),
	} {
		if err := try(sp); !errors.Is(err, store.ErrChallengeMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := try(spec("nope", "D1", "P1", t0, contract.ChallengePurposeDecision)); !errors.Is(err, store.ErrChallengeUnknown) {
		t.Errorf("unknown: %v", err)
	}
	if err := try(spec("C2", "D1", "P1", t0+11, contract.ChallengePurposeDecision)); !errors.Is(err, store.ErrChallengeExpired) {
		t.Errorf("expired: %v", err)
	}
	// concurrent consumption: exactly one winner
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if try(spec("C1", "D1", "P1", t0+1, contract.ChallengePurposeDecision)) == nil {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent consumers succeeded", wins.Load())
	}
	if err := try(spec("C1", "D1", "P1", t0+2, contract.ChallengePurposeDecision)); !errors.Is(err, store.ErrChallengeUsed) {
		t.Errorf("reuse: %v", err)
	}
	// pairing challenge: device NULL
	if err := try(spec("C3", "", "", t0, contract.ChallengePurposePair)); err != nil {
		t.Errorf("pair challenge: %v", err)
	}
	// rolled-back action does not burn the challenge (same-transaction rule, §7.3.1 step 6)
	ch("C4", store.S("D1"), contract.ChallengePurposeDecision, store.S("P9"), t0+90_000)
	errBoom := errors.New("CAS lost")
	err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := store.Challenges.Consume(ctx, tx, spec("C4", "D1", "P9", t0, contract.ChallengePurposeDecision)); err != nil {
			return err
		}
		return errBoom
	})
	if !errors.Is(err, errBoom) {
		t.Fatal(err)
	}
	if err := try(spec("C4", "D1", "P9", t0+1, contract.ChallengePurposeDecision)); err != nil {
		t.Fatalf("challenge burned by a rolled-back job: %v", err)
	}
}

func TestPairingCodeIsSingleUseAndOpaqueAboutWhyItFailed(t *testing.T) {
	s := openTest(t)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		for _, c := range []store.PairingCode{
			{CodeHash: []byte("good"), Purpose: "pair", ScopesJSON: `["observe"]`, CreatedAt: t0, ExpiresAt: t0 + 300_000},
			{CodeHash: []byte("old"), Purpose: "pair", ScopesJSON: `[]`, CreatedAt: t0, ExpiresAt: t0 + 10},
		} {
			if err := store.PairingCodes.Insert(ctx, tx, c); err != nil {
				return err
			}
		}
		return nil
	})
	var wins atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
				if _, err := store.PairingCodes.Consume(ctx, tx, []byte("good"), "pair", t0+1); err == nil {
					wins.Add(1)
				}
				return nil
			})
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d consumers of one pairing code", wins.Load())
	}
	for name, args := range map[string][]any{"used": {[]byte("good"), "pair", t0 + 2}, "expired": {[]byte("old"), "pair", t0 + 100}, "unknown": {[]byte("zzz"), "pair", t0}, "wrong purpose": {[]byte("good"), "rekey_approval", t0}} {
		err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := store.PairingCodes.Consume(ctx, tx, args[0].([]byte), args[1].(string), args[2].(int64))
			return err
		})
		if !errors.Is(err, store.ErrCodeInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.PairingCodes.Insert(ctx, tx, store.PairingCode{CodeHash: []byte("again"), Purpose: "pair", ScopesJSON: `[]`, CreatedAt: t0, ExpiresAt: t0 + 300_000}); err != nil {
			return err
		}
		n, err := store.PairingCodes.Invalidate(ctx, tx, t0+5) // lockdown / new pairing replaces old
		if n != 2 {                                            // "old" (expired, never used) and "again"
			t.Errorf("invalidated %d", n)
		}
		return err
	})
}

func TestDeviceKeysTokensAndRevocation(t *testing.T) {
	s := openTest(t)
	seedDevice(t, s, "D1")
	d, _ := store.Devices.Get(ctx, s.Read(), "D1")
	if !d.HasScope(contract.ScopeApprove) || d.HasScope(contract.ScopeAdmin) || !d.Active() {
		t.Fatalf("scopes %+v", d)
	}
	k, err := store.DeviceKeys.Active(ctx, s.Read(), "D1", contract.KeyPurposeApproval)
	if err != nil || len(k.PublicKey) != 65 {
		t.Fatalf("%v %v", k, err)
	}
	// re-key: revoke old approval key, add new one; the revoked key stays for audit verification
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.DeviceKeys.Revoke(ctx, tx, "D1-approval", "rekey", t0+1); err != nil {
			return err
		}
		return store.DeviceKeys.Insert(ctx, tx, store.DeviceKey{ID: "K-new", DeviceID: "D1", Purpose: contract.KeyPurposeApproval, PublicKey: append([]byte{4}, make([]byte, 64)...), AccessControl: "x", CreatedAt: t0 + 2})
	})
	act, _ := store.DeviceKeys.Active(ctx, s.Read(), "D1", contract.KeyPurposeApproval)
	all, _ := store.DeviceKeys.ByDevice(ctx, s.Read(), "D1")
	if act.ID != "K-new" || len(all) != 3 {
		t.Fatalf("active=%s all=%d", act.ID, len(all))
	}
	old, _ := store.DeviceKeys.Get(ctx, s.Read(), "D1-approval")
	if old.RevokedAt == nil || *old.RevokedReason != "rekey" {
		t.Fatalf("%+v", old)
	}
	// tokens
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.AccessTokens.Insert(ctx, tx, store.AccessToken{ID: "T1", DeviceID: "D1", TokenHash: []byte("h1"), CreatedAt: t0, ExpiresAt: t0 + 900_000}); err != nil {
			return err
		}
		return store.AccessTokens.Insert(ctx, tx, store.AccessToken{ID: "T2", DeviceID: "D1", TokenHash: []byte("h2"), CreatedAt: t0, ExpiresAt: t0 + 10})
	})
	if _, err := store.AccessTokens.Valid(ctx, s.Read(), []byte("h1"), t0+100); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AccessTokens.Valid(ctx, s.Read(), []byte("h2"), t0+100); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("expired token valid: %v", err)
	}
	// revoking the device revokes every key and token (§11.2 revocation)
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.Devices.Revoke(ctx, tx, "D1", "lost phone", t0+50); err != nil {
			return err
		}
		nk, err := store.DeviceKeys.RevokeAllForDevice(ctx, tx, "D1", "device_revoked", t0+50)
		if err != nil || nk != 2 {
			t.Errorf("keys revoked %d %v", nk, err)
		}
		nt, err := store.AccessTokens.RevokeAllForDevice(ctx, tx, "D1", t0+50)
		if err != nil || nt != 2 {
			t.Errorf("tokens revoked %d %v", nt, err)
		}
		if err := store.Devices.Revoke(ctx, tx, "D1", "again", t0+60); !errors.Is(err, store.ErrNotFound) { // double revoke
			t.Errorf("double revoke: %v", err)
		}
		return nil
	})
}
