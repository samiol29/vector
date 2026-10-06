package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// strict decodes into a contract type and fails on any member the type does not define: the API may not invent
// wire fields (docs/api.md: the schema wins).
func strict(t *testing.T, r resp, v any) {
	t.Helper()
	if r.Code != 200 {
		t.Fatalf("status %d: %s", r.Code, r.Body)
	}
	dec := json.NewDecoder(bytes.NewReader(r.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("response does not match the contract: %v\n%s", err, r.Body)
	}
	if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("content type %q", ct)
	}
}

func TestEmptySnapshotNeverHasNullArrays(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	r := p.get("/snapshot")
	var s contract.Snapshot
	strict(t, r, &s)
	if s.LastSeq != 0 || s.Sessions == nil || s.PendingPermissions == nil || s.Health.Claude.HooksMissing == nil {
		t.Fatalf("%+v", s)
	}
	if bytes.Contains(r.Body, []byte("null")) {
		t.Fatalf("null on the wire: %s", r.Body)
	}
	for _, path := range []string{"/sessions", "/permissions", "/projects", "/audit", "/events", "/devices"} {
		if rr := p.get(path); bytes.Contains(rr.Body, []byte(":null")) {
			t.Errorf("%s has a null member: %s", path, rr.Body)
		}
	}
}

func TestSnapshot(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	now := e.clk.Now().UnixMilli()
	e.seedSession("S-work", contract.SessionStatusWorking, proj.ID, now)
	e.seedSession("S-await", contract.SessionStatusAwaitingPermission, proj.ID, now-10)
	e.seedSession("S-ended-new", contract.SessionStatusEnded, proj.ID, now-int64(time.Hour/time.Millisecond))
	e.seedSession("S-ended-old", contract.SessionStatusEnded, proj.ID, now-int64(30*time.Hour/time.Millisecond))
	e.seedRequest("R-late", "S-await", 50*time.Second)
	e.seedRequest("R-soon", "S-await", 10*time.Second)
	e.addEvent("S-work")
	last := e.addEvent("S-work")

	var s contract.Snapshot
	strict(t, p.get("/snapshot"), &s)
	if s.LastSeq != last.Seq {
		t.Fatalf("last_seq %d, want %d", s.LastSeq, last.Seq)
	}
	ids := map[string]contract.SessionSummary{}
	for _, x := range s.Sessions {
		ids[x.ID] = x
	}
	if _, ok := ids["S-ended-old"]; ok || len(ids) != 3 {
		t.Fatalf("sessions: ended >24h must be absent, others present: %v", ids)
	}
	w := ids["S-work"]
	if w.ProjectName == nil || *w.ProjectName != "MIL" || w.Branch == nil || *w.Branch != "main" || w.ChangedFiles == nil || *w.ChangedFiles != 3 {
		t.Fatalf("project/git not joined: %+v", w)
	}
	if ids["S-await"].PendingPermissions != 2 {
		t.Fatalf("pending count %d", ids["S-await"].PendingPermissions)
	}
	if len(s.PendingPermissions) != 2 || s.PendingPermissions[0].ID != "R-soon" {
		t.Fatalf("pending must be ordered by expires_at: %+v", s.PendingPermissions)
	}
	pm := s.PendingPermissions[0]
	if pm.ProjectName == nil || *pm.ProjectName != "MIL" || len(pm.Offered) != 3 || pm.RiskFlags[0] != "network" {
		t.Fatalf("permission view: %+v", pm)
	}
	if s.Health.Sessions.Live != 2 || s.Health.Sessions.AwaitingPermission != 1 || s.Health.Daemon.Version != "test" || s.Health.Push.Routes.None != 1 {
		t.Fatalf("health: %+v", s.Health)
	}
}

func TestSessionsListFilterAndPagination(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	base := e.clk.Now().UnixMilli()
	for i := 0; i < 5; i++ {
		st := contract.SessionStatusIdle
		if i%2 == 0 {
			st = contract.SessionStatusWorking
		}
		e.seedSession(fmt.Sprintf("S%d", i), st, proj.ID, base+int64(i)*1000)
	}
	e.seedSession("Sother", contract.SessionStatusIdle, "", base+9000)

	var page1 contract.SessionList
	strict(t, p.get("/sessions?limit=2"), &page1)
	if len(page1.Sessions) != 2 || page1.NextCursor == nil || page1.Sessions[0].ID != "Sother" {
		t.Fatalf("page1 %+v", page1)
	}
	var seen []string
	for _, s := range page1.Sessions {
		seen = append(seen, s.ID)
	}
	cur := page1.NextCursor
	for cur != nil {
		var pg contract.SessionList
		strict(t, p.get("/sessions?limit=2&cursor="+url.QueryEscape(*cur)), &pg)
		for _, s := range pg.Sessions {
			seen = append(seen, s.ID)
		}
		cur = pg.NextCursor
	}
	if strings.Join(seen, ",") != "Sother,S4,S3,S2,S1,S0" {
		t.Fatalf("pagination order/duplicates: %v", seen)
	}
	var f contract.SessionList
	strict(t, p.get("/sessions?status=working&project="+proj.ID), &f)
	if len(f.Sessions) != 3 {
		t.Fatalf("filter: %d", len(f.Sessions))
	}
	strict(t, p.get("/sessions?status=working,idle"), &f)
	if len(f.Sessions) != 6 {
		t.Fatalf("multi-status: %d", len(f.Sessions))
	}
	for _, bad := range []string{"status=bogus", "cursor=garbage", "cursor=1:", "limit=0", "limit=9999", "limit=x"} {
		if r := p.get("/sessions?" + bad); r.Code != 400 || r.errCode(t) != contract.ErrorCodeBadRequest {
			t.Errorf("%s: %d %s", bad, r.Code, r.Body)
		}
	}
}

func TestSessionDetailAndEvents(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	now := e.clk.Now().UnixMilli()
	e.seedSession("S1", contract.SessionStatusAwaitingPermission, proj.ID, now)
	e.seedSession("S2", contract.SessionStatusIdle, proj.ID, now)
	e.seedRequest("R1", "S1", time.Minute)
	for i := 0; i < 7; i++ {
		e.addEvent("S1")
	}
	e.addEvent("S2")
	var d contract.SessionDetail
	strict(t, p.get("/sessions/S1"), &d)
	if d.Session.ID != "S1" || len(d.PendingPermissions) != 1 || d.Git == nil || d.Subagents == nil || d.ModeObservations == nil || d.LatestChecks == nil {
		t.Fatalf("%+v", d)
	}
	if r := p.get("/sessions/nope"); r.Code != 404 || r.errCode(t) != contract.ErrorCodeNotFound {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var ev contract.EventList
	strict(t, p.get("/sessions/S1/events?limit=3"), &ev)
	if len(ev.Events) != 3 || ev.NextBeforeSeq == nil || ev.Events[0].Seq < ev.Events[1].Seq {
		t.Fatalf("history is newest first with a cursor: %+v", ev)
	}
	var older contract.EventList
	strict(t, p.get(fmt.Sprintf("/sessions/S1/events?limit=10&before_seq=%d", *ev.NextBeforeSeq)), &older)
	if len(older.Events) != 4 || older.NextBeforeSeq != nil {
		t.Fatalf("%d events, cursor %v", len(older.Events), older.NextBeforeSeq)
	}
	for _, x := range append(ev.Events, older.Events...) {
		if x.SessionID == nil || *x.SessionID != "S1" {
			t.Fatalf("leaked another session's event: %+v", x)
		}
	}
	if r := p.get("/sessions/nope/events"); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	var g contract.EventList
	strict(t, p.get("/events?type=tool.started&limit=500"), &g)
	if len(g.Events) != 8 {
		t.Fatalf("global feed %d", len(g.Events))
	}
	strict(t, p.get("/events?type=session.ended"), &g)
	if len(g.Events) != 0 || g.Events == nil {
		t.Fatal("empty feed must be []")
	}
	if r := p.get("/events?before_seq=-1"); r.Code != 400 {
		t.Fatalf("%d", r.Code)
	}
}

func TestPermissionInboxAndDetailChallenge(t *testing.T) {
	e := newEnv(t)
	approver := e.pair()
	observer := e.pair(contract.ScopeObserve)
	e.seedSession("S1", contract.SessionStatusAwaitingPermission, "", e.clk.Now().UnixMilli())
	e.seedRequest("R1", "S1", 3*time.Minute)
	e.seedRequest("Rdone", "S1", time.Minute)
	e.seedRequest("Rexp", "S1", -time.Second)
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		_, err := store.PermissionRequests.Transition(ctx, tx, "Rdone", contract.PermissionStateReleased, relPtr(contract.ReleaseReasonTimeout), e.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}

	var pend contract.PermissionList
	strict(t, approver.get("/permissions"), &pend)
	if len(pend.Permissions) != 2 || pend.Permissions[0].ID != "Rexp" {
		t.Fatalf("pending ordering by expiry: %+v", pend.Permissions)
	}
	var rec contract.PermissionList
	strict(t, approver.get("/permissions?state=recent"), &rec)
	if len(rec.Permissions) != 3 {
		t.Fatalf("recent: %d", len(rec.Permissions))
	}
	if r := approver.get("/permissions?state=zzz"); r.Code != 400 {
		t.Fatal(r.Code)
	}

	var d contract.PermissionDetail
	strict(t, approver.get("/permissions/R1"), &d)
	if d.Challenge == nil || len(d.Challenge.Challenge) < 40 {
		t.Fatalf("approve-scope device must get a challenge: %+v", d)
	}
	want := e.clk.Now().Add(90 * time.Second)
	if d.Challenge.ExpiresAt.After(want.Add(time.Second)) || d.Challenge.ExpiresAt.Before(want.Add(-time.Second)) {
		t.Fatalf("challenge expiry %v, want ≈ now+90s", d.Challenge.ExpiresAt)
	}
	var d2 contract.PermissionDetail
	strict(t, approver.get("/permissions/R1"), &d2)
	if d2.Challenge.Challenge == d.Challenge.Challenge {
		t.Fatal("challenges must be fresh on every read")
	}
	d = contract.PermissionDetail{}
	strict(t, observer.get("/permissions/R1"), &d)
	if d.Challenge != nil {
		t.Fatal("a device without approve scope must not receive a challenge")
	}
	d = contract.PermissionDetail{}
	strict(t, approver.get("/permissions/Rdone"), &d)
	if d.Challenge != nil || d.Permission.State != contract.PermissionStateReleased || len(d.Permission.Offered) != 0 {
		t.Fatalf("resolved request: %+v", d)
	}
	d = contract.PermissionDetail{}
	strict(t, approver.get("/permissions/Rexp"), &d)
	if d.Challenge != nil {
		t.Fatal("an expired request has no challenge")
	}
	if r := approver.get("/permissions/missing"); r.Code != 404 {
		t.Fatal(r.Code)
	}
}

func TestOfferedKinds(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	e.seedSession("S1", contract.SessionStatusAwaitingPermission, "", e.clk.Now().UnixMilli())
	mk := func(id, tool, mode, sugg string) {
		r := e.seedRequest(id, "S1", time.Minute)
		if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
			_, err := tx.ExecContext(ctx, `UPDATE permission_requests SET tool_name=?, mode_at_request=?, suggestions=? WHERE id=?`, tool, nullIfEmpty(mode), nullIfEmpty(sugg), r.ID)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	mk("Rbash", "Bash", "default", "")
	mk("Rrules", "Bash", "default", `[{"type":"addRules","behavior":"allow","rules":[{"toolName":"Bash"}]}]`)
	mk("Redit", "Edit", "default", "")
	mk("Reditplan", "Edit", "plan", "")
	mk("Rmode", "Bash", "default", `[{"type":"setMode","mode":"bypassPermissions"}]`)
	cases := map[string]string{
		"Rbash": "deny,deny_interrupt,allow_once", "Rrules": "deny,deny_interrupt,allow_once,allow_session_rule",
		"Redit": "deny,deny_interrupt,allow_once,allow_accept_edits", "Reditplan": "deny,deny_interrupt,allow_once",
		"Rmode": "deny,deny_interrupt,allow_once",
	}
	for id, want := range cases {
		var d contract.PermissionDetail
		strict(t, p.get("/permissions/"+id), &d)
		var got []string
		for _, k := range d.Permission.Offered {
			got = append(got, string(k))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("%s offered %v, want %s", id, got, want)
		}
	}
}

func TestProjectsAndChecks(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	e.seedSession("S1", contract.SessionStatusWorking, proj.ID, e.clk.Now().UnixMilli())
	now := e.clk.Now().UnixMilli()
	cid := "PROJ1/test"
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		if err := store.CheckDefinitions.Replace(ctx, tx, []store.CheckDefinition{{ID: cid, ProjectID: proj.ID, Name: "test", Kind: contract.CheckKindTest, ArgvJSON: `["npm","test"]`, TimeoutS: 60, RemoteTrigger: true, ConfigHash: "h"}}); err != nil {
			return err
		}
		code := 1
		return store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: "RUN1", CheckID: &cid, ProjectID: proj.ID, Trigger: contract.CheckTriggerPhone, State: contract.CheckStateFailed, ExitCode: &code, StartedAt: &now, FinishedAt: &now})
	}); err != nil {
		t.Fatal(err)
	}
	var pl contract.ProjectList
	strict(t, p.get("/projects"), &pl)
	if len(pl.Projects) != 1 || pl.Projects[0].Health != contract.ProjectHealthFailing || pl.Projects[0].LiveSessions != 1 || pl.Projects[0].Git == nil {
		t.Fatalf("%+v", pl)
	}
	var pd contract.ProjectDetail
	strict(t, p.get("/projects/PROJ1"), &pd)
	if len(pd.RecentSessions) != 1 || len(pd.Checks) != 1 || !pd.Checks[0].RemoteTrigger {
		t.Fatalf("%+v", pd)
	}
	if r := p.get("/projects/none"); r.Code != 404 {
		t.Fatal(r.Code)
	}
	// check ids contain a slash; clients percent-encode it
	var runs contract.CheckRunList
	strict(t, p.get("/checks/"+url.PathEscape(cid)+"/runs"), &runs)
	if len(runs.Runs) != 1 || runs.Runs[0].ID != "RUN1" {
		t.Fatalf("%+v", runs)
	}
	if r := p.get("/checks/nope/runs"); r.Code != 404 {
		t.Fatal(r.Code)
	}
}

func TestHealthSettingsMeDevices(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	var h contract.Health
	strict(t, p.get("/health"), &h)
	if h.Daemon.DB != contract.DaemonDBOk || h.Degraded != nil {
		t.Fatalf("%+v", h)
	}
	e.st.MarkCorruptForTest(fmt.Errorf("simulated"))
	strict(t, p.get("/health"), &h) // reads keep serving (§15)
	if h.Daemon.DB != contract.DaemonDBDegraded || h.Degraded == nil || !*h.Degraded {
		t.Fatalf("degraded flag missing: %+v", h)
	}
	var sv contract.SettingsView
	strict(t, p.get("/settings"), &sv)
	if sv.Approval.HoldSeconds != 60 || sv.Privacy.RetentionEventsDays != 30 {
		t.Fatalf("%+v", sv)
	}
	var me contract.Me
	strict(t, p.get("/auth/me"), &me)
	if me.Device.ID != p.id || me.ApprovalKey != contract.KeyStatusActive || me.DeviceKey != contract.KeyStatusActive || len(me.Device.Keys) != 2 || len(me.Scopes) != 4 {
		t.Fatalf("%+v", me)
	}
	var dl contract.DeviceList
	strict(t, p.get("/devices"), &dl)
	if len(dl.Devices) != 1 {
		t.Fatalf("%+v", dl)
	}
}

func TestMethodAndRouteErrors(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	r := p.do("DELETE", "/snapshot", nil, nil)
	if r.Code != 405 || r.Header.Get("Allow") != "GET" {
		t.Fatalf("%d allow=%q", r.Code, r.Header.Get("Allow"))
	}
	if r := p.get("/nothing/here"); r.Code != 404 || r.errCode(t) != contract.ErrorCodeNotFound {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	// there is no command, prompt, file or rule endpoint, by construction
	for _, bad := range []string{"/exec", "/prompt", "/command", "/files", "/transcript", "/mode", "/rules", "/sessions/S1/send", "/sessions/S1/transcript"} {
		for _, m := range []string{"GET", "POST", "PUT"} {
			if r := p.do(m, bad, "{}", nil); r.Code != 404 {
				t.Errorf("%s %s answered %d", m, bad, r.Code)
			}
		}
	}
}
