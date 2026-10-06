package api

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

func (c *call) q() store.Querier { return c.s.st.Read() }

func (c *call) intParam(name string, def, min, max int64) (int64, *apiError) {
	raw := c.r.URL.Query().Get(name)
	if raw == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < min || n > max {
		return 0, errBad(fmt.Sprintf("%s must be an integer between %d and %d", name, min, max))
	}
	return n, nil
}

func (c *call) idParam(name string) (string, *apiError) {
	id := c.r.PathValue(name)
	if !isULIDish(id) {
		return "", errNotFound("no such " + name)
	}
	return id, nil
}

// GET /snapshot: last_seq is read first, so a client that resumes the stream from it can see an event twice (the
// state already reflects it) but can never miss one.
func (c *call) snapshot() *apiError {
	q := c.q()
	last, err := store.Events.LastSeq(c.ctx, q)
	if err != nil {
		return errInternal("internal error")
	}
	now := c.s.now()
	v := newViews(c.ctx, q)
	live, err := store.Sessions.NotEnded(c.ctx, q)
	if err != nil {
		return errInternal("internal error")
	}
	ended, err := store.Sessions.EndedSince(c.ctx, q, now.Add(-24*time.Hour).UnixMilli())
	if err != nil {
		return errInternal("internal error")
	}
	pend, err := store.PermissionRequests.Pending(c.ctx, q)
	if err != nil {
		return errInternal("internal error")
	}
	sortPermissionsByExpiry(pend)
	h, e := c.s.buildHealth(c)
	if e != nil {
		return e
	}
	return c.json(http.StatusOK, contract.Snapshot{GeneratedAt: contract.FromTime(now), LastSeq: last, Sessions: v.sessionSummaries(append(live, ended...)),
		PendingPermissions: v.permissions(pend), Health: h})
}

// GET /sessions?status=&project=&cursor=&limit=
func (c *call) listSessions() *apiError {
	f := store.SessionFilter{ProjectID: c.r.URL.Query().Get("project")}
	if raw := c.r.URL.Query().Get("status"); raw != "" {
		for _, s := range strings.Split(raw, ",") {
			st := contract.SessionStatus(strings.TrimSpace(s))
			if !st.Valid() {
				return errBad("unknown session status " + strconv.Quote(s))
			}
			f.Statuses = append(f.Statuses, st)
		}
	}
	if cur := c.r.URL.Query().Get("cursor"); cur != "" {
		at, id, ok := strings.Cut(cur, ":")
		n, err := strconv.ParseInt(at, 10, 64)
		if !ok || err != nil || id == "" {
			return errBad("malformed cursor")
		}
		f.CursorAt, f.CursorID = &n, id
	}
	limit, e := c.intParam("limit", 100, 1, 200)
	if e != nil {
		return e
	}
	f.Limit = int(limit) + 1
	list, err := store.Sessions.List(c.ctx, c.q(), f)
	if err != nil {
		return errInternal("internal error")
	}
	out := contract.SessionList{}
	if len(list) > int(limit) {
		list = list[:limit]
		last := list[len(list)-1]
		cur := fmt.Sprintf("%d:%s", last.LastEventAt, last.ID)
		out.NextCursor = &cur
	}
	out.Sessions = newViews(c.ctx, c.q()).sessionSummaries(list)
	return c.json(http.StatusOK, out)
}

// GET /sessions/{id}
func (c *call) getSession() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	s, err := store.Sessions.ByID(c.ctx, c.q(), id)
	if err != nil {
		return notFoundErr(err, "session")
	}
	d, err := newViews(c.ctx, c.q()).sessionDetail(s)
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, d)
}

func (c *call) eventPage(f store.EventFilter) *apiError {
	before, e := c.intParam("before_seq", 0, 0, 1<<62)
	if e != nil {
		return e
	}
	limit, e := c.intParam("limit", 100, 1, 500)
	if e != nil {
		return e
	}
	f.BeforeSeq, f.Limit = before, int(limit)
	evs, err := store.Events.List(c.ctx, c.q(), f)
	if err != nil {
		return errInternal("internal error")
	}
	out := contract.EventList{Events: evs}
	if out.Events == nil {
		out.Events = []contract.EventEnvelope{}
	}
	if len(evs) == int(limit) {
		next := int(evs[len(evs)-1].Seq)
		out.NextBeforeSeq = &next
	}
	return c.json(http.StatusOK, out)
}

// GET /sessions/{id}/events?before_seq=&limit=
func (c *call) sessionEvents() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	if _, err := store.Sessions.ByID(c.ctx, c.q(), id); err != nil {
		return notFoundErr(err, "session")
	}
	return c.eventPage(store.EventFilter{SessionID: id})
}

// GET /events?type=&project=&before_seq=&limit=
func (c *call) listEvents() *apiError {
	f := store.EventFilter{ProjectID: c.r.URL.Query().Get("project")}
	for _, raw := range c.r.URL.Query()["type"] {
		for _, t := range strings.Split(raw, ",") {
			if t = strings.TrimSpace(t); t != "" {
				if len(t) > 64 {
					return errBad("event type is too long")
				}
				f.Types = append(f.Types, t)
			}
		}
	}
	if len(f.Types) > 32 {
		return errBad("at most 32 event types")
	}
	return c.eventPage(f)
}

// GET /permissions?state=pending|recent
func (c *call) listPermissions() *apiError {
	var list []store.PermissionRequest
	var err error
	switch st := c.r.URL.Query().Get("state"); st {
	case "", "pending":
		list, err = store.PermissionRequests.Pending(c.ctx, c.q())
		sortPermissionsByExpiry(list)
	case "recent":
		list, err = store.PermissionRequests.Recent(c.ctx, c.q(), c.s.now().Add(-24*time.Hour).UnixMilli(), 100)
	default:
		return errBad("state must be pending or recent")
	}
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, contract.PermissionList{Permissions: newViews(c.ctx, c.q()).permissions(list)})
}

// GET /permissions/{id}: for a pending request and a device with the approve scope, a fresh single-use decision
// challenge that expires at min(request.expires_at, now+90 s) (§7.3.1 step 1).
func (c *call) getPermission() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	r, err := store.PermissionRequests.Get(c.ctx, c.q(), id)
	if err != nil {
		return notFoundErr(err, "permission request")
	}
	out := contract.PermissionDetail{Permission: newViews(c.ctx, c.q()).permission(r)}
	expires := time.UnixMilli(r.ExpiresAt)
	if r.State == contract.PermissionStatePending && c.p.Has(contract.ScopeApprove) && expires.After(c.s.now()) {
		if !c.s.lim.Challenges.Allow(c.p.DeviceID) {
			e := errRate(6)
			c.s.deny(c.r, c.p.DeviceID, "api.rate_limited", e, map[string]any{"route": "GET /permissions/{id}", "scope": "challenges"})
			return e
		}
		ch, err := c.s.auth.IssueDecisionChallenge(c.ctx, c.p, id, expires)
		if err != nil {
			return fromAuth(err)
		}
		out.Challenge = &ch
	}
	return c.json(http.StatusOK, out)
}

// GET /audit?before=&limit=&kind=
func (c *call) audit() *apiError {
	var before int64
	if raw := c.r.URL.Query().Get("before"); raw != "" {
		var t contract.Time
		if err := t.UnmarshalJSON([]byte(strconv.Quote(raw))); err != nil {
			return errBad("before must be an RFC 3339 timestamp")
		}
		before = t.UnixMilli()
	}
	kind := c.r.URL.Query().Get("kind")
	if _, ok := store.AuditKind[kind]; kind != "" && !ok {
		return errBad("kind must be one of decisions, auth, devices, admin")
	}
	limit, e := c.intParam("limit", 100, 1, 500)
	if e != nil {
		return e
	}
	rows, err := store.Audit.List(c.ctx, c.q(), before, int(limit), kind)
	if err != nil {
		return errInternal("internal error")
	}
	v := newViews(c.ctx, c.q())
	out := contract.AuditList{Records: make([]contract.AuditRecord, 0, len(rows))}
	for _, a := range rows {
		out.Records = append(out.Records, v.auditView(a))
	}
	if len(rows) == int(limit) {
		out.NextBefore = contract.FromMillis(rows[len(rows)-1].At).Ptr()
	}
	return c.json(http.StatusOK, out)
}

// GET /projects
func (c *call) listProjects() *apiError {
	list, err := store.Projects.List(c.ctx, c.q())
	if err != nil {
		return errInternal("internal error")
	}
	v := newViews(c.ctx, c.q())
	out := contract.ProjectList{Projects: make([]contract.Project, 0, len(list))}
	for _, p := range list {
		pv, err := v.projectView(p)
		if err != nil {
			return errInternal("internal error")
		}
		out.Projects = append(out.Projects, pv)
	}
	return c.json(http.StatusOK, out)
}

// GET /projects/{id}
func (c *call) getProject() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	p, err := store.Projects.ByID(c.ctx, c.q(), id)
	if err != nil {
		return notFoundErr(err, "project")
	}
	v := newViews(c.ctx, c.q())
	pv, err := v.projectView(p)
	if err != nil {
		return errInternal("internal error")
	}
	sess, err := store.Sessions.List(c.ctx, c.q(), store.SessionFilter{ProjectID: id, Limit: 20})
	if err != nil {
		return errInternal("internal error")
	}
	defs, err := store.CheckDefinitions.ByProject(c.ctx, c.q(), id)
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, contract.ProjectDetail{Project: pv, RecentSessions: v.sessionSummaries(sess), Checks: checkDefViews(defs)})
}

// GET /checks/{check_id}/runs  (check ids look like "<project>/<name>"; clients percent-encode the slash)
func (c *call) checkRuns() *apiError {
	id := c.r.PathValue("check_id")
	if !isULIDish(strings.ReplaceAll(id, "/", "_")) {
		return errNotFound("no such check")
	}
	if _, err := store.CheckDefinitions.Get(c.ctx, c.q(), id); err != nil {
		return notFoundErr(err, "check")
	}
	runs, err := store.CheckRuns.ByCheck(c.ctx, c.q(), id, 50)
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, contract.CheckRunList{Runs: checkRunViews(runs)})
}

// GET /settings
func (c *call) settings() *apiError { return c.json(http.StatusOK, c.s.cfg.Settings.View()) }

// GET /health
func (c *call) health() *apiError {
	h, e := c.s.buildHealth(c)
	if e != nil {
		return e
	}
	return c.json(http.StatusOK, h)
}

// GET /stream (spec §10.4). The handler reads no body and dispatches nothing.
func (c *call) stream() *apiError {
	since, e := ParseSince(c.r)
	if e != nil {
		return e
	}
	tok, _ := tokens.ParseBearer(c.r.Header.Get("Authorization"))
	c.s.broker.Serve(c.w, c.r, c.p, since, func(ctx context.Context) bool {
		p, err := c.s.auth.Authenticate(ctx, tok)
		return err == nil && p.TokenID == c.p.TokenID
	})
	return nil
}
