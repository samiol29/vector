package api

import (
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// views maps stored rows to contract types. It caches the lookups a single response repeats (projects, git states,
// devices) so a snapshot of many sessions costs a handful of queries, and it never returns a nil slice: arrays on the
// wire are `[]`, not null (docs/api.md §1).
type views struct {
	ctx      context.Context
	q        store.Querier
	projects map[string]*store.Project
	git      map[string]*store.GitState
	devices  map[string]*store.Device
	sessions map[string]*store.Session
}

func newViews(ctx context.Context, q store.Querier) *views {
	return &views{ctx: ctx, q: q, projects: map[string]*store.Project{}, git: map[string]*store.GitState{}, devices: map[string]*store.Device{}, sessions: map[string]*store.Session{}}
}

func (v *views) project(id string) *store.Project {
	if id == "" {
		return nil
	}
	if p, ok := v.projects[id]; ok {
		return p
	}
	p, err := store.Projects.ByID(v.ctx, v.q, id)
	if err != nil {
		v.projects[id] = nil
		return nil
	}
	v.projects[id] = &p
	return &p
}

func (v *views) gitState(repoID string) *store.GitState {
	if repoID == "" {
		return nil
	}
	if g, ok := v.git[repoID]; ok {
		return g
	}
	g, err := store.GitStates.ByRepository(v.ctx, v.q, repoID)
	if err != nil {
		v.git[repoID] = nil
		return nil
	}
	v.git[repoID] = &g
	return &g
}

func (v *views) device(id string) *store.Device {
	if d, ok := v.devices[id]; ok {
		return d
	}
	d, err := store.Devices.Get(v.ctx, v.q, id)
	if err != nil {
		v.devices[id] = nil
		return nil
	}
	v.devices[id] = &d
	return &d
}

func (v *views) session(id string) *store.Session {
	if s, ok := v.sessions[id]; ok {
		return s
	}
	s, err := store.Sessions.ByID(v.ctx, v.q, id)
	if err != nil {
		v.sessions[id] = nil
		return nil
	}
	v.sessions[id] = &s
	return &s
}

func ms(p *int64) *contract.Time {
	if p == nil {
		return nil
	}
	return contract.FromMillis(*p).Ptr()
}

// ---------------------------------------------------------------- git

func (v *views) gitView(g *store.GitState) *contract.GitState {
	if g == nil {
		return nil
	}
	out := &contract.GitState{RepositoryID: g.RepositoryID, Staged: g.Staged, Unstaged: g.Unstaged, Untracked: g.Untracked, Conflicted: g.Conflicted,
		ChangedFiles: []contract.ChangedFile{}, RecentCommits: []contract.Commit{}, CollectedAt: contract.FromMillis(g.CollectedAt),
		Branch: g.Branch, HeadOid: g.HeadOID, Upstream: g.Upstream, Ahead: g.Ahead, Behind: g.Behind, Operation: g.Operation, Error: g.Error}
	_ = json.Unmarshal([]byte(g.ChangedFiles), &out.ChangedFiles)
	_ = json.Unmarshal([]byte(g.RecentCommits), &out.RecentCommits)
	if out.ChangedFiles == nil {
		out.ChangedFiles = []contract.ChangedFile{}
	}
	if out.RecentCommits == nil {
		out.RecentCommits = []contract.Commit{}
	}
	if g.PR != nil {
		var pr contract.PullRequest
		if json.Unmarshal([]byte(*g.PR), &pr) == nil {
			out.Pr = &pr
		}
	}
	return out
}

// ---------------------------------------------------------------- sessions

func bridgeURL(id *string) *string {
	if id == nil || *id == "" {
		return nil
	}
	u := "https://claude.ai/code/" + *id
	return &u
}

func (v *views) sessionSummary(s store.Session) contract.SessionSummary {
	out := contract.SessionSummary{ID: s.ID, ClaudeSessionID: s.ClaudeSessionID, Status: s.Status, StartedAt: contract.FromMillis(s.StartedAt),
		LastEventAt: contract.FromMillis(s.LastEventAt), Contended: s.Contended, ProjectID: s.ProjectID, Cwd: s.CWD, Title: s.Title, Model: s.Model,
		StatusReason: s.StatusReason, PermissionMode: s.PermissionMode, PermissionModeObservedAt: ms(s.PermissionModeObservedAt), BridgeSessionID: s.BridgeSessionID,
		RemoteControlURL: bridgeURL(s.BridgeSessionID), StartSource: s.StartSource, EndReason: s.EndReason, CurrentActivity: s.CurrentActivity, EndedAt: ms(s.EndedAt)}
	if n, err := store.PermissionRequests.CountPendingBySession(v.ctx, v.q, s.ID); err == nil {
		out.PendingPermissions = n
	}
	if s.ProjectID != nil {
		if p := v.project(*s.ProjectID); p != nil {
			name := p.Name
			out.ProjectName = &name
			if p.RepositoryID != nil {
				if g := v.gitState(*p.RepositoryID); g != nil {
					out.Branch, out.Ahead, out.Behind = g.Branch, g.Ahead, g.Behind
					n := g.Staged + g.Unstaged + g.Untracked + g.Conflicted
					out.ChangedFiles = &n
				}
			}
		}
	}
	return out
}

func (v *views) sessionSummaries(list []store.Session) []contract.SessionSummary {
	out := make([]contract.SessionSummary, 0, len(list))
	for _, s := range list {
		out = append(out, v.sessionSummary(s))
	}
	return out
}

func (v *views) sessionDetail(s store.Session) (contract.SessionDetail, error) {
	d := contract.SessionDetail{Session: v.sessionSummary(s), Subagents: []contract.Subagent{}, ModeObservations: []contract.ModeObservation{},
		PendingPermissions: []contract.Permission{}, LatestChecks: []contract.CheckRun{}}
	subs, err := store.Subagents.BySession(v.ctx, v.q, s.ID)
	if err != nil {
		return d, err
	}
	for _, a := range subs {
		d.Subagents = append(d.Subagents, contract.Subagent{AgentID: a.AgentID, AgentType: a.AgentType, StartedAt: contract.FromMillis(a.StartedAt), EndedAt: ms(a.EndedAt), Status: a.Status})
	}
	obs, err := store.ModeObservations.Recent(v.ctx, v.q, s.ID, 20)
	if err != nil {
		return d, err
	}
	for _, o := range obs {
		d.ModeObservations = append(d.ModeObservations, contract.ModeObservation{Mode: o.Mode, ObservedAt: contract.FromMillis(o.ObservedAt), ViaEvent: o.ViaEvent, Changed: o.Changed})
	}
	pend, err := store.PermissionRequests.PendingBySession(v.ctx, v.q, s.ID)
	if err != nil {
		return d, err
	}
	for _, r := range pend {
		d.PendingPermissions = append(d.PendingPermissions, v.permission(r))
	}
	if s.ProjectID != nil {
		runs, err := store.CheckRuns.LatestPerCheck(v.ctx, v.q, *s.ProjectID)
		if err != nil {
			return d, err
		}
		d.LatestChecks = checkRunViews(runs)
		if p := v.project(*s.ProjectID); p != nil && p.RepositoryID != nil {
			d.Git = v.gitView(v.gitState(*p.RepositoryID))
		}
	}
	return d, nil
}

// ---------------------------------------------------------------- checks

func checkRunView(r store.CheckRun) contract.CheckRun {
	return contract.CheckRun{ID: r.ID, ProjectID: r.ProjectID, Trigger: r.Trigger, State: r.State, CheckID: r.CheckID, SessionID: r.SessionID, ExitCode: r.ExitCode,
		StartedAt: ms(r.StartedAt), FinishedAt: ms(r.FinishedAt), OutputTail: r.OutputTail, HeadOid: r.HeadOID, Dirty: r.Dirty}
}

func checkRunViews(runs []store.CheckRun) []contract.CheckRun {
	out := make([]contract.CheckRun, 0, len(runs))
	for _, r := range runs {
		out = append(out, checkRunView(r))
	}
	return out
}

func checkDefViews(defs []store.CheckDefinition) []contract.CheckDefinition {
	out := make([]contract.CheckDefinition, 0, len(defs))
	for _, c := range defs {
		out = append(out, contract.CheckDefinition{ID: c.ID, ProjectID: c.ProjectID, Name: c.Name, Kind: c.Kind, TimeoutS: c.TimeoutS, RemoteTrigger: c.RemoteTrigger})
	}
	return out
}

// ---------------------------------------------------------------- projects

func (v *views) projectView(p store.Project) (contract.Project, error) {
	out := contract.Project{ID: p.ID, Name: p.Name, Path: p.Path, Pinned: p.Pinned, PrTracking: p.PRTracking, ApprovalPolicy: p.ApprovalPolicy,
		Health: contract.ProjectHealthOk, LastChecks: []contract.CheckRun{}, RepositoryID: p.RepositoryID}
	live, err := store.Sessions.List(v.ctx, v.q, store.SessionFilter{ProjectID: p.ID, Limit: 500})
	if err != nil {
		return out, err
	}
	for _, s := range live {
		if s.Status != contract.SessionStatusEnded {
			out.LiveSessions++
		}
	}
	runs, err := store.CheckRuns.LatestPerCheck(v.ctx, v.q, p.ID)
	if err != nil {
		return out, err
	}
	out.LastChecks = checkRunViews(runs)
	for _, r := range runs {
		if r.Trigger != contract.CheckTriggerObservedClaude && (r.State == contract.CheckStateFailed || r.State == contract.CheckStateTimedOut) {
			out.Health = contract.ProjectHealthFailing
		}
	}
	if p.RepositoryID != nil {
		if g := v.gitState(*p.RepositoryID); g != nil {
			out.Git = v.gitView(g)
			if out.Health == contract.ProjectHealthOk && (g.Conflicted > 0 || g.Operation != nil || g.Error != nil) {
				out.Health = contract.ProjectHealthAttention
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- permissions

func isEditTool(name string) bool {
	switch name {
	case "Edit", "MultiEdit", "Write", "NotebookEdit":
		return true
	}
	return false
}

func hasAddRules(suggestions *string) bool {
	if suggestions == nil {
		return false
	}
	var list []struct {
		Type string `json:"type"`
	}
	if json.Unmarshal([]byte(*suggestions), &list) != nil {
		return false
	}
	for _, s := range list {
		if s.Type == "addRules" {
			return true
		}
	}
	return false
}

// offered lists the decision kinds the app may show for a pending request (§7.3.1): session rules only when the request
// itself carries an addRules suggestion; Accept Edits only in `default` mode for an edit-type tool.
func offered(r store.PermissionRequest) []contract.DecisionKind {
	out := []contract.DecisionKind{}
	if r.State != contract.PermissionStatePending {
		return out
	}
	out = append(out, contract.DecisionKindDeny, contract.DecisionKindDenyInterrupt, contract.DecisionKindAllowOnce)
	if hasAddRules(r.Suggestions) {
		out = append(out, contract.DecisionKindAllowSessionRule)
	}
	if r.ModeAtRequest != nil && *r.ModeAtRequest == string(contract.PermissionModeDefault) && isEditTool(r.ToolName) {
		out = append(out, contract.DecisionKindAllowAcceptEdits)
	}
	return out
}

func (v *views) permission(r store.PermissionRequest) contract.Permission {
	p := contract.Permission{ID: r.ID, SessionID: r.SessionID, AgentID: r.AgentID, ToolName: r.ToolName, InputSummary: json.RawMessage(r.InputSummary), InputHash: r.InputHash,
		Offered: offered(r), RiskFlags: []string{}, State: r.State, HoldSeconds: r.HoldSeconds, RequestedAt: contract.FromMillis(r.RequestedAt),
		ExpiresAt: contract.FromMillis(r.ExpiresAt), ReleaseReason: r.ReleaseReason, ResolvedAt: ms(r.ResolvedAt), Outcome: r.Outcome}
	if len(p.InputSummary) == 0 {
		p.InputSummary = json.RawMessage(`{}`)
	}
	_ = json.Unmarshal([]byte(r.RiskFlags), &p.RiskFlags)
	if p.RiskFlags == nil {
		p.RiskFlags = []string{}
	}
	if r.Suggestions != nil {
		p.Suggestions = json.RawMessage(*r.Suggestions)
	}
	if r.ModeAtRequest != nil {
		m := contract.PermissionMode(*r.ModeAtRequest)
		p.ModeAtRequest = &m
	}
	if s := v.session(r.SessionID); s != nil {
		p.SessionTitle, p.ModeObservedAt = s.Title, ms(s.PermissionModeObservedAt)
		if s.ProjectID != nil {
			if pr := v.project(*s.ProjectID); pr != nil {
				name := pr.Name
				p.ProjectName = &name
				if pr.RepositoryID != nil {
					if g := v.gitState(*pr.RepositoryID); g != nil {
						p.Branch = g.Branch
					}
				}
			}
		}
	}
	if dec, err := store.PermissionDecisions.ByRequest(v.ctx, v.q, r.ID); err == nil {
		dv := &contract.PermissionDecisionView{Kind: dec.Kind, DeviceID: dec.DeviceID, DecidedAt: contract.FromMillis(dec.DecidedAt), Note: dec.Note}
		if d := v.device(dec.DeviceID); d != nil {
			name := d.Name
			dv.DeviceName = &name
		}
		p.Decision = dv
	}
	return p
}

func (v *views) permissions(list []store.PermissionRequest) []contract.Permission {
	out := make([]contract.Permission, 0, len(list))
	for _, r := range list {
		out = append(out, v.permission(r))
	}
	return out
}

// ---------------------------------------------------------------- devices

func (v *views) keyStatus(keys []store.DeviceKey, purpose contract.KeyPurpose) contract.KeyStatus {
	st := contract.KeyStatusRevoked
	for _, k := range keys {
		if k.Purpose != purpose {
			continue
		}
		if k.RevokedAt == nil {
			return contract.KeyStatusActive
		}
		if k.RevokedReason != nil && *k.RevokedReason == "biometry_changed" {
			st = contract.KeyStatusUnusable
		}
	}
	return st
}

func (v *views) deviceView(d store.Device, route contract.AlertRoute) (contract.Device, []store.DeviceKey, error) {
	keys, err := store.DeviceKeys.ByDevice(v.ctx, v.q, d.ID)
	if err != nil {
		return contract.Device{}, nil, err
	}
	out := contract.Device{ID: d.ID, Name: d.Name, Platform: d.Platform, Scopes: d.Scopes(), PairedAt: contract.FromMillis(d.PairedAt), Keys: []contract.DeviceKeyInfo{},
		AlertRoute: route, AppVersion: d.AppVersion, OsVersion: d.OSVersion, Model: d.Model, LastSeenAt: ms(d.LastSeenAt), RevokedAt: ms(d.RevokedAt), RevokedReason: d.RevokedReason}
	if out.Scopes == nil {
		out.Scopes = []contract.Scope{}
	}
	for _, k := range keys {
		out.Keys = append(out.Keys, contract.DeviceKeyInfo{ID: k.ID, Purpose: k.Purpose, AccessControl: k.AccessControl, CreatedAt: contract.FromMillis(k.CreatedAt),
			LastUsedAt: ms(k.LastUsedAt), RevokedAt: ms(k.RevokedAt), RevokedReason: k.RevokedReason})
	}
	return out, keys, nil
}

// ---------------------------------------------------------------- audit

// auditView renders an audit row with its signature verification status (§7.6): rows that carry a signed statement
// are re-verified against the device's stored public keys, so the Audit screen shows what is true now, not what was
// recorded at the time.
func (v *views) auditView(a store.AuditRecord) contract.AuditRecord {
	out := contract.AuditRecord{ID: a.ID, At: contract.FromMillis(a.At), ActorKind: contract.AuditActor(a.ActorKind), Action: a.Action, Result: a.Result,
		Detail: json.RawMessage(a.Detail), SignatureStatus: contract.SignatureStatusNotApplicable, DeviceID: a.DeviceID, Target: a.Target, RemoteAddr: a.RemoteAddr, TSUserLogin: a.TSUserLogin}
	if len(out.Detail) == 0 {
		out.Detail = json.RawMessage(`{}`)
	}
	var d struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal([]byte(a.Detail), &d) != nil || d.Statement == "" || d.Signature == "" {
		return out
	}
	raw, err := base64.RawURLEncoding.DecodeString(d.Statement)
	if err != nil {
		out.SignatureStatus = contract.SignatureStatusRejected
		return out
	}
	out.Statement = json.RawMessage(raw)
	var head struct {
		Key      contract.KeyPurpose `json:"key"`
		DeviceID string              `json:"device_id"`
	}
	if json.Unmarshal(raw, &head) != nil || head.DeviceID == "" {
		out.SignatureStatus = contract.SignatureStatusRejected
		return out
	}
	if head.Key == "" { // admin statements are always approval-key signatures
		head.Key = contract.KeyPurposeApproval
	}
	out.SigningKeyPurpose = &head.Key
	out.SignatureStatus = contract.SignatureStatusRejected
	sig, err := base64.StdEncoding.DecodeString(d.Signature)
	if err != nil {
		return out
	}
	keys, err := store.DeviceKeys.ByDevice(v.ctx, v.q, head.DeviceID)
	if err != nil {
		return out
	}
	for _, k := range keys {
		if k.Purpose != head.Key {
			continue
		}
		var pub *ecdsa.PublicKey
		if pub, err = devicekey.ParsePublicKey(k.PublicKey); err == nil && devicekey.Verify(pub, raw, sig) {
			out.SignatureStatus = contract.SignatureStatusVerified
			break
		}
	}
	return out
}

// ---------------------------------------------------------------- sort helpers

func sortPermissionsByExpiry(p []store.PermissionRequest) {
	sort.SliceStable(p, func(i, j int) bool {
		if p[i].ExpiresAt != p[j].ExpiresAt {
			return p[i].ExpiresAt < p[j].ExpiresAt
		}
		return p[i].ID < p[j].ID
	})
}

func notFoundErr(err error, what string) *apiError {
	if errors.Is(err, store.ErrNotFound) {
		return errNotFound("no such " + what)
	}
	return errInternal("internal error")
}

func isULIDish(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	return !strings.ContainsAny(s, " /\\\x00")
}
