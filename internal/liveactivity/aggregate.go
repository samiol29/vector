// Package liveactivity drives the single aggregate Live Activity of §13.3 for devices on alert route `apns`: it builds
// the content state, coalesces updates, and runs the start / update / stale / end / rotate lifecycle through APNs. It is
// dormant on the free Personal Team (no route `apns` device exists, so nothing is ever sent); there the app starts and
// updates a local activity from the event stream with the same content rules (§13.7).
//
// The content state is deliberately tiny and fixed: four counters, at most three rows of (label, status, since), a
// timestamp. No command, path, branch, file name, tool name, prompt or message text can reach it.
package liveactivity

import (
	"context"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/redact"
	"github.com/samiol29/vector/internal/store"
)

// Limits and cadences (§13.3).
const (
	MaxRows         = 3
	MaxLabelRunes   = 40
	StateVersion    = 1
	FailedWindow    = time.Hour
	StaleAfter      = 6 * time.Minute
	Heartbeat       = 5 * time.Minute
	BaseInterval    = 30 * time.Second
	LowBudget       = 120 * time.Second
	MaxInterval     = 10 * time.Minute
	ThrottleReset   = time.Hour
	EndAfterIdle    = 10 * time.Minute
	EndAfterPresent = 5 * time.Minute
	RotateAfter     = 7*time.Hour + 45*time.Minute
	DismissalAfter  = 15 * time.Minute
)

// Row is one line of the Live Activity.
type Row struct {
	Label  string
	Status contract.LiveRowStatus
	Since  time.Time
}

// Aggregate is the state the activity shows.
type Aggregate struct {
	Working, Awaiting, NeedsInput, Failed int
	Rows                                  []Row
}

// Live reports whether anything is happening that is worth a Lock Screen presence (§13.3 start rule).
func (a Aggregate) Live() bool { return a.Working+a.Awaiting+a.NeedsInput > 0 }

// ContentState renders the wire content state.
func (a Aggregate) ContentState(now time.Time) contract.LiveActivityContentState {
	rows := make([]contract.LiveActivityRow, 0, len(a.Rows))
	for _, r := range a.Rows {
		rows = append(rows, contract.LiveActivityRow{Label: r.Label, Status: r.Status, Since: contract.FromTime(r.Since)})
	}
	return contract.LiveActivityContentState{V: StateVersion, Working: a.Working, Awaiting: a.Awaiting, NeedsInput: a.NeedsInput, Failed: a.Failed, Rows: rows, UpdatedAt: contract.FromTime(now)}
}

var urgency = map[contract.LiveRowStatus]int{contract.LiveRowStatusAwaiting: 0, contract.LiveRowStatusNeedsInput: 1, contract.LiveRowStatusFailed: 2, contract.LiveRowStatusWorking: 3, contract.LiveRowStatusIdle: 4}

func label(mode contract.LabelMode, projectName, alias string) string {
	var s string
	switch mode {
	case contract.LabelModeName:
		s = projectName
	case contract.LabelModeAlias:
		s = alias
	default: // none, or any unknown mode: status only
		return ""
	}
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, redact.String(s))
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > MaxLabelRunes {
		s = string([]rune(s)[:MaxLabelRunes])
	}
	return s
}

// Build computes the aggregate from the store (§13.3): awaiting is the number of pending permission requests, needs_input
// the sessions waiting for the owner, failed the errored or lost sessions of the last hour; rows are the most urgent
// sessions, labelled according to privacy.live_activity_labels.
func Build(ctx context.Context, q store.Querier, now time.Time, mode contract.LabelMode, alias func(projectID string) string) (Aggregate, error) {
	var agg Aggregate
	live, err := store.Sessions.NotEnded(ctx, q)
	if err != nil {
		return agg, err
	}
	pend, err := store.PermissionRequests.Pending(ctx, q)
	if err != nil {
		return agg, err
	}
	agg.Awaiting = len(pend)
	names := map[string]string{}
	name := func(pid *string) (string, string) {
		if pid == nil {
			return "", ""
		}
		n, ok := names[*pid]
		if !ok {
			if p, err := store.Projects.ByID(ctx, q, *pid); err == nil {
				n = p.Name
			}
			names[*pid] = n
		}
		a := ""
		if alias != nil {
			a = alias(*pid)
		}
		return n, a
	}
	type cand struct {
		row Row
	}
	var cands []cand
	for _, s := range live {
		var st contract.LiveRowStatus
		switch s.Status {
		case contract.SessionStatusWorking:
			st = contract.LiveRowStatusWorking
			agg.Working++
		case contract.SessionStatusAwaitingPermission:
			st = contract.LiveRowStatusAwaiting
			agg.Working++ // the turn is still in flight; the request itself is counted in Awaiting
		case contract.SessionStatusNeedsInput:
			st = contract.LiveRowStatusNeedsInput
			agg.NeedsInput++
		case contract.SessionStatusErrored, contract.SessionStatusLost:
			if now.Sub(time.UnixMilli(s.LastEventAt)) > FailedWindow {
				continue
			}
			st = contract.LiveRowStatusFailed
			agg.Failed++
		case contract.SessionStatusIdle:
			st = contract.LiveRowStatusIdle
		default: // stale: display only, not shown
			continue
		}
		n, a := name(s.ProjectID)
		cands = append(cands, cand{Row{Label: label(mode, n, a), Status: st, Since: time.UnixMilli(s.LastEventAt)}})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i].row, cands[j].row
		if urgency[a.Status] != urgency[b.Status] {
			return urgency[a.Status] < urgency[b.Status]
		}
		return a.Since.Before(b.Since)
	})
	for i := 0; i < len(cands) && i < MaxRows; i++ {
		agg.Rows = append(agg.Rows, cands[i].row)
	}
	return agg, nil
}
