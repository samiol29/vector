package sessions_test

import (
	"testing"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/sessions"
)

const (
	idle     = contract.SessionStatusIdle
	working  = contract.SessionStatusWorking
	awaiting = contract.SessionStatusAwaitingPermission
	needs    = contract.SessionStatusNeedsInput
	errored  = contract.SessionStatusErrored
	ended    = contract.SessionStatusEnded
	lost     = contract.SessionStatusLost
	stale    = contract.SessionStatusStale
)

// The expectations below are written by hand from §6.2 (and the rev-3 amendments), not derived from the code.
func TestTransitionTable(t *testing.T) {
	type row struct {
		from    contract.SessionStatus
		sig     sessions.Signal
		pending int
		want    contract.SessionStatus
	}
	rows := []row{
		// SessionStart / UserPromptSubmit / PreToolUse: the session wakes up
		{idle, sessions.SigSessionStart, 0, idle},
		{ended, sessions.SigSessionStart, 0, idle}, // resumed
		{idle, sessions.SigPrompt, 0, working},
		{needs, sessions.SigPrompt, 0, working},
		{errored, sessions.SigPrompt, 0, working}, // "errored ──(next prompt)──► working"
		{ended, sessions.SigPrompt, 0, working},   // a prompt after SessionEnd revives (resume without SessionStart)
		{idle, sessions.SigPreTool, 0, working},
		{needs, sessions.SigPreTool, 0, working},
		{working, sessions.SigPreTool, 0, working},
		// parallel tool calls: another call starting does not hide a pending request
		{awaiting, sessions.SigPreTool, 1, awaiting},
		{awaiting, sessions.SigPreTool, 0, working},
		// PermissionRequest
		{working, sessions.SigPermissionRequested, 1, awaiting},
		{idle, sessions.SigPermissionRequested, 1, awaiting}, // first event seen after a daemon restart
		{awaiting, sessions.SigPermissionRequested, 2, awaiting},
		// decision returned / PostToolUse: the turn continues, unless another request is still pending
		{awaiting, sessions.SigPermissionResolved, 0, working},
		{awaiting, sessions.SigPermissionResolved, 1, awaiting},
		{awaiting, sessions.SigPostTool, 0, working},
		{awaiting, sessions.SigPostTool, 1, awaiting},
		{working, sessions.SigPostTool, 0, working},
		{idle, sessions.SigPostTool, 0, working}, // a tool just ran: a turn is in flight
		// rev 3: interrupt or native deny emits no Stop, so the decision itself ends the turn
		{awaiting, sessions.SigPermissionInterrupted, 0, idle},
		{awaiting, sessions.SigPermissionInterrupted, 1, awaiting},
		// Stop / StopFailure
		{working, sessions.SigStop, 0, idle},
		{awaiting, sessions.SigStop, 0, idle},
		{needs, sessions.SigStop, 0, idle},
		{working, sessions.SigStopFailure, 0, errored},
		{idle, sessions.SigStopFailure, 0, errored},
		// Notification(idle_prompt | agent_needs_input | elicitation_dialog)
		{working, sessions.SigNeedsInput, 0, needs},
		{idle, sessions.SigNeedsInput, 0, needs}, // idle_prompt fires 60 s after a finished turn (OBSERVED)
		{awaiting, sessions.SigNeedsInput, 1, awaiting},
		{errored, sessions.SigNeedsInput, 0, errored},
		{needs, sessions.SigNeedsInput, 0, needs},
		// any ── SessionEnd ──► ended
		{working, sessions.SigSessionEnd, 0, ended},
		{awaiting, sessions.SigSessionEnd, 0, ended},
		{lost, sessions.SigSessionEnd, 0, ended},
		{ended, sessions.SigSessionEnd, 0, ended},
		// stragglers never resurrect an ended session
		{ended, sessions.SigStop, 0, ended},
		{ended, sessions.SigPreTool, 0, ended},
		{ended, sessions.SigPostTool, 0, ended},
		{ended, sessions.SigNeedsInput, 0, ended},
		// any ── process dead ──► lost
		{working, sessions.SigProcessLost, 0, lost},
		{awaiting, sessions.SigProcessLost, 0, lost},
		{idle, sessions.SigProcessLost, 0, lost},
		{needs, sessions.SigProcessLost, 0, lost},
		{ended, sessions.SigProcessLost, 0, ended}, // an ended session cannot be lost
		// stale is display only and only for quiet live sessions
		{idle, sessions.SigStale, 0, stale},
		{needs, sessions.SigStale, 0, stale},
		{working, sessions.SigStale, 0, working},
		{awaiting, sessions.SigStale, 0, awaiting},
		{ended, sessions.SigStale, 0, ended},
	}
	for _, r := range rows {
		if got := sessions.Next(r.from, sessions.Input{Signal: r.sig, PendingPermissions: r.pending}); got != r.want {
			t.Errorf("%s + signal %d (pending %d) = %s, want %s", r.from, r.sig, r.pending, got, r.want)
		}
	}
}

func TestEveryTransitionYieldsAValidStatusAndEndedIsSticky(t *testing.T) {
	all := []contract.SessionStatus{idle, working, awaiting, needs, errored, ended, lost, stale}
	for _, from := range all {
		for sig := sessions.SigSessionStart; sig <= sessions.SigStale; sig++ {
			for _, pending := range []int{0, 3} {
				got := sessions.Next(from, sessions.Input{Signal: sig, PendingPermissions: pending})
				if !got.Valid() {
					t.Fatalf("%s + %d -> invalid status %q", from, sig, got)
				}
				if from == ended && sig != sessions.SigSessionStart && sig != sessions.SigPrompt && got != ended {
					t.Errorf("ended resurrected by signal %d -> %s", sig, got)
				}
			}
		}
	}
}

func TestLostAndStaleRememberThePreviousLiveState(t *testing.T) {
	for _, was := range []contract.SessionStatus{idle, working, needs, errored} {
		if got := sessions.RestoreStatus(lost, sessions.LostReason(was)); got != was {
			t.Errorf("lost(was %s) restored to %s", was, got)
		}
		if got := sessions.RestoreStatus(stale, sessions.StaleReason(was)); got != was {
			t.Errorf("stale(was %s) restored to %s", was, got)
		}
		if sessions.WasStatus(sessions.LostReason(was)) != was {
			t.Errorf("WasStatus lost %s", was)
		}
	}
	// the held request vanished with the process: do not claim it is still awaiting
	if got := sessions.RestoreStatus(lost, sessions.LostReason(awaiting)); got != working {
		t.Errorf("awaiting restored to %s", got)
	}
	for _, bad := range []string{"", "garbage", "process_lost;was=ended", "process_lost;was=bogus", "stale;was=lost"} {
		if got := sessions.RestoreStatus(lost, bad); got != idle {
			t.Errorf("reason %q restored to %s, want idle", bad, got)
		}
	}
	if got := sessions.RestoreStatus(working, "anything"); got != working {
		t.Errorf("a live status must be returned unchanged, got %s", got)
	}
}

func TestIsLive(t *testing.T) {
	for s, want := range map[contract.SessionStatus]bool{idle: true, working: true, awaiting: true, needs: true, errored: true, ended: false, lost: false, stale: false} {
		if sessions.IsLive(s) != want {
			t.Errorf("IsLive(%s)", s)
		}
	}
}
