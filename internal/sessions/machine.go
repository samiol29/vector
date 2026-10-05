// Package sessions derives Vector's session model from hook events (§6): identity and lineage, the status
// state machine, process liveness, wake detection and restart recovery. Status is derived from events only;
// there is no client-settable status.
package sessions

import (
	"strings"

	"github.com/samiol29/vector/internal/contract"
)

// Signal is what a hook event or a daemon observation means for the state machine.
type Signal int

// Signals. The mapping from hook events to signals lives in signalFor (manager.go).
const (
	SigSessionStart          Signal = iota + 1 // SessionStart (not compact)
	SigPrompt                                  // UserPromptSubmit
	SigPreTool                                 // PreToolUse
	SigPostTool                                // PostToolUse / PostToolUseFailure
	SigPermissionRequested                     // a PermissionRequest was persisted as pending
	SigPermissionResolved                      // delivered / released / native answered, tool continues
	SigPermissionInterrupted                   // deny+interrupt delivered, or native deny: no Stop will follow (§6.2)
	SigStop                                    // Stop
	SigStopFailure                             // StopFailure
	SigNeedsInput                              // Notification(idle_prompt | agent_needs_input | elicitation_dialog)
	SigSessionEnd                              // SessionEnd
	SigProcessLost                             // liveness: the process is gone
	SigStale                                   // no events for 6 h and no known process
)

// Input is everything the transition function needs.
type Input struct {
	Signal Signal
	// PendingPermissions is the number of still-pending permission requests of the session after the event
	// (parallel tool calls: PreToolUse for call B must not hide that call A is waiting).
	PendingPermissions int
}

// Next returns the status that follows cur for in. It is a pure function: the table of §6.2, with the
// rev-3 additions (interrupt/native deny → idle) and the interpretation documented in docs/sessions.md.
//
// A session that is lost or stale is first restored to its previous live state by the caller
// (RestoreStatus) before any hook event is applied, so Next never sees lost/stale for an event signal.
func Next(cur contract.SessionStatus, in Input) contract.SessionStatus {
	switch in.Signal {
	case SigSessionEnd:
		return contract.SessionStatusEnded
	case SigProcessLost:
		if cur == contract.SessionStatusEnded {
			return cur
		}
		return contract.SessionStatusLost
	case SigStale:
		switch cur {
		case contract.SessionStatusIdle, contract.SessionStatusNeedsInput, contract.SessionStatusErrored:
			return contract.SessionStatusStale
		}
		return cur
	}
	if cur == contract.SessionStatusEnded && in.Signal != SigSessionStart && in.Signal != SigPrompt {
		return cur // stragglers after SessionEnd do not resurrect a session; a new prompt or start does
	}
	switch in.Signal {
	case SigSessionStart:
		return contract.SessionStatusIdle
	case SigPrompt:
		return contract.SessionStatusWorking
	case SigPreTool, SigPostTool, SigPermissionResolved:
		if cur == contract.SessionStatusAwaitingPermission && in.PendingPermissions > 0 {
			return cur
		}
		return contract.SessionStatusWorking
	case SigPermissionRequested:
		return contract.SessionStatusAwaitingPermission
	case SigPermissionInterrupted:
		if in.PendingPermissions > 0 {
			return contract.SessionStatusAwaitingPermission
		}
		return contract.SessionStatusIdle
	case SigStop:
		return contract.SessionStatusIdle
	case SigStopFailure:
		return contract.SessionStatusErrored
	case SigNeedsInput:
		switch cur {
		case contract.SessionStatusIdle, contract.SessionStatusWorking:
			return contract.SessionStatusNeedsInput
		}
		return cur // awaiting_permission outranks it; errored / needs_input stay
	}
	return cur
}

// IsLive reports whether a status means the session is believed to exist (not ended, lost or stale).
func IsLive(s contract.SessionStatus) bool {
	switch s {
	case contract.SessionStatusEnded, contract.SessionStatusLost, contract.SessionStatusStale:
		return false
	}
	return true
}

// ---------------------------------------------------------------- lost / stale bookkeeping

const (
	reasonLostPrefix  = "process_lost;was="
	reasonStalePrefix = "stale;was="
)

// LostReason encodes the pre-loss status so a later hook event can restore it ("lost ── any hook event ──►
// (previous live state)", §6.2). The reason lives in sessions.status_reason, so it survives restarts.
func LostReason(was contract.SessionStatus) string { return reasonLostPrefix + string(was) }

// StaleReason is the same for stale sessions.
func StaleReason(was contract.SessionStatus) string { return reasonStalePrefix + string(was) }

// RestoreStatus returns the live status a lost or stale session had before, or idle if unknown. For any
// other status it returns cur unchanged.
func RestoreStatus(cur contract.SessionStatus, reason string) contract.SessionStatus {
	var prefix string
	switch cur {
	case contract.SessionStatusLost:
		prefix = reasonLostPrefix
	case contract.SessionStatusStale:
		prefix = reasonStalePrefix
	default:
		return cur
	}
	if strings.HasPrefix(reason, prefix) {
		was := contract.SessionStatus(strings.TrimPrefix(reason, prefix))
		if was.Valid() && IsLive(was) {
			if was == contract.SessionStatusAwaitingPermission {
				return contract.SessionStatusWorking // the request was released when the process vanished
			}
			return was
		}
	}
	return contract.SessionStatusIdle
}

// WasStatus extracts the pre-loss status from a reason, for the "Session lost" alert (only working and
// awaiting_permission sessions alert, §6.3).
func WasStatus(reason string) contract.SessionStatus {
	for _, p := range []string{reasonLostPrefix, reasonStalePrefix} {
		if strings.HasPrefix(reason, p) {
			return contract.SessionStatus(strings.TrimPrefix(reason, p))
		}
	}
	return ""
}
