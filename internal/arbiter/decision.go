package arbiter

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/redact"
	"github.com/samiol29/vector/internal/store"
)

// DenyMessage is the fixed text Claude receives with a phone deny (§7.3). An optional owner-written note (≤ 200
// characters, committed to by the signature) is appended: the only way Vector ever influences the model (§7.3.1).
const DenyMessage = "Denied from Vector"

// editTools are the edit-type tools for which "Allow + switch to Accept Edits" exists (§7.3.1).
var editTools = map[string]bool{"Edit": true, "MultiEdit": true, "Write": true, "NotebookEdit": true}

// IsEditTool reports whether tool is an edit-type tool.
func IsEditTool(tool string) bool { return editTools[tool] }

// suggestion is one entry of permission_suggestions.
type suggestion struct {
	Type string `json:"type"`
}

// ruleSuggestion returns the first addRules entry of the request's own suggestions, or false when there is none, the
// suggestions are malformed, or they were redacted (a rule rewritten around «redacted» would be a different rule).
func ruleSuggestion(suggestions *string) (map[string]json.RawMessage, bool) {
	if suggestions == nil || strings.Contains(*suggestions, redact.Marker) {
		return nil, false
	}
	var list []json.RawMessage
	if json.Unmarshal([]byte(*suggestions), &list) != nil {
		return nil, false
	}
	for _, raw := range list {
		var head suggestion
		if json.Unmarshal(raw, &head) != nil || head.Type != "addRules" {
			continue
		}
		var entry map[string]json.RawMessage
		if json.Unmarshal(raw, &entry) != nil {
			return nil, false
		}
		var behavior string
		if json.Unmarshal(entry["behavior"], &behavior) != nil || behavior != "allow" || len(entry["rules"]) == 0 {
			return nil, false
		}
		return entry, true
	}
	return nil, false
}

// Offered lists the decision kinds a pending request may be answered with (§7.3.1): deny kinds and allow_once always;
// allow_session_rule only when the request itself carries a well-formed addRules suggestion; allow_accept_edits only
// when the observed mode is `default` and the tool is edit-type. A request that is not pending offers nothing.
func Offered(r store.PermissionRequest) []contract.DecisionKind {
	out := []contract.DecisionKind{}
	if r.State != contract.PermissionStatePending {
		return out
	}
	out = append(out, contract.DecisionKindDeny, contract.DecisionKindDenyInterrupt, contract.DecisionKindAllowOnce)
	if _, ok := ruleSuggestion(r.Suggestions); ok {
		out = append(out, contract.DecisionKindAllowSessionRule)
	}
	if r.ModeAtRequest != nil && *r.ModeAtRequest == string(contract.PermissionModeDefault) && IsEditTool(r.ToolName) {
		out = append(out, contract.DecisionKindAllowAcceptEdits)
	}
	return out
}

// BuildOutput maps a verified decision to the hook output (§7.3). It refuses a kind the request does not offer and
// runs ipc.ValidateHookOutput on the result, so nothing but one of the five documented decisions can ever be produced.
func BuildOutput(r store.PermissionRequest, kind contract.DecisionKind, note *string) (json.RawMessage, error) {
	offered := false
	req := r
	req.State = contract.PermissionStatePending // Offered describes a pending request; the caller has checked the state
	for _, k := range Offered(req) {
		if k == kind {
			offered = true
		}
	}
	if !offered {
		return nil, fmt.Errorf("decision %q is not offered for this request", kind)
	}
	decision := map[string]any{}
	switch kind {
	case contract.DecisionKindDeny, contract.DecisionKindDenyInterrupt:
		msg := DenyMessage
		if note != nil && *note != "" {
			msg += ": " + *note
		}
		decision["behavior"], decision["message"] = "deny", msg
		if kind == contract.DecisionKindDenyInterrupt {
			decision["interrupt"] = true
		}
	case contract.DecisionKindAllowOnce:
		decision["behavior"] = "allow"
	case contract.DecisionKindAllowSessionRule:
		entry, _ := ruleSuggestion(r.Suggestions) // Offered guaranteed it
		// Only the request's own rule is forwarded, and only its destination is rewritten (§7.3.1).
		forced := map[string]any{"type": "addRules", "behavior": "allow", "rules": entry["rules"], "destination": "session"}
		decision["behavior"], decision["updatedPermissions"] = "allow", []any{forced}
	case contract.DecisionKindAllowAcceptEdits:
		decision["behavior"] = "allow"
		decision["updatedPermissions"] = []any{map[string]any{"type": "setMode", "mode": "acceptEdits", "destination": "session"}}
	default:
		return nil, fmt.Errorf("unknown decision kind %q", kind)
	}
	out, err := json.Marshal(map[string]any{"hookSpecificOutput": map[string]any{"hookEventName": "PermissionRequest", "decision": decision}})
	if err != nil {
		return nil, err
	}
	if err := ipc.ValidateHookOutput(out); err != nil {
		return nil, err
	}
	return out, nil
}
