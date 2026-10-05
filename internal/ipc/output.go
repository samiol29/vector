package ipc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// ErrInvalidHookOutput is returned for a PermissionRequest hook output that Vector must never emit.
var ErrInvalidHookOutput = errors.New("ipc: invalid permission hook output")

// ValidateHookOutput is the last line of defence for the permission bridge (§7.1, §7.3, §11.3). The
// daemon runs it before sending an output to the shim and the shim runs it again before printing, so a bug
// in either cannot make Claude Code receive anything but one of the five documented decisions:
//
//   - {"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{...}}} and nothing else
//   - decision.behavior is "allow" or "deny"; "interrupt" only on deny
//   - updatedPermissions only on allow; every entry's destination is "session"
//   - a setMode entry may only set "acceptEdits"; addRules entries must be allow rules
//   - no updatedInput (Vector never rewrites what Claude runs)
//
// Anything else is rejected, and "rejected" means "no decision": the native prompt appears.
func ValidateHookOutput(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidHookOutput, err)
	}
	if dec.More() {
		return fmt.Errorf("%w: trailing data", ErrInvalidHookOutput)
	}
	if len(top) != 1 || top["hookSpecificOutput"] == nil {
		return fmt.Errorf("%w: only hookSpecificOutput is allowed", ErrInvalidHookOutput)
	}
	var hso map[string]json.RawMessage
	if err := json.Unmarshal(top["hookSpecificOutput"], &hso); err != nil {
		return fmt.Errorf("%w: hookSpecificOutput: %w", ErrInvalidHookOutput, err)
	}
	if len(hso) != 2 || hso["hookEventName"] == nil || hso["decision"] == nil {
		return fmt.Errorf("%w: hookSpecificOutput must be exactly {hookEventName, decision}", ErrInvalidHookOutput)
	}
	var name string
	if err := json.Unmarshal(hso["hookEventName"], &name); err != nil || name != "PermissionRequest" {
		return fmt.Errorf("%w: hookEventName must be PermissionRequest", ErrInvalidHookOutput)
	}
	var d map[string]json.RawMessage
	if err := json.Unmarshal(hso["decision"], &d); err != nil {
		return fmt.Errorf("%w: decision: %w", ErrInvalidHookOutput, err)
	}
	for k := range d {
		switch k {
		case "behavior", "message", "interrupt", "updatedPermissions":
		default:
			return fmt.Errorf("%w: decision key %q is not allowed", ErrInvalidHookOutput, k)
		}
	}
	var behavior string
	if err := json.Unmarshal(d["behavior"], &behavior); err != nil || (behavior != "allow" && behavior != "deny") {
		return fmt.Errorf("%w: behavior must be allow or deny", ErrInvalidHookOutput)
	}
	if v, ok := d["interrupt"]; ok {
		var b bool
		if behavior != "deny" || json.Unmarshal(v, &b) != nil {
			return fmt.Errorf("%w: interrupt is only valid on deny", ErrInvalidHookOutput)
		}
	}
	if v, ok := d["message"]; ok {
		var s string
		if json.Unmarshal(v, &s) != nil {
			return fmt.Errorf("%w: message must be a string", ErrInvalidHookOutput)
		}
	}
	if v, ok := d["updatedPermissions"]; ok {
		if behavior != "allow" {
			return fmt.Errorf("%w: updatedPermissions only on allow", ErrInvalidHookOutput)
		}
		if err := validateUpdates(v); err != nil {
			return err
		}
	}
	return nil
}

func validateUpdates(raw json.RawMessage) error {
	var entries []map[string]json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil || len(entries) == 0 || len(entries) > 8 {
		return fmt.Errorf("%w: updatedPermissions must be a short non-empty array", ErrInvalidHookOutput)
	}
	for _, e := range entries {
		var typ, dest string
		if json.Unmarshal(e["type"], &typ) != nil || json.Unmarshal(e["destination"], &dest) != nil {
			return fmt.Errorf("%w: updatedPermissions entry needs type and destination", ErrInvalidHookOutput)
		}
		if dest != "session" { // §7.1 principle 4: no rule persistence from the phone
			return fmt.Errorf("%w: destination %q (only \"session\" is ever sent)", ErrInvalidHookOutput, dest)
		}
		switch typ {
		case "setMode": // §0.2: the only supported transition
			var mode string
			if json.Unmarshal(e["mode"], &mode) != nil || mode != "acceptEdits" {
				return fmt.Errorf("%w: setMode may only set acceptEdits", ErrInvalidHookOutput)
			}
		case "addRules":
			var behavior string
			if json.Unmarshal(e["behavior"], &behavior) != nil || behavior != "allow" {
				return fmt.Errorf("%w: addRules must be allow rules", ErrInvalidHookOutput)
			}
		default:
			return fmt.Errorf("%w: updatedPermissions type %q", ErrInvalidHookOutput, typ)
		}
	}
	return nil
}
