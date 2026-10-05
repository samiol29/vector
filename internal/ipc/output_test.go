package ipc_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/ipc"
)

func wrap(decision string) string {
	return `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":` + decision + `}}`
}

func TestTheFiveDocumentedDecisionsAreValid(t *testing.T) {
	for name, out := range map[string]string{
		"deny":                  wrap(`{"behavior":"deny","message":"Denied from Vector"}`),
		"deny + interrupt":      wrap(`{"behavior":"deny","message":"Denied from Vector","interrupt":true}`),
		"allow once":            wrap(`{"behavior":"allow"}`),
		"allow for session":     wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"session","rules":[{"toolName":"Bash","ruleContent":"npm install:*"}]}]}`),
		"allow + accept edits":  wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}`),
		"deny with note":        wrap(`{"behavior":"deny","message":"Denied from Vector: not now"}`),
		"allow, whitespace/key": "  " + wrap(`{ "behavior" : "allow" }`) + "\n",
	} {
		if err := ipc.ValidateHookOutput([]byte(out)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestEverythingElseIsRejected(t *testing.T) {
	cases := map[string]string{
		"empty":                       ``,
		"null":                        `null`,
		"array":                       `[]`,
		"not json":                    `allow`,
		"trailing data":               wrap(`{"behavior":"allow"}`) + `{}`,
		"extra top-level key":         `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}},"continue":false}`,
		"other event name":            `{"hookSpecificOutput":{"hookEventName":"PreToolUse","decision":{"behavior":"allow"}}}`,
		"extra hso key":               `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"},"additionalContext":"x"}}`,
		"behavior ask":                wrap(`{"behavior":"ask"}`),
		"behavior missing":            wrap(`{}`),
		"updatedInput (rewrites cmd)": wrap(`{"behavior":"allow","updatedInput":{"command":"rm -rf /"}}`),
		"interrupt on allow":          wrap(`{"behavior":"allow","interrupt":true}`),
		"updatedPermissions on deny":  wrap(`{"behavior":"deny","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}`),
		"localSettings":               wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"localSettings","rules":[]}]}`),
		"projectSettings":             wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"projectSettings","rules":[]}]}`),
		"userSettings":                wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"userSettings","rules":[]}]}`),
		"missing destination":         wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits"}]}`),
		"bypassPermissions":           wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"bypassPermissions","destination":"session"}]}`),
		"auto mode":                   wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"auto","destination":"session"}]}`),
		"plan mode":                   wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"plan","destination":"session"}]}`),
		"addRules deny rule":          wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"deny","destination":"session","rules":[]}]}`),
		"unknown update type":         wrap(`{"behavior":"allow","updatedPermissions":[{"type":"addDirectories","destination":"session","directories":["/"]}]}`),
		"empty updates":               wrap(`{"behavior":"allow","updatedPermissions":[]}`),
		"too many updates":            wrap(`{"behavior":"allow","updatedPermissions":[` + strings.TrimSuffix(strings.Repeat(`{"type":"setMode","mode":"acceptEdits","destination":"session"},`, 9), ",") + `]}`),
		"message not string":          wrap(`{"behavior":"deny","message":7}`),
	}
	for name, out := range cases {
		err := ipc.ValidateHookOutput([]byte(out))
		if !errors.Is(err, ipc.ErrInvalidHookOutput) {
			t.Errorf("%s: accepted (err=%v)", name, err)
		}
	}
}

func FuzzValidateHookOutput(f *testing.F) {
	f.Add([]byte(wrap(`{"behavior":"allow"}`)))
	f.Add([]byte(wrap(`{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}`)))
	f.Add([]byte(`{`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if ipc.ValidateHookOutput(data) != nil {
			return
		}
		// Anything accepted must never carry a persistent destination or a mode other than acceptEdits.
		s := string(data)
		for _, bad := range []string{"localSettings", "projectSettings", "userSettings", "bypassPermissions", `"updatedInput"`} {
			if strings.Contains(s, bad) {
				t.Fatalf("validator accepted %q in %s", bad, s)
			}
		}
	})
}
