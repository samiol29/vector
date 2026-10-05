package hookshim_test

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/hookshim"
)

func TestCapRawPassesNormalPayloadsThroughUnchanged(t *testing.T) {
	in := `{"session_id":"s","tool_input":{"command":"ls"}}`
	raw, trunc := hookshim.CapRaw([]byte("  " + in + "\n"))
	if trunc || string(raw) != in {
		t.Fatalf("%q %v", raw, trunc)
	}
}

func TestCapRawBoundsEveryShapeOfHugeInput(t *testing.T) {
	huge := strings.Repeat("é", 1<<20) // multi-byte runes: cuts must not split them
	cases := map[string]string{
		"one huge string":     `{"session_id":"s","tool_name":"Write","tool_input":{"content":"` + huge + `"}}`,
		"many big strings":    `{"session_id":"s","a":"` + strings.Repeat("x", 600<<10) + `","b":"` + strings.Repeat("y", 600<<10) + `","c":"` + strings.Repeat("z", 600<<10) + `"}`,
		"huge array of small": `{"session_id":"s","hook_event_name":"PostToolUse","tool_response":{"items":[` + strings.TrimSuffix(strings.Repeat(`"abcdefghij",`, 150000), ",") + `]}}`,
		"deep object":         `{"session_id":"s","tool_response":` + strings.Repeat(`{"k":`, 2000) + `"v"` + strings.Repeat(`}`, 2000) + `,"pad":"` + strings.Repeat("p", 1100<<10) + `"}`,
	}
	for name, in := range cases {
		raw, trunc := hookshim.CapRaw([]byte(in))
		if !trunc {
			t.Errorf("%s: not marked truncated", name)
		}
		if len(raw) > hookshim.MaxRawBytes {
			t.Errorf("%s: %d bytes > limit", name, len(raw))
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil || m["session_id"] != "s" {
			t.Errorf("%s: invalid JSON or lost session_id: %v", name, err)
		}
		if !utf8.Valid(raw) {
			t.Errorf("%s: truncation split a UTF-8 rune", name)
		}
	}
}

func TestCapRawRejectsNonObjects(t *testing.T) {
	for _, in := range []string{"", "   ", "[1]", `"str"`, "42", "{", `{"a":1} trailing`, "\xff\xfe"} {
		raw, trunc := hookshim.CapRaw([]byte(in))
		if trunc || !strings.HasPrefix(string(raw), `{"_invalid_stdin_bytes":`) {
			t.Errorf("%q -> %s", in, raw)
		}
	}
}

func FuzzShimStdin(f *testing.F) {
	for _, s := range []string{`{"session_id":"s"}`, ``, `{`, `[]`, "\x00\x01", `{"tool_input":{"command":"x"}}`, strings.Repeat("{", 100)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		raw, _ := hookshim.CapRaw(in)
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatalf("CapRaw produced invalid JSON for %q: %v", in, err)
		}
		if len(raw) > hookshim.MaxRawBytes {
			t.Fatalf("over limit: %d", len(raw))
		}
	})
}
