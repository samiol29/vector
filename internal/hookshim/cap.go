package hookshim

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"unicode/utf8"
)

// CapRaw returns the stdin payload as a JSON object that fits in one frame (§5.3 step 1). Inputs that are
// not a JSON object are replaced by {"_invalid_stdin_bytes":N} (the adapter reports a parse error without
// ever seeing the content). Oversize objects have their largest string values truncated, then their bulky
// top-level members dropped, until they fit; truncated is then true.
func CapRaw(in []byte) (raw json.RawMessage, truncated bool) {
	trimmed := bytes.TrimSpace(in)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return json.RawMessage(fmt.Sprintf(`{"_invalid_stdin_bytes":%d}`, len(in))), false
	}
	if len(trimmed) <= MaxRawBytes {
		return json.RawMessage(trimmed), false
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return json.RawMessage(fmt.Sprintf(`{"_invalid_stdin_bytes":%d}`, len(in))), true
	}
	for round := 0; round < 64; round++ {
		b, err := json.Marshal(obj)
		if err == nil && len(b) <= MaxRawBytes {
			return b, true
		}
		if !shrinkLargestString(obj) {
			break
		}
	}
	// Strings are all small yet the object is still huge (deep arrays): drop the bulky members.
	for _, k := range []string{"tool_response", "tool_input", "prompt", "last_assistant_message", "permission_suggestions"} {
		delete(obj, k)
		if b, err := json.Marshal(obj); err == nil && len(b) <= MaxRawBytes {
			return b, true
		}
	}
	keep := map[string]any{}
	for _, k := range []string{"session_id", "hook_event_name", "cwd", "permission_mode", "tool_name", "tool_use_id", "transcript_path"} {
		if v, ok := obj[k]; ok {
			keep[k] = v
		}
	}
	b, _ := json.Marshal(keep)
	return b, true
}

type strRef struct {
	set func(string)
	val string
}

// shrinkLargestString cuts the longest string in v to a quarter of its length (minimum 256 bytes kept) and
// reports whether anything could still be shrunk.
func shrinkLargestString(v any) bool {
	var refs []strRef
	collect(v, &refs)
	if len(refs) == 0 {
		return false
	}
	sort.Slice(refs, func(i, j int) bool { return len(refs[i].val) > len(refs[j].val) })
	big := refs[0]
	if len(big.val) <= 256 {
		return false
	}
	keep := len(big.val) / 4
	if keep < 256 {
		keep = 256
	}
	cut := big.val[:keep]
	for !utf8.ValidString(cut) && len(cut) > 0 {
		cut = cut[:len(cut)-1]
	}
	big.set(fmt.Sprintf("%s…[truncated %d bytes]", cut, len(big.val)-len(cut)))
	return true
}

func collect(v any, out *[]strRef) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			k, e := k, e
			if s, ok := e.(string); ok {
				*out = append(*out, strRef{set: func(n string) { x[k] = n }, val: s})
			} else {
				collect(e, out)
			}
		}
	case []any:
		for i, e := range x {
			i, e := i, e
			if s, ok := e.(string); ok {
				*out = append(*out, strRef{set: func(n string) { x[i] = n }, val: s})
			} else {
				collect(e, out)
			}
		}
	}
}
