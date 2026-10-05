// Package canonjson produces the canonical JSON form that Vector hashes (docs/api.md §4.2):
//
//   - UTF-8, no insignificant whitespace;
//   - object members sorted by key in Unicode code point order (equivalently, by UTF-8 bytes);
//   - strings escaped only where RFC 8259 requires: `"`, `\`, and control characters below U+0020, using
//     the short forms \b \f \n \r \t and \u00xx (lowercase hex) for the rest; all other characters, including
//     U+2028 and "<", ">", "&", are written raw;
//   - numbers keep their original text, so a value hashes identically wherever it came from; Vector's own
//     signed parameters use plain decimal integers only;
//   - duplicate object keys are an error (ambiguous input must never hash).
//
// It is used for two hashes: tool_input (correlating a PermissionRequest with the PostToolUse that follows)
// and the `params_sha256` of signed admin statements. The Swift client implements the same function and
// the two share test/fixtures/canonical/vectors.json.
package canonjson

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

const maxDepth = 200

// ErrDuplicateKey is returned when an object repeats a key.
var ErrDuplicateKey = errors.New("canonjson: duplicate object key")

// Canonical returns the canonical form of the JSON document raw.
func Canonical(raw []byte) ([]byte, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var buf bytes.Buffer
	if err := encodeValue(dec, &buf, 0); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errors.New("canonjson: trailing data after JSON value")
	}
	return buf.Bytes(), nil
}

// Hash returns "sha256:" + lowercase hex of the SHA-256 of the canonical form.
func Hash(raw []byte) (string, error) {
	c, err := Canonical(raw)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(c)
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

func encodeValue(dec *json.Decoder, buf *bytes.Buffer, depth int) error {
	if depth > maxDepth {
		return errors.New("canonjson: nesting too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			type member struct {
				key string
				val []byte
			}
			var members []member
			seen := map[string]bool{}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return err
				}
				key, ok := kt.(string)
				if !ok {
					return fmt.Errorf("canonjson: non-string key %v", kt)
				}
				if seen[key] {
					return fmt.Errorf("%w: %q", ErrDuplicateKey, key)
				}
				seen[key] = true
				var vb bytes.Buffer
				if err := encodeValue(dec, &vb, depth+1); err != nil {
					return err
				}
				members = append(members, member{key, vb.Bytes()})
			}
			if _, err := dec.Token(); err != nil { // closing }
				return err
			}
			sort.Slice(members, func(i, j int) bool { return members[i].key < members[j].key }) // byte order == code point order for UTF-8
			buf.WriteByte('{')
			for i, m := range members {
				if i > 0 {
					buf.WriteByte(',')
				}
				writeString(buf, m.key)
				buf.WriteByte(':')
				buf.Write(m.val)
			}
			buf.WriteByte('}')
		case '[':
			buf.WriteByte('[')
			first := true
			for dec.More() {
				if !first {
					buf.WriteByte(',')
				}
				first = false
				if err := encodeValue(dec, buf, depth+1); err != nil {
					return err
				}
			}
			if _, err := dec.Token(); err != nil { // closing ]
				return err
			}
			buf.WriteByte(']')
		}
	case string:
		writeString(buf, t)
	case json.Number:
		buf.WriteString(t.String())
	case bool:
		if t {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case nil:
		buf.WriteString("null")
	}
	return nil
}

func writeString(buf *bytes.Buffer, s string) {
	buf.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			buf.WriteString(`\"`)
		case r == '\\':
			buf.WriteString(`\\`)
		case r == '\b':
			buf.WriteString(`\b`)
		case r == '\f':
			buf.WriteString(`\f`)
		case r == '\n':
			buf.WriteString(`\n`)
		case r == '\r':
			buf.WriteString(`\r`)
		case r == '\t':
			buf.WriteString(`\t`)
		case r < 0x20:
			fmt.Fprintf(buf, `\u%04x`, r)
		default:
			buf.WriteRune(r) // includes U+FFFD for invalid UTF-8, exactly what the decoder produced
		}
	}
	buf.WriteByte('"')
}

// MustTrim is a helper for tests: canonical form as a string, panicking on invalid input.
func MustTrim(raw string) string {
	c, err := Canonical([]byte(raw))
	if err != nil {
		panic(err)
	}
	return strings.TrimSpace(string(c))
}
