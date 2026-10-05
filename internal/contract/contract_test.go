package contract_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// ---- a deliberately small JSON-Schema checker covering exactly the subset the generator supports.

type schemaDoc struct {
	Defs       map[string]map[string]any `json:"$defs"`
	EventTypes map[string]struct {
		Data     string `json:"data"`
		Severity string `json:"severity"`
	} `json:"x-event-types"`
}

func loadSchema(t testing.TB) *schemaDoc {
	t.Helper()
	b, err := os.ReadFile("../../schema/vector.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	var d schemaDoc
	if err := json.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func (d *schemaDoc) validate(v any, node map[string]any, path string) []string {
	var errs []string
	if ref, ok := node["$ref"].(string); ok {
		return d.validate(v, d.Defs[strings.TrimPrefix(ref, "#/$defs/")], path)
	}
	if oneOf, ok := node["oneOf"].([]any); ok {
		var all [][]string
		for _, o := range oneOf {
			e := d.validate(v, o.(map[string]any), path)
			if len(e) == 0 {
				return nil
			}
			all = append(all, e)
		}
		return []string{fmt.Sprintf("%s: matches no oneOf branch (%v)", path, all)}
	}
	if raw, _ := node["x-raw"].(bool); raw {
		return nil
	}
	types := typeList(node["type"])
	nullable := contains(types, "null")
	if v == nil {
		if nullable {
			return nil
		}
		return []string{path + ": null not allowed"}
	}
	for _, ty := range types {
		switch ty {
		case "string":
			s, ok := v.(string)
			if !ok {
				continue
			}
			if enum, ok := node["enum"].([]any); ok && !containsAny(enum, s) {
				errs = append(errs, fmt.Sprintf("%s: %q not in enum", path, s))
			}
			if c, ok := node["const"].(string); ok && c != s {
				errs = append(errs, fmt.Sprintf("%s: %q != const %q", path, s, c))
			}
			if node["format"] == "date-time" {
				if _, err := time.Parse(time.RFC3339Nano, s); err != nil || !regexp.MustCompile(`\.\d{3}Z$`).MatchString(s) {
					errs = append(errs, fmt.Sprintf("%s: %q is not a millisecond UTC timestamp", path, s))
				}
			}
			return errs
		case "integer":
			f, ok := v.(float64)
			if !ok || f != float64(int64(f)) {
				continue
			}
			return nil
		case "number":
			if _, ok := v.(float64); ok {
				return nil
			}
		case "boolean":
			if _, ok := v.(bool); ok {
				return nil
			}
		case "array":
			arr, ok := v.([]any)
			if !ok {
				continue
			}
			for i, e := range arr {
				errs = append(errs, d.validate(e, node["items"].(map[string]any), fmt.Sprintf("%s[%d]", path, i))...)
			}
			return errs
		case "object":
			obj, ok := v.(map[string]any)
			if !ok {
				continue
			}
			props, _ := node["properties"].(map[string]any)
			if req, ok := node["required"].([]any); ok {
				for _, r := range req {
					if _, present := obj[r.(string)]; !present {
						errs = append(errs, fmt.Sprintf("%s: missing required %q", path, r))
					}
				}
			}
			if ap, ok := node["additionalProperties"].(map[string]any); ok && props == nil {
				for k, e := range obj {
					errs = append(errs, d.validate(e, ap, path+"."+k)...)
				}
				return errs
			}
			for k, e := range obj {
				p, known := props[k].(map[string]any)
				if !known {
					errs = append(errs, fmt.Sprintf("%s: unexpected property %q", path, k))
					continue
				}
				errs = append(errs, d.validate(e, p, path+"."+k)...)
			}
			return errs
		}
	}
	return []string{fmt.Sprintf("%s: %T does not match type %v", path, v, types)}
}

func typeList(v any) []string {
	switch x := v.(type) {
	case string:
		return []string{x}
	case []any:
		var out []string
		for _, e := range x {
			out = append(out, e.(string))
		}
		return out
	}
	return nil
}
func contains(s []string, v string) bool { return containsAny(toAny(s), v) }
func toAny(s []string) []any {
	o := make([]any, len(s))
	for i, e := range s {
		o[i] = e
	}
	return o
}
func containsAny(s []any, v string) bool {
	for _, e := range s {
		if e == v {
			return true
		}
	}
	return false
}

// exampleFiles returns every example (generated + hand-written) as def name -> file paths.
func exampleFiles(t testing.TB) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, dir := range []string{"../../schema/examples", "../../schema/examples/generated"} {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		for _, f := range files {
			def, _, _ := strings.Cut(filepath.Base(f), ".")
			out[def] = append(out[def], f)
		}
	}
	return out
}

func TestExamplesValidateAndRoundTrip(t *testing.T) {
	doc := loadSchema(t)
	ex := exampleFiles(t)
	n := 0
	for def, node := range doc.Defs {
		if _, isEnum := node["enum"]; isEnum {
			continue
		}
		if len(ex[def]) == 0 {
			t.Errorf("no examples for %s", def)
			continue
		}
		typ, ok := contract.Types[def]
		if !ok {
			t.Errorf("contract.Types missing %s", def)
			continue
		}
		for _, f := range ex[def] {
			n++
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			var generic any
			if err := json.Unmarshal(b, &generic); err != nil {
				t.Fatalf("%s: %v", f, err)
			}
			if errs := doc.validate(generic, node, def); len(errs) > 0 {
				t.Errorf("%s does not satisfy the schema: %v", f, errs)
				continue
			}
			ptr := reflect.New(typ)
			if err := json.Unmarshal(b, ptr.Interface()); err != nil {
				t.Errorf("%s: decode into %s: %v", f, typ, err)
				continue
			}
			re, err := json.Marshal(ptr.Interface())
			if err != nil {
				t.Errorf("%s: re-encode: %v", f, err)
				continue
			}
			var back any
			_ = json.Unmarshal(re, &back)
			if !reflect.DeepEqual(generic, back) {
				t.Errorf("%s: round trip differs\n got: %s\nwant: %s", f, re, bytes.TrimSpace(b))
			}
			if errs := doc.validate(back, node, def); len(errs) > 0 {
				t.Errorf("%s: re-encoded value violates schema: %v", f, errs)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d examples checked", n)
	}
}

func TestEnumsMatchSchema(t *testing.T) {
	doc := loadSchema(t)
	// every generated Go enum's value list must equal the schema's list, in order.
	checks := map[string][]string{
		"SessionStatus": toStrings(contract.SessionStatusValues), "PermissionState": toStrings(contract.PermissionStateValues),
		"ReleaseReason": toStrings(contract.ReleaseReasonValues), "DecisionKind": toStrings(contract.DecisionKindValues),
		"AlertRoute": toStrings(contract.AlertRouteValues), "Scope": toStrings(contract.ScopeValues),
	}
	for name, got := range checks {
		var want []string
		for _, v := range doc.Defs[name]["enum"].([]any) {
			want = append(want, v.(string))
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %v want %v", name, got, want)
		}
	}
	if !contract.SessionStatusAwaitingPermission.Valid() || contract.SessionStatus("bogus").Valid() {
		t.Error("Valid() misbehaves")
	}
}

func toStrings[T ~string](in []T) []string {
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = string(v)
	}
	return out
}

func TestEventTypeRegistryMatchesSchema(t *testing.T) {
	doc := loadSchema(t)
	if len(contract.EventTypes) != len(doc.EventTypes) {
		t.Fatalf("registry has %d types, schema %d", len(contract.EventTypes), len(doc.EventTypes))
	}
	var names []string
	for name, info := range doc.EventTypes {
		names = append(names, name)
		got, ok := contract.EventTypes[name]
		if !ok {
			t.Errorf("event type %s not generated", name)
			continue
		}
		if got.DataDef != info.Data || string(got.DefaultSeverity) != info.Severity {
			t.Errorf("%s: registry %v != schema %v", name, got, info)
		}
		if got.Data != contract.Types[info.Data] {
			t.Errorf("%s: data type mismatch", name)
		}
	}
	sort.Strings(names)
	// the spec's §9.2 table, verbatim.
	for _, want := range []string{"session.started", "tool.started", "permission.requested", "permission.delivered", "permission.outcome",
		"permission.released", "permission.abandoned", "mode.changed", "attention.needed", "context.compacted", "device.signature_rejected", "liveactivity.ended"} {
		if _, ok := contract.EventTypes[want]; !ok {
			t.Errorf("spec event type %s missing", want)
		}
	}
}

func TestTimeWireFormat(t *testing.T) {
	ts := contract.FromTime(time.Date(2026, 10, 5, 8, 41, 2, 113_456_789, time.FixedZone("x", 3600)))
	b, _ := json.Marshal(ts)
	if string(b) != `"2026-10-05T07:41:02.113Z"` {
		t.Fatalf("got %s", b)
	}
	var back contract.Time
	for _, in := range []string{`"2026-10-05T07:41:02.113Z"`, `"2026-10-05T07:41:02Z"`, `"2026-10-05T08:41:02.113456+01:00"`} {
		if err := json.Unmarshal([]byte(in), &back); err != nil {
			t.Fatalf("%s: %v", in, err)
		}
	}
	if err := json.Unmarshal([]byte(`"yesterday"`), &back); err == nil {
		t.Fatal("expected error")
	}
	if got := contract.FromMillis(1759650000123); got.UnixMilli() != 1759650000123 {
		t.Fatal("millis round trip")
	}
}
