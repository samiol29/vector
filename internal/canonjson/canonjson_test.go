package canonjson_test

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/canonjson"
)

type vectors struct {
	Vectors []struct{ Name, Input, Canonical, SHA256 string } `json:"vectors"`
	Errors  []struct{ Name, Input string }                    `json:"errors"`
}

func load(t testing.TB) vectors {
	t.Helper()
	b, err := os.ReadFile("../../test/fixtures/canonical/vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestSharedVectors(t *testing.T) {
	v := load(t)
	if len(v.Vectors) < 15 {
		t.Fatalf("only %d vectors", len(v.Vectors))
	}
	for _, c := range v.Vectors {
		got, err := canonjson.Canonical([]byte(c.Input))
		if err != nil || string(got) != c.Canonical {
			t.Errorf("%s:\n got %q (%v)\nwant %q", c.Name, got, err, c.Canonical)
			continue
		}
		h, _ := canonjson.Hash([]byte(c.Input))
		if h != c.SHA256 {
			t.Errorf("%s: hash %s want %s", c.Name, h, c.SHA256)
		}
	}
	for _, c := range v.Errors {
		if _, err := canonjson.Canonical([]byte(c.Input)); err == nil {
			t.Errorf("%s: accepted %q", c.Name, c.Input)
		}
	}
	if _, err := canonjson.Canonical([]byte(`{"a":1,"a":2}`)); !errors.Is(err, canonjson.ErrDuplicateKey) {
		t.Errorf("duplicate key error type: %v", err)
	}
}

func TestEquivalentInputsHashTheSame(t *testing.T) {
	a, _ := canonjson.Hash([]byte(`{"command":"ls","description":"d"}`))
	b, _ := canonjson.Hash([]byte("{\n  \"description\": \"d\",\n  \"command\": \"ls\"\n}"))
	c, _ := canonjson.Hash([]byte(`{"command":"ls","description":"e"}`))
	if a != b || a == c || !strings.HasPrefix(a, "sha256:") || len(a) != len("sha256:")+64 {
		t.Fatalf("%s %s %s", a, b, c)
	}
}

func TestDepthLimit(t *testing.T) {
	deep := strings.Repeat("[", 500) + strings.Repeat("]", 500)
	if _, err := canonjson.Canonical([]byte(deep)); err == nil {
		t.Fatal("accepted 500 levels of nesting")
	}
}

func TestIdempotent(t *testing.T) {
	for _, c := range load(t).Vectors {
		once, _ := canonjson.Canonical([]byte(c.Input))
		twice, err := canonjson.Canonical(once)
		if err != nil || string(once) != string(twice) {
			t.Errorf("%s: not idempotent: %q vs %q", c.Name, once, twice)
		}
	}
}

func FuzzCanonical(f *testing.F) {
	for _, s := range []string{`{}`, `{"b":1,"a":[1,2,{"c":null}]}`, `"x"`, `[1e400]`, "{\"\\ud800\":1}"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, in []byte) {
		once, err := canonjson.Canonical(in)
		if err != nil {
			return
		}
		twice, err := canonjson.Canonical(once)
		if err != nil || string(once) != string(twice) {
			t.Fatalf("not idempotent for %q: %q -> %q (%v)", in, once, twice, err)
		}
		if !json.Valid(once) {
			t.Fatalf("canonical output is not valid JSON: %q", once)
		}
	})
}
