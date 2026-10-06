package checks_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
)

func proj(cs ...checks.CheckConfig) []checks.ProjectConfig {
	return []checks.ProjectConfig{{Path: "/tmp/mil", Name: "MIL", Checks: cs}}
}

func TestLoadValid(t *testing.T) {
	defs, err := checks.Load([]checks.ProjectConfig{
		{Path: "/tmp/mil", Name: "MIL", Checks: []checks.CheckConfig{
			{Name: "test", Kind: "test", Argv: []string{"npm", "test", "--silent"}, TimeoutS: 600},
			{Name: "typecheck", Kind: "typecheck", Argv: []string{"npx", "tsc", "--noEmit"}, TimeoutS: 300, RemoteTrigger: ptr(false)},
			{Name: "custom", Argv: []string{"/usr/local/bin/mycheck", "; not a shell", "$(x)"}, TimeoutS: 1},
		}},
		{Path: "/tmp/other", Name: "Other 2", Checks: []checks.CheckConfig{{Name: "test", Kind: "build", Argv: []string{"make"}, TimeoutS: 3600}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(defs) != 4 || defs[0].ID != "MIL/test" || !defs[0].RemoteTrigger || defs[1].RemoteTrigger || defs[2].Kind != contract.CheckKindOther || defs[3].ID != "Other 2/test" {
		t.Fatalf("%+v", defs)
	}
	if defs[0].Hash == "" || defs[0].Hash == defs[1].Hash {
		t.Fatal("hash")
	}
	again, _ := checks.Load(proj(checks.CheckConfig{Name: "test", Kind: "test", Argv: []string{"npm", "test", "--silent"}, TimeoutS: 600}))
	if again[0].Hash != defs[0].Hash {
		t.Fatal("the hash must be stable")
	}
	if _, err := checks.Load(nil); err != nil {
		t.Fatal("an empty configuration is valid")
	}
}

func TestLoadRejectsInvalidConfigurationInFull(t *testing.T) {
	cases := map[string]checks.CheckConfig{
		"empty name":              {Name: "", Argv: []string{"make"}, TimeoutS: 5},
		"slash in name":           {Name: "a/b", Argv: []string{"make"}, TimeoutS: 5},
		"name with space":         {Name: "a b", Argv: []string{"make"}, TimeoutS: 5},
		"name starting with dot":  {Name: ".x", Argv: []string{"make"}, TimeoutS: 5},
		"unknown kind":            {Name: "x", Kind: "deploy", Argv: []string{"make"}, TimeoutS: 5},
		"zero timeout":            {Name: "x", Argv: []string{"make"}},
		"negative timeout":        {Name: "x", Argv: []string{"make"}, TimeoutS: -1},
		"huge timeout":            {Name: "x", Argv: []string{"make"}, TimeoutS: 3601},
		"no argv":                 {Name: "x", TimeoutS: 5},
		"empty executable":        {Name: "x", Argv: []string{""}, TimeoutS: 5},
		"relative executable":     {Name: "x", Argv: []string{"./run.sh"}, TimeoutS: 5},
		"parent-relative":         {Name: "x", Argv: []string{"../run.sh"}, TimeoutS: 5},
		"subdir-relative":         {Name: "x", Argv: []string{"bin/run"}, TimeoutS: 5},
		"unclean absolute":        {Name: "x", Argv: []string{"/usr/bin/../bin/x"}, TimeoutS: 5},
		"space in executable":     {Name: "x", Argv: []string{"npm test"}, TimeoutS: 5},
		"semicolon in executable": {Name: "x", Argv: []string{"npm;id"}, TimeoutS: 5},
		"substitution":            {Name: "x", Argv: []string{"$(id)"}, TimeoutS: 5},
		"backtick":                {Name: "x", Argv: []string{"`id`"}, TimeoutS: 5},
		"sh":                      {Name: "x", Argv: []string{"sh", "-c", "npm test && npm lint"}, TimeoutS: 5},
		"absolute bash":           {Name: "x", Argv: []string{"/bin/bash", "-lc", "x"}, TimeoutS: 5},
		"zsh":                     {Name: "x", Argv: []string{"zsh", "-c", "x"}, TimeoutS: 5},
		"env wrapper":             {Name: "x", Argv: []string{"env", "sh"}, TimeoutS: 5},
		"sudo":                    {Name: "x", Argv: []string{"sudo", "make"}, TimeoutS: 5},
		"nul in argument":         {Name: "x", Argv: []string{"make", "a\x00b"}, TimeoutS: 5},
		"oversize argument":       {Name: "x", Argv: []string{"make", strings.Repeat("a", 5000)}, TimeoutS: 5},
		"too many arguments":      {Name: "x", Argv: append([]string{"make"}, make([]string, 70)...), TimeoutS: 5},
	}
	for name, c := range cases {
		defs, err := checks.Load(proj(c))
		var ce *checks.ConfigError
		if err == nil || !errors.As(err, &ce) || defs != nil {
			t.Errorf("%s: accepted (%v)", name, err)
		}
	}
	// project-level problems, and everything wrong is reported together
	_, err := checks.Load([]checks.ProjectConfig{
		{Path: "relative", Name: "A", Checks: []checks.CheckConfig{{Name: "t", Argv: []string{"make"}, TimeoutS: 5}}},
		{Path: "/tmp/b", Name: "bad/name"},
		{Path: "/tmp/c", Name: "A"},
		{Path: "/tmp/../d", Name: "D"},
		{Path: "/tmp/e", Name: "E", Checks: []checks.CheckConfig{{Name: "t", Argv: []string{"make"}, TimeoutS: 5}, {Name: "t", Argv: []string{"make"}, TimeoutS: 5}}},
	})
	var ce *checks.ConfigError
	if !errors.As(err, &ce) || len(ce.Problems) < 5 {
		t.Fatalf("%v", err)
	}
	for _, want := range []string{"clean absolute path", "duplicate project name", "duplicate check id E/t", "name must be"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q in %v", want, err)
		}
	}
}

func TestArgumentsAreData(t *testing.T) {
	// metacharacters are fine as ARGUMENTS: they are never interpreted
	hostile := []string{";", "&&", "|", "$(touch x)", "`id`", "../../etc/passwd", "/etc/shadow", "--exec=sh", "A=B", "*", "~", "\n"}
	if _, err := checks.Load(proj(checks.CheckConfig{Name: "x", Argv: append([]string{"/usr/bin/true"}, hostile...), TimeoutS: 5})); err != nil {
		t.Fatal(err)
	}
}

func TestParseEnv(t *testing.T) {
	got := checks.ParseEnv([]byte("PATH=/a:/b\nHOME=/h\nMULTI=line1\n  continuation with = sign\nBAD LINE\n=novalue\n1X=y\nPATH=/c:/d\nEMPTY=\nUTF=é\n"))
	want := []string{"PATH=/c:/d", "HOME=/h", "MULTI=line1", "EMPTY=", "UTF=é"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Fatalf("%q", got)
	}
}

func FuzzLoadArgv(f *testing.F) {
	f.Add("make", "test")
	f.Add("/bin/sh", "-c")
	f.Add("../x", "\x00")
	f.Fuzz(func(t *testing.T, exe, arg string) {
		defs, err := checks.Load(proj(checks.CheckConfig{Name: "x", Argv: []string{exe, arg}, TimeoutS: 5}))
		if err == nil {
			if len(defs) != 1 || defs[0].Argv[0] != exe {
				t.Fatal("accepted definition differs")
			}
			for _, bad := range []string{" ", ";", "|", "&", "$", "`", "\n", "\x00", "(", ")"} {
				if strings.Contains(exe, bad) {
					t.Fatalf("executable %q with %q accepted", exe, bad)
				}
			}
			if exe == "." || exe == ".." || (strings.Contains(exe, "/") && !strings.HasPrefix(exe, "/")) {
				t.Fatalf("relative executable %q accepted", exe)
			}
		}
	})
}

func FuzzParseEnv(f *testing.F) {
	f.Add([]byte("A=b\nC=d"))
	f.Fuzz(func(t *testing.T, in []byte) {
		for _, kv := range checks.ParseEnv(in) {
			if !strings.Contains(kv, "=") || strings.ContainsRune(kv, 0) {
				t.Fatalf("%q", kv)
			}
		}
	})
}

func TestCaptureLoginEnvUsesTheFixedCommand(t *testing.T) {
	var got []string
	env, err := checks.CaptureLoginEnv(bg, func(_ ctxT, argv []string) ([]byte, error) {
		got = argv
		return []byte("PATH=/opt/homebrew/bin:/usr/bin\nHOME=/Users/o\n"), nil
	})
	if err != nil || strings.Join(got, " ") != "/bin/zsh -lc env" || len(env) != 2 {
		t.Fatalf("%v %v %v", got, env, err)
	}
	if _, err := checks.CaptureLoginEnv(bg, func(ctxT, []string) ([]byte, error) { return nil, errors.New("no zsh") }); err == nil {
		t.Fatal("failure must be reported so the caller can fall back")
	}
}
