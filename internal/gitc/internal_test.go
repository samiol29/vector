package gitc

import (
	"context"
	"errors"
	"testing"
)

// Inside the package, where an Op can be forged, the runner still refuses anything but git and gh.
func TestExecRunnerRefusesForeignExecutablesAndRelativeDirs(t *testing.T) {
	r := &ExecRunner{}
	for _, bin := range []binary{"sh", "/bin/sh", "rm", "", "git;id", "../git"} {
		_, err := r.Run(context.Background(), Op{bin: bin, dir: "/tmp", args: []string{"-c", "true"}})
		if err == nil {
			t.Errorf("%q was executed", bin)
		}
	}
	if _, err := r.Run(context.Background(), Op{bin: binGit, dir: "relative", args: []string{"status"}}); err == nil {
		t.Error("a relative working directory was accepted")
	}
	if _, err := (&ExecRunner{GitPath: "/nonexistent/git"}).Run(context.Background(), opStatus("/tmp")); !errors.Is(err, ErrNotInstalled) {
		t.Errorf("%v", err)
	}
}

func TestOpAccessorsReturnCopies(t *testing.T) {
	o := opStatus("/tmp")
	a := o.Args()
	a[0] = "tampered"
	if o.Args()[0] == "tampered" {
		t.Fatal("Args exposes the Op's own slice")
	}
}
