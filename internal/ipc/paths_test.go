package ipc_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/ipc"
)

func envOf(m map[string]string) ipc.Env { return func(k string) string { return m[k] } }

func TestSocketPathResolution(t *testing.T) {
	home, _ := os.UserHomeDir()
	got, err := ipc.SocketPath(envOf(nil))
	want := filepath.Join(home, "Library", "Application Support", "Vector", "vector.sock")
	if err != nil || got != want || len(got) > ipc.MaxSocketPath {
		t.Fatalf("default: %q %v (want %q)", got, err, want)
	}
	if p, _ := ipc.SocketPath(envOf(map[string]string{"VECTOR_HOME": "/tmp/h"})); p != "/tmp/h/vector.sock" {
		t.Fatalf("VECTOR_HOME: %q", p)
	}
	if p, _ := ipc.SocketPath(envOf(map[string]string{"VECTOR_SOCKET": "/tmp/x.sock", "VECTOR_HOME": "/tmp/h"})); p != "/tmp/x.sock" {
		t.Fatalf("VECTOR_SOCKET wins: %q", p)
	}
	if _, err := ipc.SocketPath(envOf(map[string]string{"VECTOR_SOCKET": "/tmp/" + strings.Repeat("x", 100)})); err == nil {
		t.Fatal("explicit over-long socket accepted")
	}
	long, err := ipc.SocketPath(envOf(map[string]string{"VECTOR_HOME": "/tmp/" + strings.Repeat("deep/", 30)}))
	if err != nil || len(long) > ipc.MaxSocketPath || !strings.HasSuffix(long, "/vector.sock") {
		t.Fatalf("long home must fall back to a short per-user path: %q %v", long, err)
	}
	if again, _ := ipc.SocketPath(envOf(map[string]string{"VECTOR_HOME": "/tmp/" + strings.Repeat("deep/", 30)})); again != long {
		t.Fatal("fallback must be deterministic so shim and daemon agree")
	}
	if d := ipc.SpoolDir(envOf(map[string]string{"VECTOR_HOME": "/tmp/h"})); d != "/tmp/h/spool" {
		t.Fatalf("spool dir %q", d)
	}
}
