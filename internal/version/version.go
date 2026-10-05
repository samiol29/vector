// Package version exposes the build version of the vector binary.
package version

import "runtime/debug"

// Version is set at link time (-ldflags "-X github.com/samiol29/vector/internal/version.Version=...").
var Version = "dev"

// Release is true for builds made with -tags release (see make release).
var Release = releaseBuild

// String returns the version, falling back to VCS info embedded by the Go toolchain.
func String() string {
	if Version != "dev" {
		return Version
	}
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && len(s.Value) >= 7 {
				return "dev-" + s.Value[:7]
			}
		}
	}
	return Version
}
