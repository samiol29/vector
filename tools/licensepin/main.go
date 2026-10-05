// Command licensepin verifies the hand-reviewed licence overrides in deploy/licenses/pinned.json: each pinned
// module must still be at the reviewed version, its licence text must hash to the reviewed value, and its
// SPDX identifier must be on the allowlist. It prints the module paths to pass to go-licenses --ignore.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type pin struct {
	Module      string `json:"module"`
	Version     string `json:"version"`
	SPDX        string `json:"spdx"`
	LicenseFile string `json:"license_file"`
	SHA256      string `json:"sha256"`
}

var allowed = map[string]bool{"MIT": true, "BSD-2-Clause": true, "BSD-3-Clause": true, "Apache-2.0": true, "ISC": true}

func main() {
	raw, err := os.ReadFile("deploy/licenses/pinned.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var pins []pin
	if err := json.Unmarshal(raw, &pins); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	var modules []string
	failed := false
	for _, p := range pins {
		out, err := exec.CommandContext(context.Background(), "go", "list", "-m", "-f", "{{.Dir}}\t{{.Version}}", p.Module).Output()
		if err != nil {
			fmt.Fprintf(os.Stderr, "licensepin: %s is pinned but not a dependency (remove the pin): %v\n", p.Module, err)
			failed = true
			continue
		}
		dir, version, _ := strings.Cut(strings.TrimSpace(string(out)), "\t")
		b, err := os.ReadFile(filepath.Join(dir, p.LicenseFile))
		if err != nil {
			fmt.Fprintf(os.Stderr, "licensepin: %s: %v\n", p.Module, err)
			failed = true
			continue
		}
		sum := sha256.Sum256(b)
		switch {
		case !allowed[p.SPDX]:
			fmt.Fprintf(os.Stderr, "licensepin: %s: %s is not an allowed licence\n", p.Module, p.SPDX)
			failed = true
		case version != p.Version:
			fmt.Fprintf(os.Stderr, "licensepin: %s moved from reviewed %s to %s: re-review its licence and update the pin\n", p.Module, p.Version, version)
			failed = true
		case hex.EncodeToString(sum[:]) != p.SHA256:
			fmt.Fprintf(os.Stderr, "licensepin: %s: licence text changed since review: re-review and update the pin\n", p.Module)
			failed = true
		default:
			modules = append(modules, p.Module)
		}
	}
	if failed {
		os.Exit(1)
	}
	fmt.Println(strings.Join(modules, ","))
}
