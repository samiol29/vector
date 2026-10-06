//go:build release

package apns

import "github.com/samiol29/vector/internal/contract"

// FakeURL is refused in release builds: a release daemon only ever talks to Apple (§18.2).
func FakeURL(func(string) string) func(contract.PushEnvironment) string { return nil }
