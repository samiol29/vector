//go:build !release

package apns

import "github.com/samiol29/vector/internal/contract"

// FakeURL returns the test endpoint named by VECTOR_APNS_FAKE_URL (§18.2) for every environment. It exists only in
// non-release builds.
func FakeURL(getenv func(string) string) func(contract.PushEnvironment) string {
	u := getenv("VECTOR_APNS_FAKE_URL")
	if u == "" {
		return nil
	}
	return func(contract.PushEnvironment) string { return u }
}
