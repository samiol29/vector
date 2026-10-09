package config

import (
	"fmt"
	"path/filepath"

	"github.com/samiol29/vector/internal/ipc"
)

// Paths are where the daemon keeps things (§18.2): everything under $VECTOR_HOME except an explicit config path and
// socket.
type Paths struct {
	Home     string
	Config   string
	DB       string
	Socket   string
	Spool    string
	Logs     string
	Settings string // phone-edited settings overlay
	Secrets  string // the pre-Keychain plaintext push-key directory; `vector install` migrates it into the Keychain and removes it
}

// Env is the environment lookup (os.Getenv in production).
type Env func(key string) string

// ResolvePaths applies VECTOR_HOME, VECTOR_CONFIG and VECTOR_SOCKET.
func ResolvePaths(env Env) (Paths, error) {
	home := ipc.Home(ipc.Env(env))
	p := Paths{Home: home, Config: filepath.Join(home, "config.toml"), DB: filepath.Join(home, "vector.db"), Spool: ipc.SpoolDir(ipc.Env(env)),
		Logs: filepath.Join(home, "logs"), Settings: filepath.Join(home, "settings.json"), Secrets: filepath.Join(home, "secrets")}
	if c := env("VECTOR_CONFIG"); c != "" {
		p.Config = c
	}
	sock, err := ipc.SocketPath(ipc.Env(env))
	if err != nil {
		return p, err
	}
	p.Socket = sock
	return p, nil
}

// RuntimeOptions are the environment switches of §18.2.
type RuntimeOptions struct {
	LogLevel         string // debug | info | warn
	DevInsecureLocal bool
	DebugShim        bool
	// DevPresence is "away" or "active" and replaces the HID idle reading (end-to-end tests drive the hold rules without a person at the
	// keyboard). Like DevInsecureLocal it does not exist in release builds.
	DevPresence string
	// DevMemorySecrets keeps push keys in memory instead of the Keychain (end-to-end tests must not write to the login Keychain). Not in release builds.
	DevMemorySecrets bool
}

// ParseRuntime reads the switches. VECTOR_DEV_INSECURE_LOCAL=1 skips the Tailscale header check on loopback for the
// iOS Simulator; it is refused if `listen` is not loopback (ValidateListen already guarantees that for any accepted
// config) and in release builds, which this function enforces through releaseBuild.
func ParseRuntime(env Env) (RuntimeOptions, error) {
	o := RuntimeOptions{LogLevel: env("VECTOR_LOG_LEVEL"), DebugShim: env("VECTOR_DEBUG") != ""}
	switch o.LogLevel {
	case "", "debug", "info", "warn":
	default:
		return o, fmt.Errorf("config: VECTOR_LOG_LEVEL must be debug, info or warn, not %q", o.LogLevel)
	}
	if v := env("VECTOR_DEV_PRESENCE"); v != "" {
		if releaseBuild {
			return o, fmt.Errorf("config: VECTOR_DEV_PRESENCE is refused in release builds")
		}
		if v != "away" && v != "active" {
			return o, fmt.Errorf("config: VECTOR_DEV_PRESENCE must be away or active, not %q", v)
		}
		o.DevPresence = v
	}
	if env("VECTOR_DEV_MEMORY_SECRETS") == "1" {
		if releaseBuild {
			return o, fmt.Errorf("config: VECTOR_DEV_MEMORY_SECRETS is refused in release builds")
		}
		o.DevMemorySecrets = true
	}
	if env("VECTOR_DEV_INSECURE_LOCAL") == "1" {
		if releaseBuild {
			return o, fmt.Errorf("config: VECTOR_DEV_INSECURE_LOCAL is refused in release builds")
		}
		o.DevInsecureLocal = true
	}
	return o, nil
}
