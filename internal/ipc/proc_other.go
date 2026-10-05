//go:build !darwin

package ipc

import (
	"errors"
	"net"
	"time"
)

var errUnsupported = errors.New("ipc: macOS only")

// ProcessStartUS is unsupported off macOS (Vector's daemon is macOS-only, §3).
func ProcessStartUS(int) (int64, error) { return 0, errUnsupported }

// MonotonicNS falls back to wall-clock nanoseconds off macOS.
func MonotonicNS() int64 { return time.Now().UnixNano() }

// PeerCred mirrors the darwin type.
type PeerCred struct {
	UID uint32
	PID int
}

// PeerOf is unsupported off macOS.
func PeerOf(*net.UnixConn) (PeerCred, error) { return PeerCred{}, errUnsupported }
