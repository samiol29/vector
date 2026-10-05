//go:build darwin

package ipc

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// ProcessStartUS returns the start time of pid in unix microseconds from kinfo_proc (§5.3 ppid_start,
// §6.3 PID-reuse guard).
func ProcessStartUS(pid int) (int64, error) {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0, err
	}
	return kp.Proc.P_starttime.Sec*1_000_000 + int64(kp.Proc.P_starttime.Usec), nil
}

// MonotonicNS returns nanoseconds from a monotonic clock that keeps ordering across processes on this boot
// (§5.3 shim_mono). It stops during sleep, which is fine: it is only ever compared within one boot.
func MonotonicNS() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_UPTIME_RAW, &ts); err != nil {
		return 0
	}
	return ts.Sec*1_000_000_000 + ts.Nsec
}

// PeerCred is the identity of the process on the other end of a Unix socket connection.
type PeerCred struct {
	UID uint32
	PID int
}

// PeerOf reads LOCAL_PEERCRED (and LOCAL_PEERPID) from the connection (§11.2: same-UID check).
func PeerOf(c *net.UnixConn) (PeerCred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return PeerCred{}, err
	}
	var pc PeerCred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, e := unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
		if e != nil {
			serr = fmt.Errorf("LOCAL_PEERCRED: %w", e)
			return
		}
		pc.UID = cred.Uid
		if pid, e := unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID); e == nil {
			pc.PID = pid
		}
	}); err != nil {
		return PeerCred{}, err
	}
	return pc, serr
}
