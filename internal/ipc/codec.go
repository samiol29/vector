// Package ipc is the hook <-> daemon wire protocol (§10.5): newline-delimited JSON frames over a
// 0600 Unix socket, one protocol version, a hard per-frame size cap.
//
// The frame shapes are generated from schema/vector.schema.json (IPCFrame, IPCReply) so the shim,
// daemon and tests can never disagree about them. This package adds framing, validation and limits.
//
// To keep the hook shim fast it imports only this package and the standard library (see the
// dependency test in internal/archtest).
package ipc

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

const (
	// ProtocolVersion is the only version the daemon accepts ("v":1).
	ProtocolVersion = 1
	// MaxFrameBytes is the maximum size of one NDJSON line, including the newline (§10.5).
	MaxFrameBytes = 1 << 20
)

// Errors returned by the codec. After ErrFrameTooLarge or ErrMalformed the reader is positioned at the
// start of the next line and can keep being used; after ErrUnsupportedVersion the daemon closes (§10.5).
var (
	ErrFrameTooLarge      = errors.New("ipc: frame exceeds 1 MiB")
	ErrMalformed          = errors.New("ipc: malformed frame")
	ErrUnsupportedVersion = errors.New("ipc: unsupported protocol version")
)

// Frame and Reply are the generated wire shapes.
type (
	Frame = contract.IPCFrame
	Reply = contract.IPCReply
)

// Marshal encodes one frame or reply as a single newline-terminated line, enforcing the size cap.
func Marshal(v any) ([]byte, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, fmt.Errorf("ipc: marshal: %w", err)
	}
	if len(b)+1 > MaxFrameBytes {
		return nil, ErrFrameTooLarge
	}
	return append(b, '\n'), nil
}

// WriteFrame writes a frame as one line.
func WriteFrame(w io.Writer, f Frame) error { return write(w, f) }

// WriteReply writes a reply as one line.
func WriteReply(w io.Writer, r Reply) error { return write(w, r) }

func write(w io.Writer, v any) error {
	b, err := Marshal(v)
	if err != nil {
		return err
	}
	// A single Write keeps the line atomic for the O_APPEND spool and small socket writes.
	_, err = w.Write(b)
	return err
}

// Reader reads newline-delimited frames or replies with a size cap.
type Reader struct{ br *bufio.Reader }

// NewReader wraps r.
func NewReader(r io.Reader) *Reader { return &Reader{br: bufio.NewReaderSize(r, 64<<10)} }

// readLine returns the next non-empty line without its newline. A final line without a newline (the
// writer died mid-frame) is reported as io.ErrUnexpectedEOF and dropped.
func (r *Reader) readLine() ([]byte, error) {
	for {
		var line []byte
		tooLarge := false
		for {
			chunk, err := r.br.ReadSlice('\n')
			if !tooLarge {
				if len(line)+len(chunk) > MaxFrameBytes {
					tooLarge = true
					line = nil
				} else {
					line = append(line, chunk...)
				}
			}
			if err == nil {
				break
			}
			if errors.Is(err, bufio.ErrBufferFull) {
				continue
			}
			if errors.Is(err, io.EOF) {
				if len(line) == 0 && !tooLarge {
					return nil, io.EOF
				}
				return nil, io.ErrUnexpectedEOF
			}
			return nil, err
		}
		if tooLarge {
			return nil, ErrFrameTooLarge
		}
		line = bytes.TrimRight(line, "\r\n")
		if len(bytes.TrimSpace(line)) == 0 {
			continue // tolerate blank lines
		}
		return line, nil
	}
}

// ReadFrame reads and validates the next hook -> daemon frame.
func (r *Reader) ReadFrame() (Frame, error) {
	line, err := r.readLine()
	if err != nil {
		return Frame{}, err
	}
	var f Frame
	if err := json.Unmarshal(line, &f); err != nil {
		return Frame{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if err := ValidateFrame(f); err != nil {
		return Frame{}, err
	}
	return f, nil
}

// ReadReply reads and validates the next daemon -> shim reply.
func (r *Reader) ReadReply() (Reply, error) {
	line, err := r.readLine()
	if err != nil {
		return Reply{}, err
	}
	var rp Reply
	if err := json.Unmarshal(line, &rp); err != nil {
		return Reply{}, fmt.Errorf("%w: %w", ErrMalformed, err)
	}
	if rp.V != ProtocolVersion {
		return Reply{}, fmt.Errorf("%w: %d", ErrUnsupportedVersion, rp.V)
	}
	if !rp.Type.Valid() {
		return Reply{}, fmt.Errorf("%w: unknown reply type %q", ErrMalformed, rp.Type)
	}
	return rp, nil
}

// ValidateFrame checks protocol version, type and the fields each frame type requires.
func ValidateFrame(f Frame) error {
	if f.V != ProtocolVersion {
		return fmt.Errorf("%w: %d", ErrUnsupportedVersion, f.V)
	}
	switch f.Type {
	case contract.IPCFrameTypePing:
		return nil
	case contract.IPCFrameTypeHook, contract.IPCFrameTypePermissionRequest:
		if f.Event == nil || *f.Event == "" {
			return fmt.Errorf("%w: missing event", ErrMalformed)
		}
		if len(f.Raw) == 0 || f.Raw[0] != '{' {
			return fmt.Errorf("%w: raw must be a JSON object", ErrMalformed)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown frame type %q", ErrMalformed, f.Type)
	}
}

// Meta is the shim-supplied context handed to adapters alongside the raw hook payload.
type Meta struct {
	ReceivedAt       time.Time // daemon clock when the frame was read
	ShimTS           time.Time
	ShimMono         int64 // ns since boot (ordering within a session, §6.4)
	PPID             int
	PPIDStartUS      int64
	BridgeSessionID  string // may be empty; the daemon latches it (§6.1)
	ClaudeCodeRemote string
	Truncated        bool
}

// MetaOf extracts Meta from a frame.
func MetaOf(f Frame, received time.Time) Meta {
	m := Meta{ReceivedAt: received}
	if f.ShimTS != nil {
		m.ShimTS = f.ShimTS.Time
	}
	if f.ShimMono != nil {
		m.ShimMono = *f.ShimMono
	}
	if f.PPID != nil {
		m.PPID = *f.PPID
	}
	if f.PPIDStart != nil {
		m.PPIDStartUS = *f.PPIDStart
	}
	if f.BridgeSessionID != nil {
		m.BridgeSessionID = *f.BridgeSessionID
	}
	if f.ClaudeCodeRemote != nil {
		m.ClaudeCodeRemote = *f.ClaudeCodeRemote
	}
	if f.Truncated != nil {
		m.Truncated = *f.Truncated
	}
	return m
}

// PermissionAck is the first reply to a permission_request: it tells the shim how long the daemon will
// hold, so the shim can bound its wait to hold + 5 s (hard cap 125 s, §5.3).
func PermissionAck(holdSeconds int) Reply {
	return Reply{V: ProtocolVersion, Type: contract.IPCReplyTypePermissionAck, HoldSeconds: &holdSeconds}
}

// PermissionResponse carries the hook output to print, or nil for "no decision" (native prompt).
func PermissionResponse(output json.RawMessage) Reply {
	r := Reply{V: ProtocolVersion, Type: contract.IPCReplyTypePermissionResponse}
	if len(output) > 0 && !bytes.Equal(bytes.TrimSpace(output), []byte("null")) {
		r.Output = output
	}
	return r
}

// Pong answers a ping.
func Pong(version string) Reply {
	return Reply{V: ProtocolVersion, Type: contract.IPCReplyTypePong, DaemonVersion: &version}
}
