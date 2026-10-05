package ipc_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/iotest"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
)

func hookFrame(event string, raw string) ipc.Frame {
	ts := contract.FromTime(time.Date(2026, 10, 5, 8, 41, 2, 113e6, time.UTC))
	mono, ppid, start := int64(123456789), 4242, int64(1759650000000000)
	bridge := "session_01Ug"
	return ipc.Frame{V: ipc.ProtocolVersion, Type: contract.IPCFrameTypeHook, Event: &event, ShimTS: &ts, ShimMono: &mono,
		PPID: &ppid, PPIDStart: &start, BridgeSessionID: &bridge, Raw: json.RawMessage(raw)}
}

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	in := hookFrame("PreToolUse", `{"session_id":"s1","tool_name":"Bash"}`)
	if err := ipc.WriteFrame(&buf, in); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasSuffix(buf.Bytes(), []byte("\n")) || bytes.Count(buf.Bytes(), []byte("\n")) != 1 {
		t.Fatalf("frame must be exactly one line: %q", buf.String())
	}
	out, err := ipc.NewReader(&buf).ReadFrame()
	if err != nil {
		t.Fatal(err)
	}
	if *out.Event != "PreToolUse" || string(out.Raw) != `{"session_id":"s1","tool_name":"Bash"}` || *out.PPID != 4242 {
		t.Fatalf("round trip mismatch: %+v", out)
	}
	m := ipc.MetaOf(out, time.Unix(1, 0))
	if m.BridgeSessionID != "session_01Ug" || m.PPID != 4242 || m.ShimMono != 123456789 || m.ShimTS.UnixMilli() != in.ShimTS.UnixMilli() {
		t.Fatalf("meta %+v", m)
	}
}

func TestReaderHandlesManyFramesAndByteAtATimeDelivery(t *testing.T) {
	var buf bytes.Buffer
	for i := 0; i < 50; i++ {
		_ = ipc.WriteFrame(&buf, hookFrame("PostToolUse", `{"i":`+strings.Repeat("1", i%5+1)+`}`))
		buf.WriteString("\n") // blank lines are tolerated
	}
	r := ipc.NewReader(iotest.OneByteReader(&buf))
	n := 0
	for {
		_, err := r.ReadFrame()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		n++
	}
	if n != 50 {
		t.Fatalf("read %d frames", n)
	}
}

func TestOversizeFrameIsRejectedAndReaderRecovers(t *testing.T) {
	big := hookFrame("PreToolUse", `{"x":"`+strings.Repeat("a", ipc.MaxFrameBytes)+`"}`)
	if _, err := ipc.Marshal(big); !errors.Is(err, ipc.ErrFrameTooLarge) {
		t.Fatalf("Marshal: %v", err)
	}
	var buf bytes.Buffer
	buf.WriteString(`{"v":1,"type":"hook","event":"PreToolUse","raw":{"x":"` + strings.Repeat("a", ipc.MaxFrameBytes+10) + `"}}` + "\n")
	_ = ipc.WriteFrame(&buf, hookFrame("Stop", `{"ok":true}`))
	r := ipc.NewReader(&buf)
	if _, err := r.ReadFrame(); !errors.Is(err, ipc.ErrFrameTooLarge) {
		t.Fatalf("want ErrFrameTooLarge, got %v", err)
	}
	f, err := r.ReadFrame()
	if err != nil || *f.Event != "Stop" {
		t.Fatalf("reader did not recover: %v %+v", err, f)
	}
}

func TestExactlyAtLimitIsAccepted(t *testing.T) {
	skeleton, _ := json.Marshal(hookFrame("PreToolUse", `{"x":""}`))
	pad := ipc.MaxFrameBytes - 1 - len(skeleton)
	f := hookFrame("PreToolUse", `{"x":"`+strings.Repeat("a", pad)+`"}`)
	b, err := ipc.Marshal(f)
	if err != nil || len(b) != ipc.MaxFrameBytes {
		t.Fatalf("len=%d err=%v", len(b), err)
	}
	if _, err := ipc.NewReader(bytes.NewReader(b)).ReadFrame(); err != nil {
		t.Fatal(err)
	}
}

func TestTruncatedFinalLineIsDropped(t *testing.T) {
	r := ipc.NewReader(strings.NewReader(`{"v":1,"type":"hook","event":"Sto`))
	if _, err := r.ReadFrame(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("got %v", err)
	}
	if _, err := ipc.NewReader(strings.NewReader("")).ReadFrame(); !errors.Is(err, io.EOF) {
		t.Fatalf("clean EOF: %v", err)
	}
}

func TestMalformedFramesAreRejectedWithoutKillingTheStream(t *testing.T) {
	cases := map[string]error{
		"not json\n":                                         ipc.ErrMalformed,
		`{"v":1,"type":"hook","raw":{}}` + "\n":              ipc.ErrMalformed, // missing event
		`{"v":1,"type":"hook","event":"X","raw":[1]}` + "\n": ipc.ErrMalformed,
		`{"v":1,"type":"hook","event":"X"}` + "\n":           ipc.ErrMalformed, // missing raw
		`{"v":1,"type":"teleport"}` + "\n":                   ipc.ErrMalformed,
		`{"v":2,"type":"hook","event":"X","raw":{}}` + "\n":  ipc.ErrUnsupportedVersion,
		`{"type":"hook","event":"X","raw":{}}` + "\n":        ipc.ErrUnsupportedVersion, // v missing == 0
		`[]` + "\n": ipc.ErrMalformed,
	}
	for in, want := range cases {
		r := ipc.NewReader(strings.NewReader(in + `{"v":1,"type":"ping"}` + "\n"))
		if _, err := r.ReadFrame(); !errors.Is(err, want) {
			t.Errorf("%q: got %v want %v", in, err, want)
		}
		f, err := r.ReadFrame()
		if err != nil || f.Type != contract.IPCFrameTypePing {
			t.Errorf("%q: follow-up ping failed: %v", in, err)
		}
	}
}

func TestPermissionRequestFrameAndReplies(t *testing.T) {
	f := hookFrame("PermissionRequest", `{"tool_name":"Bash"}`)
	f.Type = contract.IPCFrameTypePermissionRequest
	if err := ipc.ValidateFrame(f); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	_ = ipc.WriteReply(&buf, ipc.PermissionAck(60))
	_ = ipc.WriteReply(&buf, ipc.PermissionResponse(json.RawMessage(`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny"}}}`)))
	_ = ipc.WriteReply(&buf, ipc.PermissionResponse(nil))
	_ = ipc.WriteReply(&buf, ipc.PermissionResponse(json.RawMessage(`null`)))
	_ = ipc.WriteReply(&buf, ipc.Pong("1.0.0"))
	r := ipc.NewReader(&buf)
	ack, _ := r.ReadReply()
	if ack.Type != contract.IPCReplyTypePermissionAck || *ack.HoldSeconds != 60 {
		t.Fatalf("ack %+v", ack)
	}
	resp, _ := r.ReadReply()
	if resp.Type != contract.IPCReplyTypePermissionResponse || !strings.Contains(string(resp.Output), `"behavior":"deny"`) {
		t.Fatalf("resp %+v", resp)
	}
	for i := 0; i < 2; i++ { // both nil and literal null mean "no decision": output omitted
		none, _ := r.ReadReply()
		if none.Output != nil {
			t.Fatalf("no-decision reply must omit output, got %s", none.Output)
		}
	}
	pong, _ := r.ReadReply()
	if pong.Type != contract.IPCReplyTypePong || *pong.DaemonVersion != "1.0.0" {
		t.Fatalf("pong %+v", pong)
	}
	if _, err := ipc.NewReader(strings.NewReader(`{"v":1,"type":"nope"}` + "\n")).ReadReply(); !errors.Is(err, ipc.ErrMalformed) {
		t.Fatalf("got %v", err)
	}
}

func TestRealHookFixturesFitInFrames(t *testing.T) {
	files, _ := filepath.Glob("../../test/fixtures/hooks/*.*.json")
	if len(files) < 15 {
		t.Fatalf("only %d fixtures", len(files))
	}
	for _, p := range files {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if json.Unmarshal(raw, &obj) != nil {
			t.Fatalf("%s is not an object", p)
		}
		ev, _ := obj["hook_event_name"].(string)
		if ev == "" {
			t.Fatalf("%s lacks hook_event_name", p)
		}
		var buf bytes.Buffer
		if err := ipc.WriteFrame(&buf, hookFrame(ev, string(raw))); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		out, err := ipc.NewReader(&buf).ReadFrame()
		if err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		var a, b any
		_ = json.Unmarshal(raw, &a)
		_ = json.Unmarshal(out.Raw, &b)
		if !jsonEqual(a, b) {
			t.Fatalf("%s: raw changed in transit", p)
		}
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return bytes.Equal(x, y)
}

func FuzzReadFrame(f *testing.F) {
	for _, s := range []string{`{"v":1,"type":"ping"}` + "\n", `{"v":1,"type":"hook","event":"Stop","raw":{}}` + "\n", "\n\n", `{`, `{"v":1,"type":"hook","event":"x","raw":{"a":[1,2,{"b":null}]}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		r := ipc.NewReader(bytes.NewReader(data))
		for i := 0; i < 1000; i++ {
			fr, err := r.ReadFrame()
			if err != nil {
				if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
					return
				}
				continue
			}
			if verr := ipc.ValidateFrame(fr); verr != nil {
				t.Fatalf("ReadFrame returned an invalid frame: %v", verr)
			}
		}
	})
}
