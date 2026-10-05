package sessions_test

import (
	"encoding/json"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
)

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

func ipcFrame(event string, raw []byte, mono int64, pid int) ipc.Frame {
	ts := contract.FromTime(time.Now())
	start := int64(1000)
	return ipc.Frame{V: 1, Type: contract.IPCFrameTypeHook, Event: &event, Raw: raw, ShimTS: &ts, ShimMono: &mono, PPID: &pid, PPIDStart: &start}
}

func ipcMeta(f ipc.Frame, at time.Time) ipc.Meta { return ipc.MetaOf(f, at) }
