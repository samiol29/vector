package liveactivity

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// AttributesType is the Swift ActivityAttributes type name push-to-start refers to.
const AttributesType = "VectorAttributes"

type apsStart struct {
	Timestamp      int64                             `json:"timestamp"`
	Event          string                            `json:"event"`
	ContentState   contract.LiveActivityContentState `json:"content-state"`
	AttributesType string                            `json:"attributes-type"`
	Attributes     contract.LiveActivityAttributes   `json:"attributes"`
	Alert          alertBody                         `json:"alert"`
	StaleDate      int64                             `json:"stale-date"`
	InputPushToken int                               `json:"input-push-token"`
}

type alertBody struct {
	Title string `json:"title"`
	Body  string `json:"body"`
}

type apsUpdate struct {
	Timestamp    int64                             `json:"timestamp"`
	Event        string                            `json:"event"`
	ContentState contract.LiveActivityContentState `json:"content-state"`
	StaleDate    int64                             `json:"stale-date,omitempty"`
	DismissalAt  int64                             `json:"dismissal-date,omitempty"`
}

// StartPayload is the push-to-start body (§13.3): the required alert doubles as the "you have active sessions" notice.
func StartPayload(id, macName string, a Aggregate, now time.Time) ([]byte, error) {
	return startPayload(id, macName, a, now, StaleAfter)
}

func startPayload(id, macName string, a Aggregate, now time.Time, stale time.Duration) ([]byte, error) {
	return json.Marshal(map[string]any{"aps": apsStart{Timestamp: now.Unix(), Event: "start", ContentState: a.ContentState(now), AttributesType: AttributesType,
		Attributes: contract.LiveActivityAttributes{VectorActivityID: id, MacName: macName}, Alert: alertBody{"Vector", "You have active sessions"},
		StaleDate: now.Add(stale).Unix(), InputPushToken: 1}})
}

// UpdatePayload is an update body; stale-date is always now + 6 min so a silent Mac turns the Lock Screen view stale.
func UpdatePayload(a Aggregate, now time.Time) ([]byte, error) {
	return updatePayload(a, now, StaleAfter)
}

func updatePayload(a Aggregate, now time.Time, stale time.Duration) ([]byte, error) {
	return json.Marshal(map[string]any{"aps": apsUpdate{Timestamp: now.Unix(), Event: "update", ContentState: a.ContentState(now), StaleDate: now.Add(stale).Unix()}})
}

// EndPayload ends the activity with its final state, dismissed from the Lock Screen after 15 minutes.
func EndPayload(a Aggregate, now time.Time) ([]byte, error) {
	return json.Marshal(map[string]any{"aps": apsUpdate{Timestamp: now.Unix(), Event: "end", ContentState: a.ContentState(now), DismissalAt: now.Add(DismissalAfter).Unix()}})
}

// Hash identifies a content state ignoring its timestamp, so an unchanged state is not re-sent (§13.3).
func Hash(a Aggregate) string {
	cs := a.ContentState(time.Time{})
	cs.UpdatedAt = contract.Time{}
	b, _ := json.Marshal(cs)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}
