package store

import (
	"context"
	"database/sql"
	"errors"

	"github.com/samiol29/vector/internal/contract"
)

// ---------------------------------------------------------------- apns_registrations

// APNsRegistration is a device token the app registered (route `apns` only; empty on the free team).
type APNsRegistration struct {
	ID                string
	DeviceID          string
	Kind              string // alert | la_push_to_start | la_update
	Token             string // hex
	Environment       contract.PushEnvironment
	Topic             string
	LiveActivityID    *string // for la_update
	CreatedAt         int64
	LastSuccessAt     *int64
	LastError         *string
	FailureCount      int
	InvalidatedAt     *int64
	InvalidatedReason *string
}

type apnsRegs struct{}

// APNsRegistrations is the apns_registrations repository.
var APNsRegistrations apnsRegs

const apnsCols = `id,device_id,kind,token,environment,topic,live_activity_id,created_at,last_success_at,last_error,failure_count,invalidated_at,invalidated_reason`

func scanAPNs(s interface{ Scan(...any) error }) (APNsRegistration, error) {
	var r APNsRegistration
	var la, lastErr, ir sql.NullString
	var ok, inv sql.NullInt64
	var env string
	err := s.Scan(&r.ID, &r.DeviceID, &r.Kind, &r.Token, &env, &r.Topic, &la, &r.CreatedAt, &ok, &lastErr, &r.FailureCount, &inv, &ir)
	r.Environment, r.LiveActivityID, r.LastSuccessAt, r.LastError, r.InvalidatedAt, r.InvalidatedReason = contract.PushEnvironment(env), pstr(la), pint(ok), pstr(lastErr), pint(inv), pstr(ir)
	return r, err
}

// Register stores a token, superseding the device's previous active token of the same kind (and, for
// live-activity update tokens, of the same activity). Re-registering the identical token is a no-op that
// returns the existing row, so the app can register on every launch.
func (apnsRegs) Register(ctx context.Context, q Querier, r APNsRegistration, at int64) (APNsRegistration, error) {
	existing, err := scanAPNs(q.QueryRowContext(ctx, `SELECT `+apnsCols+` FROM apns_registrations WHERE device_id=? AND kind=? AND token=? AND invalidated_at IS NULL`, r.DeviceID, r.Kind, r.Token))
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return r, err
	}
	if r.LiveActivityID != nil {
		_, err = q.ExecContext(ctx, `UPDATE apns_registrations SET invalidated_at=?, invalidated_reason='superseded' WHERE device_id=? AND kind=? AND live_activity_id=? AND invalidated_at IS NULL`, at, r.DeviceID, r.Kind, *r.LiveActivityID)
	} else {
		_, err = q.ExecContext(ctx, `UPDATE apns_registrations SET invalidated_at=?, invalidated_reason='superseded' WHERE device_id=? AND kind=? AND invalidated_at IS NULL`, at, r.DeviceID, r.Kind)
	}
	if err != nil {
		return r, err
	}
	r.CreatedAt = at
	_, err = q.ExecContext(ctx, `INSERT INTO apns_registrations(`+apnsCols+`) VALUES(`+placeholders(13)+`)`, r.ID, r.DeviceID, r.Kind, r.Token, string(r.Environment), r.Topic, nstr(r.LiveActivityID),
		r.CreatedAt, nint(r.LastSuccessAt), nstr(r.LastError), r.FailureCount, nint(r.InvalidatedAt), nstr(r.InvalidatedReason))
	return r, err
}

// Active lists unrevoked registrations of a device, optionally filtered by kind ("" = all kinds).
func (apnsRegs) Active(ctx context.Context, q Querier, deviceID, kind string) ([]APNsRegistration, error) {
	query := `SELECT ` + apnsCols + ` FROM apns_registrations WHERE invalidated_at IS NULL AND device_id=?`
	args := []any{deviceID}
	if kind != "" {
		query += ` AND kind=?`
		args = append(args, kind)
	}
	rows, err := q.QueryContext(ctx, query+` ORDER BY created_at, id`, args...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []APNsRegistration
	for rows.Next() {
		r, err := scanAPNs(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// Invalidate marks a registration unusable ('Unregistered', 'BadDeviceToken', 'superseded', 'device_revoked').
func (apnsRegs) Invalidate(ctx context.Context, q Querier, id, reason string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE apns_registrations SET invalidated_at=?, invalidated_reason=? WHERE id=? AND invalidated_at IS NULL`, at, reason, id)
	return err
}

// InvalidateAllForDevice invalidates every active registration of a device (revocation).
func (apnsRegs) InvalidateAllForDevice(ctx context.Context, q Querier, deviceID, reason string, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE apns_registrations SET invalidated_at=?, invalidated_reason=? WHERE device_id=? AND invalidated_at IS NULL`, at, reason, deviceID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (apnsRegs) RecordSuccess(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE apns_registrations SET last_success_at=?, last_error=NULL, failure_count=0 WHERE id=?`, at, id)
	return err
}

func (apnsRegs) RecordFailure(ctx context.Context, q Querier, id, msg string) error {
	_, err := q.ExecContext(ctx, `UPDATE apns_registrations SET last_error=?, failure_count=failure_count+1 WHERE id=?`, msg, id)
	return err
}

func (apnsRegs) DeleteInvalidatedBefore(ctx context.Context, q Querier, beforeMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM apns_registrations WHERE id IN (SELECT id FROM apns_registrations WHERE invalidated_at IS NOT NULL AND invalidated_at<? LIMIT ?)`, beforeMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- live_activities

// LiveActivity is the daemon's record of one aggregate Live Activity (§13.3).
type LiveActivity struct {
	ID           string
	DeviceID     string
	ActivityID   *string
	StartedVia   contract.StartedVia
	State        string // starting | active | ending | ended
	ContentHash  *string
	LastUpdateAt *int64
	LastPriority *int
	StartedAt    int64
	RotateAt     int64
	EndedAt      *int64
	EndReason    *string
}

type liveActivities struct{}

// LiveActivities is the live_activities repository.
var LiveActivities liveActivities

const laCols = `id,device_id,activity_id,started_via,state,content_hash,last_update_at,last_priority,started_at,rotate_at,ended_at,end_reason`

func scanLA(s interface{ Scan(...any) error }) (LiveActivity, error) {
	var a LiveActivity
	var act, hash, er sql.NullString
	var upd, prio, ended sql.NullInt64
	var via string
	err := s.Scan(&a.ID, &a.DeviceID, &act, &via, &a.State, &hash, &upd, &prio, &a.StartedAt, &a.RotateAt, &ended, &er)
	a.ActivityID, a.StartedVia, a.ContentHash, a.LastUpdateAt, a.LastPriority, a.EndedAt, a.EndReason = pstr(act), contract.StartedVia(via), pstr(hash), pint(upd), pintI(prio), pint(ended), pstr(er)
	return a, err
}

func (liveActivities) Insert(ctx context.Context, q Querier, a LiveActivity) error {
	_, err := q.ExecContext(ctx, `INSERT INTO live_activities(`+laCols+`) VALUES(`+placeholders(12)+`)`, a.ID, a.DeviceID, nstr(a.ActivityID), string(a.StartedVia), a.State, nstr(a.ContentHash),
		nint(a.LastUpdateAt), nintI(a.LastPriority), a.StartedAt, a.RotateAt, nint(a.EndedAt), nstr(a.EndReason))
	return err
}

func (liveActivities) Get(ctx context.Context, q Querier, id string) (LiveActivity, error) {
	a, err := scanLA(q.QueryRowContext(ctx, `SELECT `+laCols+` FROM live_activities WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// ActiveForDevice returns the device's current (not ended) activity.
func (liveActivities) ActiveForDevice(ctx context.Context, q Querier, deviceID string) (LiveActivity, error) {
	a, err := scanLA(q.QueryRowContext(ctx, `SELECT `+laCols+` FROM live_activities WHERE device_id=? AND state<>'ended' ORDER BY started_at DESC LIMIT 1`, deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}

// Update writes the mutable columns.
func (liveActivities) Update(ctx context.Context, q Querier, a LiveActivity) error {
	res, err := q.ExecContext(ctx, `UPDATE live_activities SET activity_id=?, state=?, content_hash=?, last_update_at=?, last_priority=? WHERE id=?`,
		nstr(a.ActivityID), a.State, nstr(a.ContentHash), nint(a.LastUpdateAt), nintI(a.LastPriority), a.ID)
	return mustAffect(res, err)
}

// End closes the activity with a reason ('idle','presence','rotate','user_dismissed','disabled','device_revoked','error').
func (liveActivities) End(ctx context.Context, q Querier, id, reason string, at int64) error {
	res, err := q.ExecContext(ctx, `UPDATE live_activities SET state='ended', ended_at=?, end_reason=? WHERE id=? AND state<>'ended'`, at, reason, id)
	return mustAffect(res, err)
}

func (liveActivities) DeleteEndedBefore(ctx context.Context, q Querier, beforeMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM live_activities WHERE id IN (SELECT id FROM live_activities WHERE state='ended' AND ended_at<? AND id NOT IN (SELECT live_activity_id FROM apns_registrations WHERE live_activity_id IS NOT NULL) LIMIT ?)`, beforeMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- notifications

// Notification is an alert Vector decided to send (or suppress), kept for dedupe and diagnostics.
type Notification struct {
	ID                  string
	Kind                string
	DedupeKey           string
	SessionID           *string
	ProjectID           *string
	PermissionRequestID *string
	Title               string
	Body                string
	CollapseID          *string
	InterruptionLevel   string // passive | active | time-sensitive
	CreatedAt           int64
	DeliveredCount      int
	FailedCount         int
	LastAPNsID          *string
	LastAPNsStatus      *int
	LastAPNsReason      *string
	SuppressedReason    *string
}

type notifications struct{}

// Notifications is the notifications repository.
var Notifications notifications

const notifCols = `id,kind,dedupe_key,session_id,project_id,permission_request_id,title,body,collapse_id,interruption_level,created_at,delivered_count,failed_count,last_apns_id,last_apns_status,last_apns_reason,suppressed_reason`

func scanNotif(s interface{ Scan(...any) error }) (Notification, error) {
	var n Notification
	var sess, proj, perm, coll, apnsID, reason, supp sql.NullString
	var status sql.NullInt64
	err := s.Scan(&n.ID, &n.Kind, &n.DedupeKey, &sess, &proj, &perm, &n.Title, &n.Body, &coll, &n.InterruptionLevel, &n.CreatedAt, &n.DeliveredCount, &n.FailedCount, &apnsID, &status, &reason, &supp)
	n.SessionID, n.ProjectID, n.PermissionRequestID, n.CollapseID, n.LastAPNsID, n.LastAPNsStatus, n.LastAPNsReason, n.SuppressedReason = pstr(sess), pstr(proj), pstr(perm), pstr(coll), pstr(apnsID), pintI(status), pstr(reason), pstr(supp)
	return n, err
}

// InsertIfNew stores n unless its dedupe_key exists; it reports whether the row was inserted.
func (notifications) InsertIfNew(ctx context.Context, q Querier, n Notification) (bool, error) {
	if n.InterruptionLevel == "" {
		n.InterruptionLevel = "active"
	}
	res, err := q.ExecContext(ctx, `INSERT INTO notifications(`+notifCols+`) VALUES(`+placeholders(17)+`) ON CONFLICT(dedupe_key) DO NOTHING`,
		n.ID, n.Kind, n.DedupeKey, nstr(n.SessionID), nstr(n.ProjectID), nstr(n.PermissionRequestID), n.Title, n.Body, nstr(n.CollapseID), n.InterruptionLevel, n.CreatedAt,
		n.DeliveredCount, n.FailedCount, nstr(n.LastAPNsID), nintI(n.LastAPNsStatus), nstr(n.LastAPNsReason), nstr(n.SuppressedReason))
	if err != nil {
		return false, err
	}
	c, err := res.RowsAffected()
	return c == 1, err
}

// RecordDelivery updates delivery counters after an APNs attempt.
func (notifications) RecordDelivery(ctx context.Context, q Querier, id string, apnsID *string, status int, reason *string, ok bool) error {
	col := "failed_count"
	if ok {
		col = "delivered_count"
	}
	_, err := q.ExecContext(ctx, `UPDATE notifications SET `+col+`=`+col+`+1, last_apns_id=COALESCE(?,last_apns_id), last_apns_status=?, last_apns_reason=? WHERE id=?`, nstr(apnsID), status, nstr(reason), id)
	return err
}

func (notifications) Suppress(ctx context.Context, q Querier, id, reason string) error {
	_, err := q.ExecContext(ctx, `UPDATE notifications SET suppressed_reason=? WHERE id=?`, reason, id)
	return err
}

func (notifications) Get(ctx context.Context, q Querier, id string) (Notification, error) {
	n, err := scanNotif(q.QueryRowContext(ctx, `SELECT `+notifCols+` FROM notifications WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return n, ErrNotFound
	}
	return n, err
}

// CountSince counts notifications of a kind created at or after sinceMs (rate limits such as daemon_crash 1/h).
func (notifications) CountSince(ctx context.Context, q Querier, kind string, sinceMs int64) (int, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT count(*) FROM notifications WHERE kind=? AND created_at>=? AND suppressed_reason IS NULL`, kind, sinceMs).Scan(&n)
	return n, err
}

func (notifications) Recent(ctx context.Context, q Querier, limit int) ([]Notification, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+notifCols+` FROM notifications ORDER BY created_at DESC, id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Notification
	for rows.Next() {
		n, err := scanNotif(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (notifications) DeleteBefore(ctx context.Context, q Querier, beforeMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM notifications WHERE id IN (SELECT id FROM notifications WHERE created_at<? LIMIT ?)`, beforeMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// LastEnded returns the device's most recently ended activity (to honour "dismissed this away episode", §13.3).
func (liveActivities) LastEnded(ctx context.Context, q Querier, deviceID string) (LiveActivity, error) {
	a, err := scanLA(q.QueryRowContext(ctx, `SELECT `+laCols+` FROM live_activities WHERE device_id=? AND state='ended' ORDER BY ended_at DESC LIMIT 1`, deviceID))
	if errors.Is(err, sql.ErrNoRows) {
		return a, ErrNotFound
	}
	return a, err
}
