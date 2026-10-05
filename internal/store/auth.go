package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"

	"github.com/samiol29/vector/internal/contract"
)

// ---------------------------------------------------------------- devices

// Device is a paired phone (§11.2). Its keys live in device_keys.
type Device struct {
	ID            string
	Name          string
	Platform      string
	AppVersion    *string
	OSVersion     *string
	Model         *string
	ScopesJSON    string // JSON array of scopes
	PushKeyRef    string // macOS Keychain item holding the 32-byte AES push key
	PairedAt      int64
	LastSeenAt    *int64
	RevokedAt     *int64
	RevokedReason *string
}

// Scopes decodes ScopesJSON.
func (d Device) Scopes() []contract.Scope {
	var s []contract.Scope
	_ = json.Unmarshal([]byte(d.ScopesJSON), &s)
	return s
}

// HasScope reports whether the device holds scope s.
func (d Device) HasScope(s contract.Scope) bool {
	for _, x := range d.Scopes() {
		if x == s {
			return true
		}
	}
	return false
}

// Active reports whether the device has not been revoked.
func (d Device) Active() bool { return d.RevokedAt == nil }

type devices struct{}

// Devices is the devices repository.
var Devices devices

const devCols = `id,name,platform,app_version,os_version,model,scopes,push_key_ref,paired_at,last_seen_at,revoked_at,revoked_reason`

func scanDevice(s interface{ Scan(...any) error }) (Device, error) {
	var d Device
	var av, ov, model, rr sql.NullString
	var seen, revoked sql.NullInt64
	err := s.Scan(&d.ID, &d.Name, &d.Platform, &av, &ov, &model, &d.ScopesJSON, &d.PushKeyRef, &d.PairedAt, &seen, &revoked, &rr)
	d.AppVersion, d.OSVersion, d.Model, d.LastSeenAt, d.RevokedAt, d.RevokedReason = pstr(av), pstr(ov), pstr(model), pint(seen), pint(revoked), pstr(rr)
	return d, err
}

func (devices) Insert(ctx context.Context, q Querier, d Device) error {
	if d.Platform == "" {
		d.Platform = "ios"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO devices(`+devCols+`) VALUES(`+placeholders(12)+`)`, d.ID, d.Name, d.Platform, nstr(d.AppVersion), nstr(d.OSVersion), nstr(d.Model),
		d.ScopesJSON, d.PushKeyRef, d.PairedAt, nint(d.LastSeenAt), nint(d.RevokedAt), nstr(d.RevokedReason))
	return err
}

func (devices) Get(ctx context.Context, q Querier, id string) (Device, error) {
	d, err := scanDevice(q.QueryRowContext(ctx, `SELECT `+devCols+` FROM devices WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return d, ErrNotFound
	}
	return d, err
}

// List returns all devices, active first.
func (devices) List(ctx context.Context, q Querier) ([]Device, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+devCols+` FROM devices ORDER BY revoked_at IS NOT NULL, paired_at DESC, id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (devices) Touch(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE devices SET last_seen_at=? WHERE id=?`, at, id)
	return err
}

// SetAppInfo records the versions the app reports.
func (devices) SetAppInfo(ctx context.Context, q Querier, id string, appVersion, osVersion *string) error {
	_, err := q.ExecContext(ctx, `UPDATE devices SET app_version=COALESCE(?,app_version), os_version=COALESCE(?,os_version) WHERE id=?`, nstr(appVersion), nstr(osVersion), id)
	return err
}

// Revoke marks the device revoked; callers also revoke its keys, tokens and registrations in the same job.
func (devices) Revoke(ctx context.Context, q Querier, id, reason string, at int64) error {
	res, err := q.ExecContext(ctx, `UPDATE devices SET revoked_at=?, revoked_reason=? WHERE id=? AND revoked_at IS NULL`, at, reason, id)
	return mustAffect(res, err)
}

// ---------------------------------------------------------------- device_keys

// DeviceKey is a Secure Enclave public key registered by the phone.
type DeviceKey struct {
	ID            string
	DeviceID      string
	Purpose       contract.KeyPurpose
	Algorithm     string
	PublicKey     []byte // X9.63 uncompressed point (65 bytes)
	AccessControl string
	CreatedAt     int64
	LastUsedAt    *int64
	RevokedAt     *int64
	RevokedReason *string
}

type deviceKeys struct{}

// DeviceKeys is the device_keys repository. Revoked keys are never deleted: old signatures must stay verifiable.
var DeviceKeys deviceKeys

const keyCols = `id,device_id,purpose,algorithm,public_key,access_control,created_at,last_used_at,revoked_at,revoked_reason`

func scanKey(s interface{ Scan(...any) error }) (DeviceKey, error) {
	var k DeviceKey
	var purpose string
	var used, revoked sql.NullInt64
	var rr sql.NullString
	err := s.Scan(&k.ID, &k.DeviceID, &purpose, &k.Algorithm, &k.PublicKey, &k.AccessControl, &k.CreatedAt, &used, &revoked, &rr)
	k.Purpose, k.LastUsedAt, k.RevokedAt, k.RevokedReason = contract.KeyPurpose(purpose), pint(used), pint(revoked), pstr(rr)
	return k, err
}

func (deviceKeys) Insert(ctx context.Context, q Querier, k DeviceKey) error {
	if k.Algorithm == "" {
		k.Algorithm = "ecdsa-p256-sha256"
	}
	_, err := q.ExecContext(ctx, `INSERT INTO device_keys(`+keyCols+`) VALUES(`+placeholders(10)+`)`, k.ID, k.DeviceID, string(k.Purpose), k.Algorithm, k.PublicKey, k.AccessControl,
		k.CreatedAt, nint(k.LastUsedAt), nint(k.RevokedAt), nstr(k.RevokedReason))
	return err
}

// Active returns the device's unrevoked key for a purpose.
func (deviceKeys) Active(ctx context.Context, q Querier, deviceID string, purpose contract.KeyPurpose) (DeviceKey, error) {
	k, err := scanKey(q.QueryRowContext(ctx, `SELECT `+keyCols+` FROM device_keys WHERE device_id=? AND purpose=? AND revoked_at IS NULL`, deviceID, string(purpose)))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

func (deviceKeys) Get(ctx context.Context, q Querier, id string) (DeviceKey, error) {
	k, err := scanKey(q.QueryRowContext(ctx, `SELECT `+keyCols+` FROM device_keys WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return k, ErrNotFound
	}
	return k, err
}

// ByDevice returns every key (including revoked) of a device, newest first.
func (deviceKeys) ByDevice(ctx context.Context, q Querier, deviceID string) ([]DeviceKey, error) {
	rows, err := q.QueryContext(ctx, `SELECT `+keyCols+` FROM device_keys WHERE device_id=? ORDER BY created_at DESC, id DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []DeviceKey
	for rows.Next() {
		k, err := scanKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (deviceKeys) Revoke(ctx context.Context, q Querier, id, reason string, at int64) error {
	res, err := q.ExecContext(ctx, `UPDATE device_keys SET revoked_at=?, revoked_reason=? WHERE id=? AND revoked_at IS NULL`, at, reason, id)
	return mustAffect(res, err)
}

// RevokeAllForDevice revokes every active key of the device and returns how many were revoked.
func (deviceKeys) RevokeAllForDevice(ctx context.Context, q Querier, deviceID, reason string, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE device_keys SET revoked_at=?, revoked_reason=? WHERE device_id=? AND revoked_at IS NULL`, at, reason, deviceID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (deviceKeys) Touch(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE device_keys SET last_used_at=? WHERE id=?`, at, id)
	return err
}

// ---------------------------------------------------------------- auth_challenges

// Challenge is a single-use nonce for a session, decision, admin action, pairing or re-key.
type Challenge struct {
	ID        string
	NonceHash []byte // SHA-256 of the 32 random bytes sent to the phone
	DeviceID  *string
	Purpose   contract.ChallengePurpose
	TargetID  *string
	CreatedAt int64
	ExpiresAt int64
	UsedAt    *int64
}

// Challenge consumption errors (the API maps them to 410 / 422, §7.3.1).
var (
	ErrChallengeUnknown  = errors.New("store: challenge unknown")
	ErrChallengeUsed     = errors.New("store: challenge already used")
	ErrChallengeExpired  = errors.New("store: challenge expired")
	ErrChallengeMismatch = errors.New("store: challenge belongs to another device, purpose or target")
)

type challenges struct{}

// Challenges is the auth_challenges repository.
var Challenges challenges

const chCols = `id,nonce_hash,device_id,purpose,target_id,created_at,expires_at,used_at`

func scanChallenge(s interface{ Scan(...any) error }) (Challenge, error) {
	var c Challenge
	var dev, target sql.NullString
	var used sql.NullInt64
	var purpose string
	err := s.Scan(&c.ID, &c.NonceHash, &dev, &purpose, &target, &c.CreatedAt, &c.ExpiresAt, &used)
	c.DeviceID, c.TargetID, c.UsedAt, c.Purpose = pstr(dev), pstr(target), pint(used), contract.ChallengePurpose(purpose)
	return c, err
}

func (challenges) Insert(ctx context.Context, q Querier, c Challenge) error {
	_, err := q.ExecContext(ctx, `INSERT INTO auth_challenges(`+chCols+`) VALUES(?,?,?,?,?,?,?,?)`, c.ID, c.NonceHash, nstr(c.DeviceID), string(c.Purpose), nstr(c.TargetID), c.CreatedAt, c.ExpiresAt, nint(c.UsedAt))
	return err
}

// ConsumeSpec says what a challenge must be bound to.
type ConsumeSpec struct {
	NonceHash []byte
	Purpose   contract.ChallengePurpose
	DeviceID  string // required unless the challenge is a pairing challenge (device NULL)
	TargetID  string // empty means the challenge must have no target
	Now       int64
}

// Consume atomically marks the challenge used if it exists, is unused, unexpired and bound exactly to
// spec. Run it in the same writer job as the action it authorises so a rolled-back action does not burn
// the challenge. On failure it reports why (unknown / used / expired / mismatch).
func (challenges) Consume(ctx context.Context, q Querier, spec ConsumeSpec) (Challenge, error) {
	var dev, target any
	devClause, targetClause := "device_id IS NULL", "target_id IS NULL"
	if spec.DeviceID != "" {
		devClause, dev = "device_id=?", spec.DeviceID
	}
	if spec.TargetID != "" {
		targetClause, target = "target_id=?", spec.TargetID
	}
	args := []any{spec.Now, spec.NonceHash, string(spec.Purpose)}
	if dev != nil {
		args = append(args, dev)
	}
	if target != nil {
		args = append(args, target)
	}
	args = append(args, spec.Now)
	c, err := scanChallenge(q.QueryRowContext(ctx, `UPDATE auth_challenges SET used_at=? WHERE nonce_hash=? AND purpose=? AND `+devClause+` AND `+targetClause+`
		AND used_at IS NULL AND expires_at>? RETURNING `+chCols, args...))
	if err == nil {
		return c, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return c, err
	}
	// Classify the failure.
	existing, gerr := scanChallenge(q.QueryRowContext(ctx, `SELECT `+chCols+` FROM auth_challenges WHERE nonce_hash=?`, spec.NonceHash))
	switch {
	case errors.Is(gerr, sql.ErrNoRows):
		return Challenge{}, ErrChallengeUnknown
	case gerr != nil:
		return Challenge{}, gerr
	case existing.Purpose != spec.Purpose || !sameStr(existing.DeviceID, spec.DeviceID) || !sameStr(existing.TargetID, spec.TargetID):
		return Challenge{}, ErrChallengeMismatch
	case existing.UsedAt != nil:
		return Challenge{}, ErrChallengeUsed
	default:
		return Challenge{}, ErrChallengeExpired
	}
}

func sameStr(p *string, s string) bool {
	if p == nil {
		return s == ""
	}
	return *p == s
}

// DeleteExpired removes challenges that expired more than graceMs ago, except those referenced by a
// permission decision (kept forever, §8).
func (challenges) DeleteExpired(ctx context.Context, q Querier, nowMs, graceMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM auth_challenges WHERE id IN (
		SELECT id FROM auth_challenges WHERE expires_at<? AND id NOT IN (SELECT challenge_id FROM permission_decisions) LIMIT ?)`, nowMs-graceMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- access_tokens

// AccessToken is a 15-minute bearer token; only its SHA-256 is stored.
type AccessToken struct {
	ID        string
	DeviceID  string
	TokenHash []byte
	CreatedAt int64
	ExpiresAt int64
	RevokedAt *int64
}

type accessTokens struct{}

// AccessTokens is the access_tokens repository.
var AccessTokens accessTokens

func (accessTokens) Insert(ctx context.Context, q Querier, t AccessToken) error {
	_, err := q.ExecContext(ctx, `INSERT INTO access_tokens(id,device_id,token_hash,created_at,expires_at,revoked_at) VALUES(?,?,?,?,?,?)`, t.ID, t.DeviceID, t.TokenHash, t.CreatedAt, t.ExpiresAt, nint(t.RevokedAt))
	return err
}

// Valid returns the token row if it is unrevoked and unexpired at now.
func (accessTokens) Valid(ctx context.Context, q Querier, hash []byte, now int64) (AccessToken, error) {
	var t AccessToken
	var revoked sql.NullInt64
	err := q.QueryRowContext(ctx, `SELECT id,device_id,token_hash,created_at,expires_at,revoked_at FROM access_tokens WHERE token_hash=? AND revoked_at IS NULL AND expires_at>?`, hash, now).
		Scan(&t.ID, &t.DeviceID, &t.TokenHash, &t.CreatedAt, &t.ExpiresAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return t, ErrNotFound
	}
	t.RevokedAt = pint(revoked)
	return t, err
}

func (accessTokens) Revoke(ctx context.Context, q Querier, id string, at int64) error {
	_, err := q.ExecContext(ctx, `UPDATE access_tokens SET revoked_at=? WHERE id=? AND revoked_at IS NULL`, at, id)
	return err
}

// RevokeAllForDevice revokes all of a device's live tokens (device revocation, lockdown).
func (accessTokens) RevokeAllForDevice(ctx context.Context, q Querier, deviceID string, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE access_tokens SET revoked_at=? WHERE device_id=? AND revoked_at IS NULL`, at, deviceID)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// RevokeAll revokes every live token (vector lockdown).
func (accessTokens) RevokeAll(ctx context.Context, q Querier, at int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE access_tokens SET revoked_at=? WHERE revoked_at IS NULL`, at)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (accessTokens) DeleteExpired(ctx context.Context, q Querier, nowMs, graceMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM access_tokens WHERE id IN (SELECT id FROM access_tokens WHERE expires_at<? LIMIT ?)`, nowMs-graceMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ---------------------------------------------------------------- pairing_codes

// PairingCode is a single-use, 5-minute code shown only on the Mac; only its hash is stored.
type PairingCode struct {
	CodeHash   []byte
	Purpose    string // pair | rekey_approval
	DeviceID   *string
	ScopesJSON string
	CreatedAt  int64
	ExpiresAt  int64
	UsedAt     *int64
}

type pairingCodes struct{}

// PairingCodes is the pairing_codes repository.
var PairingCodes pairingCodes

func (pairingCodes) Insert(ctx context.Context, q Querier, p PairingCode) error {
	_, err := q.ExecContext(ctx, `INSERT INTO pairing_codes(code_hash,purpose,device_id,scopes,created_at,expires_at,used_at) VALUES(?,?,?,?,?,?,?)`,
		p.CodeHash, p.Purpose, nstr(p.DeviceID), p.ScopesJSON, p.CreatedAt, p.ExpiresAt, nint(p.UsedAt))
	return err
}

// ErrCodeInvalid covers unknown, used, expired and wrong-purpose codes alike: the phone learns nothing
// about which, so codes cannot be probed.
var ErrCodeInvalid = errors.New("store: pairing code invalid")

// Consume atomically burns a code if it is unused, unexpired and of the given purpose.
func (pairingCodes) Consume(ctx context.Context, q Querier, hash []byte, purpose string, now int64) (PairingCode, error) {
	var p PairingCode
	var dev sql.NullString
	var used sql.NullInt64
	err := q.QueryRowContext(ctx, `UPDATE pairing_codes SET used_at=? WHERE code_hash=? AND purpose=? AND used_at IS NULL AND expires_at>?
		RETURNING code_hash,purpose,device_id,scopes,created_at,expires_at,used_at`, now, hash, purpose, now).Scan(&p.CodeHash, &p.Purpose, &dev, &p.ScopesJSON, &p.CreatedAt, &p.ExpiresAt, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return p, ErrCodeInvalid
	}
	p.DeviceID, p.UsedAt = pstr(dev), pint(used)
	return p, err
}

// Invalidate burns every outstanding code (vector lockdown, new pairing replaces old).
func (pairingCodes) Invalidate(ctx context.Context, q Querier, now int64) (int64, error) {
	res, err := q.ExecContext(ctx, `UPDATE pairing_codes SET used_at=? WHERE used_at IS NULL`, now)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (pairingCodes) DeleteExpired(ctx context.Context, q Querier, nowMs, graceMs int64, batch int) (int64, error) {
	res, err := q.ExecContext(ctx, `DELETE FROM pairing_codes WHERE code_hash IN (SELECT code_hash FROM pairing_codes WHERE expires_at<? LIMIT ?)`, nowMs-graceMs, batch)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
