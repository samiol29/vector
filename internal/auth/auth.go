// Package auth is the daemon's authentication and authorisation core (§7.3.1, §10.1, §11.2): pairing, challenge-signed
// sessions, verification of signed decisions and admin statements, re-keying, revocation and lockdown.
//
// Every state change runs in one writer job. Verification failures roll the job's writes back to a savepoint and then
// write an audit row, so rejected attempts are always recorded and never burn a challenge. The server never trusts a
// client-reported biometric result: Allow needs a signature from the approval key, which only the Secure Enclave
// produces after Face ID.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/auth/challenge"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Limits from §7.3.1 and §10.1.
const (
	ClockSkew      = 120 * time.Second
	PairingCodeTTL = 5 * time.Minute
	PairingCodeLen = 10
	PushKeyBytes   = 32
	maxNoteRunes   = 200
)

// Error is an authentication failure with its HTTP status and API error code.
type Error struct {
	Status  int
	Code    contract.ErrorCode
	Message string
}

func (e *Error) Error() string { return fmt.Sprintf("auth: %d %s: %s", e.Status, e.Code, e.Message) }

func fail(status int, code contract.ErrorCode, msg string) *Error {
	return &Error{Status: status, Code: code, Message: msg}
}

// AsError extracts an *Error.
func AsError(err error) (*Error, bool) {
	var e *Error
	ok := errors.As(err, &e)
	return e, ok
}

// SecretStore keeps per-device push keys. The daemon uses the macOS Keychain; tests use MemSecrets.
type SecretStore interface {
	Put(ref string, secret []byte) error
	Get(ref string) ([]byte, error)
	Delete(ref string) error
}

// Service implements the auth operations over a store.
type Service struct {
	st      *store.Store
	secrets SecretStore
	now     func() time.Time
}

// New builds a Service. now may be nil.
func New(st *store.Store, secrets SecretStore, now func() time.Time) *Service {
	if now == nil {
		now = time.Now
	}
	return &Service{st: st, secrets: secrets, now: now}
}

// Origin describes where a request came from, for the audit trail.
type Origin struct {
	RemoteAddr string
	TSLogin    string
}

// ---------------------------------------------------------------- audit and transaction helper

func auditResult(e *Error) string {
	switch e.Code {
	case contract.ErrorCodeBadSignature:
		return "bad_signature"
	case contract.ErrorCodeChallengeExpired:
		return "challenge_expired"
	case contract.ErrorCodeConflict:
		return "conflict"
	case contract.ErrorCodeUnauthorized, contract.ErrorCodeForbidden, contract.ErrorCodeWrongKey:
		return "denied"
	case contract.ErrorCodeInternal:
		return "error"
	}
	return "invalid"
}

// auditEntry describes one audit row.
type auditEntry struct {
	actor    string
	deviceID string
	action   string
	target   string
	detail   map[string]any
	origin   Origin
}

func (s *Service) writeAudit(ctx context.Context, q store.Querier, a auditEntry, result string) error {
	detail := "{}"
	if len(a.detail) > 0 {
		b, err := json.Marshal(a.detail)
		if err != nil {
			return err
		}
		detail = string(b)
	}
	rec := store.AuditRecord{ID: events.NewID(s.now()), At: s.now().UnixMilli(), ActorKind: a.actor, Action: a.action, Result: result, Detail: detail}
	if a.deviceID != "" {
		rec.DeviceID = &a.deviceID
	}
	if a.target != "" {
		rec.Target = &a.target
	}
	if a.origin.RemoteAddr != "" {
		rec.RemoteAddr = &a.origin.RemoteAddr
	}
	if a.origin.TSLogin != "" {
		rec.TSUserLogin = &a.origin.TSLogin
	}
	return store.Audit.Insert(ctx, q, rec)
}

// run executes fn in one writer job. fn's writes happen under a savepoint: an *Error rolls them back and the failure
// is audited; success is audited by fn itself (it knows the detail). Non-*Error errors abort the whole job.
func (s *Service) run(ctx context.Context, a *auditEntry, fn func(ctx context.Context, tx *sql.Tx) *Error) error {
	var authErr *Error
	err := s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `SAVEPOINT auth_op`); err != nil {
			return err
		}
		if e := fn(ctx, tx); e != nil {
			if _, err := tx.ExecContext(ctx, `ROLLBACK TO auth_op`); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `RELEASE auth_op`); err != nil {
				return err
			}
			authErr = e
			if e.Code == contract.ErrorCodeInternal {
				return e
			}
			a.detail = merge(a.detail, map[string]any{"code": string(e.Code), "reason": e.Message})
			return s.writeAudit(ctx, tx, *a, auditResult(e))
		}
		_, err := tx.ExecContext(ctx, `RELEASE auth_op`)
		return err
	})
	if err != nil {
		if authErr != nil && authErr.Code == contract.ErrorCodeInternal {
			return authErr
		}
		return err
	}
	if authErr != nil {
		return authErr
	}
	return nil
}

func merge(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func internal(err error) *Error {
	return fail(http.StatusInternalServerError, contract.ErrorCodeInternal, err.Error())
}

// ---------------------------------------------------------------- pairing codes

const crockford = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// NormalizeCode upper-cases a pairing code and applies Crockford's confusable mappings; ok is false if the result is
// not exactly PairingCodeLen valid characters.
func NormalizeCode(in string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToUpper(in) {
		switch r {
		case '-', ' ':
			continue
		case 'O':
			r = '0'
		case 'I', 'L':
			r = '1'
		}
		if !strings.ContainsRune(crockford, r) {
			return "", false
		}
		b.WriteRune(r)
	}
	return b.String(), b.Len() == PairingCodeLen
}

func codeHash(code string) []byte {
	sum := sha256.Sum256([]byte(code))
	return sum[:]
}

func newCode() (string, error) {
	raw := make([]byte, PairingCodeLen)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	out := make([]byte, PairingCodeLen)
	for i, b := range raw {
		out[i] = crockford[int(b)&31] // 256 is a multiple of 32: no modulo bias
	}
	return string(out), nil
}

// IssuedCode is a freshly minted pairing or re-key code, shown only on the Mac.
type IssuedCode struct {
	Code      string
	ExpiresAt time.Time
	Scopes    []contract.Scope
}

// NewPairingCode issues a pairing code and burns every earlier outstanding code (a new pairing replaces the old).
func (s *Service) NewPairingCode(ctx context.Context, scopes []contract.Scope) (IssuedCode, error) {
	if len(scopes) == 0 {
		scopes = []contract.Scope{contract.ScopeObserve, contract.ScopeApprove, contract.ScopeChecks, contract.ScopeAdmin}
	}
	for _, sc := range scopes {
		if !validScope(sc) {
			return IssuedCode{}, fmt.Errorf("auth: unknown scope %q", sc)
		}
	}
	return s.issueCode(ctx, "pair", "", scopes, true)
}

// NewRekeyCode issues a code that lets deviceID register a replacement approval key.
func (s *Service) NewRekeyCode(ctx context.Context, deviceID string) (IssuedCode, error) {
	return s.issueCode(ctx, "rekey_approval", deviceID, nil, false)
}

func validScope(sc contract.Scope) bool {
	for _, v := range contract.ScopeValues {
		if v == sc {
			return true
		}
	}
	return false
}

func (s *Service) issueCode(ctx context.Context, purpose, deviceID string, scopes []contract.Scope, replace bool) (IssuedCode, error) {
	code, err := newCode()
	if err != nil {
		return IssuedCode{}, err
	}
	now := s.now()
	sj, _ := json.Marshal(scopes)
	if scopes == nil {
		sj = []byte("[]")
	}
	pc := store.PairingCode{CodeHash: codeHash(code), Purpose: purpose, ScopesJSON: string(sj), CreatedAt: now.UnixMilli(), ExpiresAt: now.Add(PairingCodeTTL).UnixMilli()}
	if deviceID != "" {
		pc.DeviceID = &deviceID
	}
	err = s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if deviceID != "" {
			d, err := store.Devices.Get(ctx, tx, deviceID)
			if err != nil || !d.Active() {
				return fmt.Errorf("auth: device %q not found or revoked", deviceID)
			}
		}
		if replace {
			if _, err := store.PairingCodes.Invalidate(ctx, tx, now.UnixMilli()); err != nil {
				return err
			}
		}
		if err := store.PairingCodes.Insert(ctx, tx, pc); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, auditEntry{actor: "cli", deviceID: deviceID, action: "auth.code_issued", detail: map[string]any{"purpose": purpose}}, "ok")
	})
	if err != nil {
		return IssuedCode{}, err
	}
	return IssuedCode{Code: code, ExpiresAt: time.UnixMilli(pc.ExpiresAt), Scopes: scopes}, nil
}

// ---------------------------------------------------------------- pairing

const keyAlgorithm = "ecdsa-p256-sha256" // the only value the schema admits (§8)

const (
	acDevice   = "privateKeyUsage"
	acApproval = "privateKeyUsage+biometryCurrentSet"
)

func checkText(name, v string, max int) *Error {
	if v == "" || len(v) > max || strings.ContainsAny(v, "\x00\r\n") {
		return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, name+" is missing or malformed")
	}
	return nil
}

// Pair registers a new device (§10.1 POST /auth/pair). Both keys must prove possession by signing the pairing message,
// and the approval key must have been created with biometry gating.
func (s *Service) Pair(ctx context.Context, req contract.PairRequest, origin Origin) (contract.PairResponse, error) {
	var resp contract.PairResponse
	a := auditEntry{actor: "device", action: "auth.pair", origin: origin}
	err := s.run(ctx, &a, func(ctx context.Context, tx *sql.Tx) *Error {
		now := s.now()
		code, ok := NormalizeCode(req.Code)
		if !ok {
			return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "pairing code invalid")
		}
		for _, f := range []struct {
			n, v string
			max  int
		}{{"device_name", req.DeviceName, 64}, {"model", req.Model, 64}, {"os_version", req.OsVersion, 32}, {"app_version", req.AppVersion, 32}} {
			if e := checkText(f.n, f.v, f.max); e != nil {
				return e
			}
		}
		if req.DeviceKey.AccessControl != acDevice {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "device key access control must be "+acDevice)
		}
		if req.ApprovalKey.AccessControl != acApproval {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "approval key must be gated by biometryCurrentSet")
		}
		devPub, devRaw, err := devicekey.ParsePublicKeyBase64(req.DeviceKey.PublicKey)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "device key: "+err.Error())
		}
		apPub, apRaw, err := devicekey.ParsePublicKeyBase64(req.ApprovalKey.PublicKey)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "approval key: "+err.Error())
		}
		if string(devRaw) == string(apRaw) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "device and approval keys must differ")
		}
		msg := devicekey.PairingMessage(code, devRaw, apRaw)
		if !devicekey.VerifyBase64(devPub, msg, req.Proofs.DeviceSig) || !devicekey.VerifyBase64(apPub, msg, req.Proofs.ApprovalSig) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeBadSignature, "pairing proof does not verify")
		}
		pc, err := store.PairingCodes.Consume(ctx, tx, codeHash(code), "pair", now.UnixMilli())
		if err != nil {
			if errors.Is(err, store.ErrCodeInvalid) {
				return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "pairing code invalid")
			}
			return internal(err)
		}
		var scopes []contract.Scope
		if err := json.Unmarshal([]byte(pc.ScopesJSON), &scopes); err != nil || len(scopes) == 0 {
			return internal(errors.New("pairing code has no scopes"))
		}
		devID := events.NewID(now)
		pushKey := make([]byte, PushKeyBytes)
		if _, err := rand.Read(pushKey); err != nil {
			return internal(err)
		}
		ref := "push-key:" + devID
		if err := s.secrets.Put(ref, pushKey); err != nil {
			return internal(fmt.Errorf("store push key: %w", err))
		}
		model, osv, appv := req.Model, req.OsVersion, req.AppVersion
		if err := store.Devices.Insert(ctx, tx, store.Device{ID: devID, Name: req.DeviceName, Platform: "ios", Model: &model, OSVersion: &osv, AppVersion: &appv, ScopesJSON: pc.ScopesJSON, PushKeyRef: ref, PairedAt: now.UnixMilli()}); err != nil {
			_ = s.secrets.Delete(ref)
			return internal(err)
		}
		for _, k := range []struct {
			p   contract.KeyPurpose
			raw []byte
			ac  string
		}{{contract.KeyPurposeDevice, devRaw, req.DeviceKey.AccessControl}, {contract.KeyPurposeApproval, apRaw, req.ApprovalKey.AccessControl}} {
			if err := store.DeviceKeys.Insert(ctx, tx, store.DeviceKey{ID: events.NewID(now), DeviceID: devID, Purpose: k.p, Algorithm: keyAlgorithm, PublicKey: k.raw, AccessControl: k.ac, CreatedAt: now.UnixMilli()}); err != nil {
				_ = s.secrets.Delete(ref)
				return internal(err)
			}
		}
		a.deviceID = devID
		if err := s.writeAudit(ctx, tx, auditEntry{actor: "device", deviceID: devID, action: "auth.pair", detail: map[string]any{"name": req.DeviceName, "scopes": scopes}, origin: origin}, "ok"); err != nil {
			_ = s.secrets.Delete(ref)
			return internal(err)
		}
		resp = contract.PairResponse{DeviceID: devID, Scopes: scopes, PushKey: b64(pushKey)}
		return nil
	})
	return resp, err
}

// ---------------------------------------------------------------- challenges and sessions

// IssueChallenge issues a session challenge for an active device (§10.1 POST /auth/challenge). Unknown and revoked
// devices get an indistinguishable challenge that can never verify, so the endpoint does not reveal which ids exist.
func (s *Service) IssueChallenge(ctx context.Context, deviceID string, purpose contract.ChallengePurpose) (contract.Challenge, error) {
	if purpose != contract.ChallengePurposeSession {
		return contract.Challenge{}, fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "only session challenges are available unauthenticated")
	}
	now := s.now()
	var out challenge.Issued
	err := s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		bind := deviceID
		if d, err := store.Devices.Get(ctx, tx, deviceID); err != nil || !d.Active() {
			bind = "" // a pairing-shaped challenge (device NULL): never consumable by a session request
		}
		var err error
		out, err = challenge.Issue(ctx, tx, challenge.Spec{DeviceID: bind, Purpose: purpose, TTL: challenge.SessionTTL, Now: now})
		return err
	})
	if err != nil {
		return contract.Challenge{}, err
	}
	return contract.Challenge{Challenge: out.Value, ExpiresAt: contract.FromTime(out.ExpiresAt)}, nil
}

// Session verifies a device-key signature over a single-use challenge and mints a 15-minute bearer token.
func (s *Service) Session(ctx context.Context, req contract.SessionRequest, origin Origin) (contract.SessionResponse, error) {
	var resp contract.SessionResponse
	a := auditEntry{actor: "device", deviceID: req.DeviceID, action: "auth.session", origin: origin}
	err := s.run(ctx, &a, func(ctx context.Context, tx *sql.Tx) *Error {
		now := s.now()
		d, err := store.Devices.Get(ctx, tx, req.DeviceID)
		if err != nil || !d.Active() {
			return fail(http.StatusUnauthorized, contract.ErrorCodeUnauthorized, "unknown or revoked device")
		}
		key, err := store.DeviceKeys.Active(ctx, tx, d.ID, contract.KeyPurposeDevice)
		if err != nil {
			return fail(http.StatusUnauthorized, contract.ErrorCodeUnauthorized, "no active device key")
		}
		pub, err := devicekey.ParsePublicKey(key.PublicKey)
		if err != nil {
			return internal(err)
		}
		if !devicekey.VerifyBase64(pub, devicekey.SessionMessage(d.ID, req.Challenge, req.IssuedAt), req.Signature) {
			return fail(http.StatusUnauthorized, contract.ErrorCodeBadSignature, "signature does not verify")
		}
		if skew(now, req.IssuedAt) {
			return fail(http.StatusUnauthorized, contract.ErrorCodeClock, "issued_at outside the allowed clock skew")
		}
		if _, err := challenge.Consume(ctx, tx, req.Challenge, contract.ChallengePurposeSession, d.ID, "", now); err != nil {
			return challengeErr(err, http.StatusUnauthorized)
		}
		tok, exp, err := tokens.Mint(ctx, tx, d.ID, now)
		if err != nil {
			return internal(err)
		}
		_ = store.Devices.Touch(ctx, tx, d.ID, now.UnixMilli())
		_ = store.DeviceKeys.Touch(ctx, tx, key.ID, now.UnixMilli())
		resp = contract.SessionResponse{AccessToken: tok, ExpiresAt: contract.FromTime(exp)}
		if err := s.writeAudit(ctx, tx, auditEntry{actor: "device", deviceID: d.ID, action: "auth.session", origin: origin}, "ok"); err != nil {
			return internal(err)
		}
		return nil
	})
	return resp, err
}

// signedDetail is the audit form of a signed statement (§7.6): the exact bytes (base64url) and the signature, kept for
// accepted and rejected attempts alike so `vector audit verify` and the app's Audit screen can re-check them.
func signedDetail(raw []byte, sig string) map[string]any {
	if len(sig) > 512 {
		sig = sig[:512]
	}
	if len(raw) > 4096 {
		raw = raw[:4096]
	}
	return map[string]any{"statement": base64.RawURLEncoding.EncodeToString(raw), "signature": sig}
}

// Attempt is a security-relevant request the API refused before any auth operation ran (owner check, bearer, scope,
// rate limit). It is audited so probing of the daemon leaves a trace.
type Attempt struct {
	DeviceID string
	Action   string // e.g. "api.denied"
	Target   string // method and route pattern
	Result   string // denied | rate_limited
	Detail   map[string]any
	Origin   Origin
}

// RecordAttempt writes one audit row for a refused request. Callers throttle it; it never fails the request.
func (s *Service) RecordAttempt(ctx context.Context, at Attempt) error {
	return s.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		actor := "daemon"
		if at.DeviceID != "" {
			actor = "device"
		}
		return s.writeAudit(ctx, tx, auditEntry{actor: actor, deviceID: at.DeviceID, action: at.Action, target: at.Target, detail: at.Detail, origin: at.Origin}, at.Result)
	})
}
