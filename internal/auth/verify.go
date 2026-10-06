package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/samiol29/vector/internal/auth/challenge"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/canonjson"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

func skew(now time.Time, issuedAt int64) bool {
	d := now.Unix() - issuedAt
	if d < 0 {
		d = -d
	}
	return time.Duration(d)*time.Second > ClockSkew
}

// challengeErr maps a store challenge failure to the API error. Unknown, used and expired challenges are 410
// `challenge_expired` (fetch a new one); a challenge bound to another device, request or purpose is a client error.
func challengeErr(err error, mismatchStatus int) *Error {
	switch {
	case errors.Is(err, store.ErrChallengeMismatch):
		return fail(mismatchStatus, contract.ErrorCodeInvalid, "challenge is bound to another device, request or purpose")
	case errors.Is(err, store.ErrChallengeUnknown), errors.Is(err, store.ErrChallengeUsed), errors.Is(err, store.ErrChallengeExpired):
		return fail(http.StatusGone, contract.ErrorCodeChallengeExpired, "challenge unknown, used or expired")
	}
	return internal(err)
}

func (s *Service) activeKey(ctx context.Context, q store.Querier, deviceID string, p contract.KeyPurpose) (store.DeviceKey, *ecdsa.PublicKey, *Error) {
	k, err := store.DeviceKeys.Active(ctx, q, deviceID, p)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return k, nil, fail(http.StatusUnprocessableEntity, contract.ErrorCodeBadSignature, string(p)+" key is revoked or missing")
		}
		return k, nil, internal(err)
	}
	pub, err := devicekey.ParsePublicKey(k.PublicKey)
	if err != nil {
		return k, nil, internal(err)
	}
	return k, pub, nil
}

// ---------------------------------------------------------------- bearer authentication

// Authenticate resolves a bearer token. Failures are always tokens.ErrUnauthorized.
func (s *Service) Authenticate(ctx context.Context, token string) (tokens.Principal, error) {
	return tokens.Authenticate(ctx, s.st.Read(), token, s.now())
}

// Logout revokes the principal's current access token.
func (s *Service) Logout(ctx context.Context, p tokens.Principal) error {
	return s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.AccessTokens.Revoke(ctx, tx, p.TokenID, s.now().UnixMilli())
	})
}

// ---------------------------------------------------------------- decision challenges and verification

// IssueDecisionChallenge issues the single-use challenge returned with GET /permissions/{id} (§7.3.1 step 1): it
// expires at min(request.expires_at, now+90 s). A request that has already expired has no challenge (410).
func (s *Service) IssueDecisionChallenge(ctx context.Context, p tokens.Principal, requestID string, requestExpiresAt time.Time) (contract.Challenge, error) {
	now := s.now()
	ttl := requestExpiresAt.Sub(now)
	if ttl > challenge.DecisionMaxTTL {
		ttl = challenge.DecisionMaxTTL
	}
	if ttl <= 0 {
		return contract.Challenge{}, fail(http.StatusGone, contract.ErrorCodeGone, "request has expired")
	}
	var out challenge.Issued
	err := s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = challenge.Issue(ctx, tx, challenge.Spec{DeviceID: p.DeviceID, Purpose: contract.ChallengePurposeDecision, TargetID: requestID, TTL: ttl, Now: now})
		return err
	})
	if err != nil {
		return contract.Challenge{}, err
	}
	return contract.Challenge{Challenge: out.Value, ExpiresAt: contract.FromTime(out.ExpiresAt)}, nil
}

// DecisionInput is a POST /permissions/{id}/decision call after bearer authentication.
type DecisionInput struct {
	Principal      tokens.Principal
	RequestID      string // from the URL
	Statement      string // base64url of the signed bytes
	Signature      string // base64 DER
	Note           *string
	IdempotencyKey string
	Origin         Origin
}

// Verified is a decision whose statement, signature, challenge and bindings have all checked out.
type Verified struct {
	Statement contract.DecisionStatement
	Raw       []byte
	Sig       []byte
	Key       store.DeviceKey
	Challenge store.Challenge
	Request   store.PermissionRequest
	Note      *string
	// IdempotencyKey is the request's Idempotency-Key; the arbiter stores it on the decision row.
	IdempotencyKey string
	// Replay is true when the Idempotency-Key was seen before with the same body; Prior is the original row and
	// apply is not invoked.
	Replay bool
	Prior  store.PermissionDecision
}

// Row builds the permission_decisions row for the arbiter to insert once the hook output is known.
func (v Verified) Row(id, hookOutput, idempotencyKey string, at time.Time) store.PermissionDecision {
	return store.PermissionDecision{ID: id, RequestID: v.Request.ID, Kind: v.Statement.Kind, Note: v.Note, DeviceID: v.Statement.DeviceID, SigningKeyID: v.Key.ID,
		Statement: v.Raw, Signature: v.Sig, ChallengeID: v.Challenge.ID, HookOutput: hookOutput, DecidedAt: at.UnixMilli(), IdempotencyKey: idempotencyKey}
}

// ApplyDecision is the arbiter's part (§7.4): the compare-and-set on the request and the insert of the decision row.
// It runs in the same writer job as signature verification and challenge consumption; returning an *Error (for
// instance 409 conflict) rolls the whole job back, so a decision that loses a race does not burn its challenge.
type ApplyDecision func(ctx context.Context, tx *sql.Tx, v Verified) *Error

func allowKind(k contract.DecisionKind) bool {
	switch k {
	case contract.DecisionKindAllowOnce, contract.DecisionKindAllowSessionRule, contract.DecisionKindAllowAcceptEdits:
		return true
	}
	return false
}

// Decide implements §7.3.1 step 5 in the specified order.
func (s *Service) Decide(ctx context.Context, in DecisionInput, apply ApplyDecision) (Verified, error) {
	var out Verified
	a := auditEntry{actor: "device", deviceID: in.Principal.DeviceID, action: "permission.decision", target: in.RequestID, origin: in.Origin}
	err := s.run(ctx, &a, func(ctx context.Context, tx *sql.Tx) *Error {
		now := s.now()
		raw, err := devicekey.DecodeStatementB64URL(in.Statement)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "statement is not base64url")
		}
		a.detail = merge(a.detail, signedDetail(raw, in.Signature))
		st, err := devicekey.ParseDecisionStatement(raw)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, err.Error())
		}
		// 1. bearer belongs to the statement's device (401), 2. approve scope (403)
		if st.DeviceID != in.Principal.DeviceID {
			return fail(http.StatusUnauthorized, contract.ErrorCodeUnauthorized, "statement device does not match the bearer")
		}
		if !in.Principal.Has(contract.ScopeApprove) {
			return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "device lacks the approve scope")
		}
		// idempotent replay: same key + same device, request and statement returns the original; anything else is 422
		if in.IdempotencyKey != "" {
			prior, err := store.PermissionDecisions.ByIdempotencyKey(ctx, tx, in.IdempotencyKey)
			switch {
			case err == nil:
				if prior.DeviceID == in.Principal.DeviceID && prior.RequestID == in.RequestID && bytes.Equal(prior.Statement, raw) {
					out = Verified{Replay: true, Prior: prior, Statement: st, Raw: raw}
					return nil
				}
				return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "Idempotency-Key was used with a different request")
			case !errors.Is(err, store.ErrNotFound):
				return internal(err)
			}
		}
		// 3. key allowed for kind (422 wrong_key)
		if allowKind(st.Kind) && st.Key != contract.KeyPurposeApproval {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeWrongKey, "Allow decisions must be signed with the approval key")
		}
		// 4. signature verifies against the device's stored key for that purpose (422 bad_signature)
		key, pub, e := s.activeKey(ctx, tx, st.DeviceID, st.Key)
		if e != nil {
			return e
		}
		sig, err := base64.StdEncoding.DecodeString(in.Signature)
		if err != nil || !devicekey.Verify(pub, raw, sig) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeBadSignature, "signature does not verify")
		}
		// 5. typ/v are enforced by the parser; request_id must match the URL
		if st.RequestID != in.RequestID {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "statement request_id does not match the URL")
		}
		req, err := store.PermissionRequests.Get(ctx, tx, in.RequestID)
		if err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return fail(http.StatusNotFound, contract.ErrorCodeNotFound, "no such request")
			}
			return internal(err)
		}
		// 6. challenge exists, belongs to this device and request, unused, unexpired (410)
		ch, err := challenge.Consume(ctx, tx, st.Challenge, contract.ChallengePurposeDecision, st.DeviceID, in.RequestID, now)
		if err != nil {
			return challengeErr(err, http.StatusUnprocessableEntity)
		}
		// 7. issued_at within ±120 s (422 clock)
		if skew(now, st.IssuedAt) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeClock, "issued_at outside the allowed clock skew")
		}
		// 8. input_hash equals the stored request's hash (422 input_changed)
		if st.InputHash != req.InputHash {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInputChanged, "the request changed after it was shown")
		}
		// 9. note_sha256 matches the note (422)
		if e := checkNote(st, in.Note); e != nil {
			return e
		}
		v := Verified{Statement: st, Raw: raw, Sig: sig, Key: key, Challenge: ch, Request: req, Note: in.Note, IdempotencyKey: in.IdempotencyKey}
		// only now the arbiter's compare-and-set (409 if already resolved)
		if e := apply(ctx, tx, v); e != nil {
			return e
		}
		_ = store.DeviceKeys.Touch(ctx, tx, key.ID, now.UnixMilli())
		if err := s.writeAudit(ctx, tx, auditEntry{actor: "device", deviceID: st.DeviceID, action: "permission.decision", target: in.RequestID, origin: in.Origin,
			detail: merge(a.detail, map[string]any{"kind": string(st.Kind), "key": string(st.Key), "tool": req.ToolName})}, "ok"); err != nil {
			return internal(err)
		}
		out = v
		return nil
	})
	return out, err
}

func checkNote(st contract.DecisionStatement, note *string) *Error {
	switch {
	case note == nil && st.NoteSHA256 != nil:
		return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "statement commits to a note that was not sent")
	case note != nil && (st.NoteSHA256 == nil || *st.NoteSHA256 != devicekey.NoteHash(*note)):
		return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "note does not match note_sha256")
	case note != nil && (!utf8.ValidString(*note) || utf8.RuneCountInString(*note) > maxNoteRunes):
		return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "note is invalid or longer than 200 characters")
	}
	return nil
}

// ---------------------------------------------------------------- admin statements

// AdminTarget is the challenge binding for an admin action: "<action>:<target>".
func AdminTarget(action, target string) string { return action + ":" + target }

// IssueAdminChallenge issues a 60 s challenge bound to one action on one target.
func (s *Service) IssueAdminChallenge(ctx context.Context, p tokens.Principal, action, target string) (contract.Challenge, error) {
	if !p.Has(contract.ScopeAdmin) {
		return contract.Challenge{}, fail(http.StatusForbidden, contract.ErrorCodeForbidden, "device lacks the admin scope")
	}
	if action == "" || target == "" || len(action) > 64 || len(target) > 128 {
		return contract.Challenge{}, fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "action and target are required")
	}
	now := s.now()
	var out challenge.Issued
	err := s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		out, err = challenge.Issue(ctx, tx, challenge.Spec{DeviceID: p.DeviceID, Purpose: contract.ChallengePurposeAdmin, TargetID: AdminTarget(action, target), TTL: challenge.AdminTTL, Now: now})
		return err
	})
	if err != nil {
		return contract.Challenge{}, err
	}
	return contract.Challenge{Challenge: out.Value, ExpiresAt: contract.FromTime(out.ExpiresAt)}, nil
}

// AdminInput is a state-changing admin call after bearer authentication.
type AdminInput struct {
	Principal tokens.Principal
	Action    string
	Target    string
	Params    json.RawMessage // the request's parameters exactly as sent; hashed canonically into params_sha256
	Statement string          // base64url
	Signature string          // base64 DER
	Origin    Origin
}

// AdminVerified is an admin statement that checked out.
type AdminVerified struct {
	Statement contract.AdminStatement
	Raw       []byte
	Sig       []byte
	Key       store.DeviceKey
}

// ApplyAdmin performs the action inside the verification job; an *Error rolls everything back.
type ApplyAdmin func(ctx context.Context, tx *sql.Tx, v AdminVerified) *Error

// Admin verifies a vector.admin statement (approval key only) and runs apply in the same job.
func (s *Service) Admin(ctx context.Context, in AdminInput, apply ApplyAdmin) error {
	a := auditEntry{actor: "device", deviceID: in.Principal.DeviceID, action: "admin." + in.Action, target: in.Target, origin: in.Origin}
	return s.run(ctx, &a, func(ctx context.Context, tx *sql.Tx) *Error {
		now := s.now()
		raw, err := devicekey.DecodeStatementB64URL(in.Statement)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "statement is not base64url")
		}
		a.detail = merge(a.detail, signedDetail(raw, in.Signature))
		st, err := devicekey.ParseAdminStatement(raw)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, err.Error())
		}
		if st.DeviceID != in.Principal.DeviceID {
			return fail(http.StatusUnauthorized, contract.ErrorCodeUnauthorized, "statement device does not match the bearer")
		}
		if !in.Principal.Has(contract.ScopeAdmin) {
			return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "device lacks the admin scope")
		}
		key, pub, e := s.activeKey(ctx, tx, st.DeviceID, contract.KeyPurposeApproval)
		if e != nil {
			return e
		}
		sig, err := base64.StdEncoding.DecodeString(in.Signature)
		if err != nil || !devicekey.Verify(pub, raw, sig) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeBadSignature, "signature does not verify")
		}
		if st.Action != in.Action || st.Target != in.Target {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "statement action or target does not match the call")
		}
		want, err := canonjson.Hash(in.Params)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "params are not valid JSON")
		}
		if st.ParamsSHA256 != want {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "params_sha256 does not match the parameters")
		}
		if _, err := challenge.Consume(ctx, tx, st.Challenge, contract.ChallengePurposeAdmin, st.DeviceID, AdminTarget(in.Action, in.Target), now); err != nil {
			return challengeErr(err, http.StatusUnprocessableEntity)
		}
		if skew(now, st.IssuedAt) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeClock, "issued_at outside the allowed clock skew")
		}
		if e := apply(ctx, tx, AdminVerified{Statement: st, Raw: raw, Sig: sig, Key: key}); e != nil {
			return e
		}
		_ = store.DeviceKeys.Touch(ctx, tx, key.ID, now.UnixMilli())
		if err := s.writeAudit(ctx, tx, auditEntry{actor: "device", deviceID: st.DeviceID, action: "admin." + in.Action, target: in.Target, origin: in.Origin,
			detail: merge(a.detail, map[string]any{"params_sha256": st.ParamsSHA256, "key": string(contract.KeyPurposeApproval)})}, "ok"); err != nil {
			return internal(err)
		}
		return nil
	})
}

// ---------------------------------------------------------------- re-key, revoke, lockdown

// RekeyApproval replaces a device's approval key (§10.1 POST /auth/rekey-approval). The bearer's device must be the one
// the code was issued for; the new key must be biometry-gated and prove possession.
func (s *Service) RekeyApproval(ctx context.Context, p tokens.Principal, req contract.RekeyRequest, origin Origin) error {
	a := auditEntry{actor: "device", deviceID: p.DeviceID, action: "auth.rekey_approval", origin: origin}
	return s.run(ctx, &a, func(ctx context.Context, tx *sql.Tx) *Error {
		now := s.now()
		code, ok := NormalizeCode(req.Code)
		if !ok {
			return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "re-key code invalid")
		}
		if req.ApprovalKey.AccessControl != acApproval {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "approval key must be gated by biometryCurrentSet")
		}
		pub, raw, err := devicekey.ParsePublicKeyBase64(req.ApprovalKey.PublicKey)
		if err != nil {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "approval key: "+err.Error())
		}
		if !devicekey.VerifyBase64(pub, devicekey.RekeyMessage(code, raw), req.Proof) {
			return fail(http.StatusUnprocessableEntity, contract.ErrorCodeBadSignature, "re-key proof does not verify")
		}
		if keys, err := store.DeviceKeys.ByDevice(ctx, tx, p.DeviceID); err == nil {
			for _, k := range keys {
				if bytes.Equal(k.PublicKey, raw) {
					return fail(http.StatusUnprocessableEntity, contract.ErrorCodeInvalid, "key is already registered")
				}
			}
		}
		pc, err := store.PairingCodes.Consume(ctx, tx, codeHash(code), "rekey_approval", now.UnixMilli())
		if err != nil {
			if errors.Is(err, store.ErrCodeInvalid) {
				return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "re-key code invalid")
			}
			return internal(err)
		}
		if pc.DeviceID == nil || *pc.DeviceID != p.DeviceID {
			return fail(http.StatusForbidden, contract.ErrorCodeForbidden, "re-key code was issued for another device")
		}
		if old, err := store.DeviceKeys.Active(ctx, tx, p.DeviceID, contract.KeyPurposeApproval); err == nil {
			if err := store.DeviceKeys.Revoke(ctx, tx, old.ID, "rekey", now.UnixMilli()); err != nil {
				return internal(err)
			}
		} else if !errors.Is(err, store.ErrNotFound) {
			return internal(err)
		}
		if err := store.DeviceKeys.Insert(ctx, tx, store.DeviceKey{ID: newID(now), DeviceID: p.DeviceID, Purpose: contract.KeyPurposeApproval, Algorithm: keyAlgorithm, PublicKey: raw, AccessControl: req.ApprovalKey.AccessControl, CreatedAt: now.UnixMilli()}); err != nil {
			return internal(err)
		}
		if err := s.writeAudit(ctx, tx, auditEntry{actor: "device", deviceID: p.DeviceID, action: "auth.rekey_approval", origin: origin}, "ok"); err != nil {
			return internal(err)
		}
		return nil
	})
}

// RevokeDeviceTx revokes a device, all its keys and tokens and its push registrations, and deletes its push key. It
// is the single revocation path used by the CLI, the signed admin action and lockdown. Run it in a writer job.
func (s *Service) RevokeDeviceTx(ctx context.Context, q store.Querier, deviceID, reason string) error {
	now := s.now().UnixMilli()
	d, err := store.Devices.Get(ctx, q, deviceID)
	if err != nil {
		return err
	}
	if d.Active() {
		if err := store.Devices.Revoke(ctx, q, deviceID, reason, now); err != nil {
			return err
		}
	}
	if _, err := store.DeviceKeys.RevokeAllForDevice(ctx, q, deviceID, "device_revoked", now); err != nil {
		return err
	}
	if _, err := store.AccessTokens.RevokeAllForDevice(ctx, q, deviceID, now); err != nil {
		return err
	}
	if _, err := store.APNsRegistrations.InvalidateAllForDevice(ctx, q, deviceID, "device_revoked", now); err != nil {
		return err
	}
	if d.PushKeyRef != "" {
		_ = s.secrets.Delete(d.PushKeyRef) // best effort; a stale Keychain item is harmless once the device row is revoked
	}
	return nil
}

// RevokeDevice is the CLI path (`vector devices revoke`).
func (s *Service) RevokeDevice(ctx context.Context, deviceID, reason string) error {
	return s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := s.RevokeDeviceTx(ctx, tx, deviceID, reason); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, auditEntry{actor: "cli", deviceID: deviceID, action: "device.revoke", detail: map[string]any{"reason": reason}}, "ok")
	})
}

// Lockdown revokes every device, token and outstanding code and makes every project native_only (§11.2).
func (s *Service) Lockdown(ctx context.Context) (devices int, err error) {
	err = s.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		now := s.now().UnixMilli()
		all, err := store.Devices.List(ctx, tx)
		if err != nil {
			return err
		}
		for _, d := range all {
			if !d.Active() {
				continue
			}
			if err := s.RevokeDeviceTx(ctx, tx, d.ID, "lockdown"); err != nil {
				return err
			}
			devices++
		}
		if _, err := store.AccessTokens.RevokeAll(ctx, tx, now); err != nil {
			return err
		}
		if _, err := store.PairingCodes.Invalidate(ctx, tx, now); err != nil {
			return err
		}
		if _, err := store.Projects.SetAllApprovalPolicy(ctx, tx, contract.ApprovalPolicyNativeOnly, now); err != nil {
			return err
		}
		return s.writeAudit(ctx, tx, auditEntry{actor: "cli", action: "admin.lockdown", detail: map[string]any{"devices": devices}}, "ok")
	})
	return devices, err
}
