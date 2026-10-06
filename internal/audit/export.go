package audit

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// ExportVersion is the JSONL format version.
const ExportVersion = 1

const maxLine = 1 << 20

// Line types of the export.
const (
	typeHeader  = "header"
	typeAudit   = "audit"
	typeTrailer = "trailer"
)

type header struct {
	Type        string `json:"type"`
	Version     int    `json:"version"`
	GeneratedAt string `json:"generated_at"`
	Since       string `json:"since,omitempty"`
}

// Signed is the verification material of a row that carries a signed statement: the key that must have produced it.
type Signed struct {
	KeyID     string `json:"key_id,omitempty"`
	Purpose   string `json:"key_purpose"`
	PublicKey string `json:"public_key"` // base64 X9.63
}

type line struct {
	Type        string          `json:"type"`
	ID          string          `json:"id"`
	At          string          `json:"at"`
	ActorKind   string          `json:"actor_kind"`
	DeviceID    string          `json:"device_id,omitempty"`
	Action      string          `json:"action"`
	Target      string          `json:"target,omitempty"`
	Result      string          `json:"result"`
	Detail      json.RawMessage `json:"detail"`
	RemoteAddr  string          `json:"remote_addr,omitempty"`
	TSUserLogin string          `json:"ts_user_login,omitempty"`
	Signed      *Signed         `json:"signed,omitempty"`
}

type trailer struct {
	Type   string `json:"type"`
	Count  int    `json:"count"`
	SHA256 string `json:"sha256"` // over every preceding line including its newline
}

// signedParts extracts the statement and signature a row carries in its detail.
func signedParts(detail []byte) (stmt []byte, sig []byte, ok bool) {
	var d struct {
		Statement string `json:"statement"`
		Signature string `json:"signature"`
	}
	if json.Unmarshal(detail, &d) != nil || d.Statement == "" || d.Signature == "" {
		return nil, nil, false
	}
	s, err1 := base64.RawURLEncoding.DecodeString(d.Statement)
	g, err2 := base64.StdEncoding.DecodeString(d.Signature)
	if err1 != nil || err2 != nil {
		return nil, nil, true // present but undecodable: the caller reports it
	}
	return s, g, true
}

func statementHead(stmt []byte) (deviceID string, purpose contract.KeyPurpose) {
	var h struct {
		DeviceID string              `json:"device_id"`
		Key      contract.KeyPurpose `json:"key"`
	}
	_ = json.Unmarshal(stmt, &h)
	if h.Key == "" {
		h.Key = contract.KeyPurposeApproval // admin statements are always approval-key signatures
	}
	return h.DeviceID, h.Key
}

// Export writes every audit row at or after since (zero = all), oldest first, as JSONL: a header, one line per row, and
// a trailer with the row count and a SHA-256 over everything before it. Nothing is skipped, and nothing is rewritten:
// rows are read, never changed. Rows that carry a signed statement also carry the public key that should verify it.
func Export(ctx context.Context, q store.Querier, since, now time.Time, out io.Writer) (int, error) {
	h := sha256.New()
	bw := bufio.NewWriter(io.MultiWriter(out, h))
	emit := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = bw.Write(append(b, '\n'))
		return err
	}
	hd := header{Type: typeHeader, Version: ExportVersion, GeneratedAt: contract.FromTime(now).Format(contract.TimeLayout)}
	if !since.IsZero() {
		hd.Since = contract.FromTime(since).Format(contract.TimeLayout)
	}
	if err := emit(hd); err != nil {
		return 0, err
	}
	rows, err := q.QueryContext(ctx, `SELECT id,at,actor_kind,device_id,action,target,result,detail,remote_addr,ts_user_login FROM audit_log WHERE at>=? ORDER BY at, id`, since.UnixMilli())
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	n := 0
	for rows.Next() {
		var a store.AuditRecord
		var dev, target, addr, login sql.NullString
		if err := rows.Scan(&a.ID, &a.At, &a.ActorKind, &dev, &a.Action, &target, &a.Result, &a.Detail, &addr, &login); err != nil {
			return n, err
		}
		l := line{Type: typeAudit, ID: a.ID, At: contract.FromMillis(a.At).Format(contract.TimeLayout), ActorKind: a.ActorKind, DeviceID: dev.String, Action: a.Action,
			Target: target.String, Result: a.Result, Detail: json.RawMessage(a.Detail), RemoteAddr: addr.String, TSUserLogin: login.String}
		if !json.Valid(l.Detail) {
			l.Detail = json.RawMessage(`{}`)
		}
		if stmt, _, ok := signedParts([]byte(a.Detail)); ok {
			if dev, purpose := statementHead(stmt); dev != "" {
				l.Signed = signedKey(ctx, q, dev, purpose, stmt, a.Detail)
			}
		}
		if err := emit(l); err != nil {
			return n, err
		}
		n++
	}
	if err := rows.Err(); err != nil {
		return n, err
	}
	if err := bw.Flush(); err != nil {
		return n, err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	tb, _ := json.Marshal(trailer{Type: typeTrailer, Count: n, SHA256: sum})
	if _, err := out.Write(append(tb, '\n')); err != nil {
		return n, err
	}
	return n, nil
}

// signedKey picks the stored key of that device and purpose that verifies the statement (revoked keys stay in the
// table, so historical rows still resolve); if none verifies it reports the newest key so verification can fail loudly.
func signedKey(ctx context.Context, q store.Querier, deviceID string, purpose contract.KeyPurpose, stmt []byte, detail string) *Signed {
	keys, err := store.DeviceKeys.ByDevice(ctx, q, deviceID)
	if err != nil {
		return nil
	}
	_, sig, _ := signedParts([]byte(detail))
	var fallback *Signed
	for _, k := range keys {
		if k.Purpose != purpose {
			continue
		}
		s := &Signed{KeyID: k.ID, Purpose: string(k.Purpose), PublicKey: base64.StdEncoding.EncodeToString(k.PublicKey)}
		if pub, err := devicekey.ParsePublicKey(k.PublicKey); err == nil && sig != nil && devicekey.Verify(pub, stmt, sig) {
			return s
		}
		fallback = s
	}
	return fallback
}

// KeyResolver supplies the public keys a device ever registered for a purpose (the store in the daemon and CLI).
type KeyResolver interface {
	PublicKeys(ctx context.Context, deviceID string, purpose contract.KeyPurpose) [][]byte
}

// StoreKeys resolves keys from device_keys, revoked ones included.
type StoreKeys struct{ Q store.Querier }

// PublicKeys implements KeyResolver.
func (s StoreKeys) PublicKeys(ctx context.Context, deviceID string, purpose contract.KeyPurpose) [][]byte {
	keys, err := store.DeviceKeys.ByDevice(ctx, s.Q, deviceID)
	if err != nil {
		return nil
	}
	var out [][]byte
	for _, k := range keys {
		if k.Purpose == purpose {
			out = append(out, k.PublicKey)
		}
	}
	return out
}

// Failure is one thing verification found wrong.
type Failure struct {
	Line   int // 1-based line of an export, 0 for store checks
	ID     string
	Reason string
}

// Report is the outcome of a verification.
type Report struct {
	Rows             int
	Signed           int // rows carrying a signed statement
	Verified         int // signatures that verified
	RejectedAttempts int // rows that record a rejected attempt whose signature (rightly) does not verify
	Failures         []Failure
}

// OK reports whether nothing was found wrong.
func (r Report) OK() bool { return len(r.Failures) == 0 }

// ErrMalformed marks an export that is not a well-formed Vector audit export.
var ErrMalformed = errors.New("audit: malformed export")

// VerifyExport checks an export: the format and every line, the trailer's count and digest (so a removed, added,
// altered or reordered line is detected), and every signed row's signature against the key embedded with it and, when a
// resolver is given, against the keys the device actually registered (an embedded key a forger swapped in does not
// match). A row recorded as accepted (`ok`) whose signature fails is a failure; a row recording a rejected attempt is
// expected not to verify and is only counted.
func VerifyExport(ctx context.Context, r io.Reader, keys KeyResolver) (Report, error) {
	var rep Report
	h := sha256.New()
	br := bufio.NewReaderSize(r, 64<<10)
	lineNo := 0
	var sawHeader, sawTrailer bool
	for {
		raw, err := readLine(br)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return rep, fmt.Errorf("%w: line %d: %w", ErrMalformed, lineNo+1, err)
		}
		lineNo++
		if sawTrailer {
			return rep, fmt.Errorf("%w: data after the trailer (line %d)", ErrMalformed, lineNo)
		}
		var kind struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(raw, &kind); err != nil {
			return rep, fmt.Errorf("%w: line %d is not JSON", ErrMalformed, lineNo)
		}
		switch kind.Type {
		case typeHeader:
			var hd header
			if lineNo != 1 || sawHeader || json.Unmarshal(raw, &hd) != nil || hd.Version != ExportVersion {
				return rep, fmt.Errorf("%w: bad header (line %d)", ErrMalformed, lineNo)
			}
			sawHeader = true
			h.Write(append(raw, '\n'))
		case typeAudit:
			if !sawHeader {
				return rep, fmt.Errorf("%w: no header", ErrMalformed)
			}
			var l line
			if err := json.Unmarshal(raw, &l); err != nil || l.ID == "" || l.Action == "" || l.Result == "" {
				return rep, fmt.Errorf("%w: line %d is not an audit row", ErrMalformed, lineNo)
			}
			h.Write(append(raw, '\n'))
			rep.Rows++
			checkRow(ctx, &rep, l, lineNo, keys)
		case typeTrailer:
			var tr trailer
			if !sawHeader || json.Unmarshal(raw, &tr) != nil {
				return rep, fmt.Errorf("%w: bad trailer (line %d)", ErrMalformed, lineNo)
			}
			sawTrailer = true
			if tr.Count != rep.Rows {
				rep.Failures = append(rep.Failures, Failure{Line: lineNo, Reason: fmt.Sprintf("trailer says %d rows, the file has %d: rows were removed or added", tr.Count, rep.Rows)})
			}
			if tr.SHA256 != hex.EncodeToString(h.Sum(nil)) {
				rep.Failures = append(rep.Failures, Failure{Line: lineNo, Reason: "digest mismatch: the export was modified after it was written"})
			}
		default:
			return rep, fmt.Errorf("%w: line %d has unknown type %q", ErrMalformed, lineNo, kind.Type)
		}
	}
	if !sawHeader || !sawTrailer {
		return rep, fmt.Errorf("%w: missing header or trailer (truncated?)", ErrMalformed)
	}
	return rep, nil
}

func readLine(br *bufio.Reader) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		if len(buf) > maxLine {
			return nil, errors.New("line too long")
		}
		switch {
		case err == nil:
			return bytes.Clone(buf[:len(buf)-1]), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			if len(buf) == 0 {
				return nil, io.EOF
			}
			return nil, errors.New("last line has no newline")
		default:
			return nil, err
		}
	}
}

func checkRow(ctx context.Context, rep *Report, l line, lineNo int, keys KeyResolver) {
	stmt, sig, has := signedParts(l.Detail)
	if !has {
		return
	}
	rep.Signed++
	fail := func(why string) {
		if l.Result == "ok" {
			rep.Failures = append(rep.Failures, Failure{Line: lineNo, ID: l.ID, Reason: why})
		} else {
			rep.RejectedAttempts++
		}
	}
	if stmt == nil || sig == nil {
		fail("statement or signature is not decodable")
		return
	}
	dev, purpose := statementHead(stmt)
	var candidates [][]byte
	if keys != nil && dev != "" {
		candidates = keys.PublicKeys(ctx, dev, purpose)
		if len(candidates) == 0 {
			fail("the device has no registered " + string(purpose) + " key")
			return
		}
	} else if l.Signed != nil {
		if raw, err := base64.StdEncoding.DecodeString(l.Signed.PublicKey); err == nil {
			candidates = [][]byte{raw}
		}
	}
	if len(candidates) == 0 {
		fail("no public key to verify against")
		return
	}
	for _, raw := range candidates {
		var pub *ecdsa.PublicKey
		var err error
		if pub, err = devicekey.ParsePublicKey(raw); err == nil && devicekey.Verify(pub, stmt, sig) {
			rep.Verified++
			return
		}
	}
	fail("signature does not verify")
}

// VerifyStore re-checks every stored decision against the device keys (spec §7.6 `vector audit verify`): the signed
// statement of each permission_decisions row must verify under its recorded signing key, and must name the same request,
// device and kind the row does. Signed admin rows in audit_log are checked the same way. Historical decisions made before
// a key was revoked still verify, because revoked keys are kept.
func VerifyStore(ctx context.Context, q store.Querier) (Report, error) {
	var rep Report
	err := store.PermissionDecisions.All(ctx, q, func(d store.PermissionDecision) error {
		rep.Rows++
		rep.Signed++
		fail := func(why string) { rep.Failures = append(rep.Failures, Failure{ID: d.ID, Reason: why}) }
		key, err := store.DeviceKeys.Get(ctx, q, d.SigningKeyID)
		if err != nil {
			fail("signing key is missing")
			return nil //nolint:nilerr // a missing key is a verification failure to report, not a reason to stop checking the rest
		}
		pub, err := devicekey.ParsePublicKey(key.PublicKey)
		if err != nil || !devicekey.Verify(pub, d.Statement, d.Signature) {
			fail("signature does not verify")
			return nil //nolint:nilerr // reported as a failure; verification continues with the next row
		}
		st, err := devicekey.ParseDecisionStatement(d.Statement)
		switch {
		case err != nil:
			fail("statement does not parse")
		case st.RequestID != d.RequestID || st.DeviceID != d.DeviceID || st.Kind != d.Kind || key.DeviceID != d.DeviceID:
			fail("statement does not match the decision row")
		case st.Key != key.Purpose:
			fail("statement names a different key purpose than the key that signed it")
		default:
			rep.Verified++
		}
		return nil
	})
	if err != nil {
		return rep, err
	}
	rows, err := q.QueryContext(ctx, `SELECT id,detail FROM audit_log WHERE action LIKE 'admin.%' AND result='ok' ORDER BY at,id`)
	if err != nil {
		return rep, err
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, detail string
		if err := rows.Scan(&id, &detail); err != nil {
			return rep, err
		}
		stmt, sig, has := signedParts([]byte(detail))
		if !has {
			continue
		}
		rep.Rows++
		rep.Signed++
		dev, purpose := statementHead(stmt)
		ok := false
		for _, raw := range (StoreKeys{Q: q}).PublicKeys(ctx, dev, purpose) {
			if pub, err := devicekey.ParsePublicKey(raw); err == nil && stmt != nil && sig != nil && devicekey.Verify(pub, stmt, sig) {
				ok = true
			}
		}
		if ok {
			rep.Verified++
		} else {
			rep.Failures = append(rep.Failures, Failure{ID: id, Reason: "admin statement does not verify"})
		}
	}
	return rep, rows.Err()
}

// ParseSince accepts the CLI's `--since` values: 30d, 12h, 90m, or an RFC 3339 time.
func ParseSince(s string, now time.Time) (time.Time, error) {
	if s == "" {
		return time.Time{}, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t, nil
	}
	if len(s) < 2 {
		return time.Time{}, fmt.Errorf("audit: bad --since %q", s)
	}
	var n int
	if _, err := fmt.Sscanf(s[:len(s)-1], "%d", &n); err != nil || n < 0 || n > 36500 {
		return time.Time{}, fmt.Errorf("audit: bad --since %q", s)
	}
	switch strings.ToLower(s[len(s)-1:]) {
	case "d":
		return now.Add(-time.Duration(n) * 24 * time.Hour), nil
	case "h":
		return now.Add(-time.Duration(n) * time.Hour), nil
	case "m":
		return now.Add(-time.Duration(n) * time.Minute), nil
	}
	return time.Time{}, fmt.Errorf("audit: bad --since %q", s)
}
