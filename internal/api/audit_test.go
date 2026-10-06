package api_test

import (
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

func TestAuditListVerifiesSignaturesAndFilters(t *testing.T) {
	e, p := decEnv(t)
	e.seedRequest("R2", "S1", 5*time.Minute)
	// one rejected decision (forged signature) and one accepted
	if r := p.decide("R1", decOpts{signer: newKey()}); r.Code != 422 {
		t.Fatal(r.Code)
	}
	if r := p.decide("R1", decOpts{}); r.Code != 200 {
		t.Fatal(r.Code)
	}
	var all contract.AuditList
	strict(t, p.get("/audit?kind=decisions"), &all)
	var verified, rejected int
	for _, rec := range all.Records {
		if rec.Action != "permission.decision" {
			t.Fatalf("kind filter leaked %s", rec.Action)
		}
		if rec.Statement == nil || rec.SigningKeyPurpose == nil || *rec.SigningKeyPurpose != contract.KeyPurposeApproval {
			t.Fatalf("a signed row must show its statement and key purpose: %+v", rec)
		}
		switch rec.SignatureStatus {
		case contract.SignatureStatusVerified:
			verified++
			if rec.Result != "ok" {
				t.Fatalf("verified row with result %s", rec.Result)
			}
		case contract.SignatureStatusRejected:
			rejected++
			if rec.Result != "bad_signature" {
				t.Fatalf("rejected row with result %s", rec.Result)
			}
		}
	}
	if verified != 1 || rejected != 1 {
		t.Fatalf("verified=%d rejected=%d: %+v", verified, rejected, all.Records)
	}
	if all.Records[0].DeviceID == nil || *all.Records[0].DeviceID != p.id || all.Records[0].TSUserLogin == nil || *all.Records[0].TSUserLogin != owner {
		t.Fatalf("origin not recorded: %+v", all.Records[0])
	}

	// rows without a signature are not_applicable
	var auth contract.AuditList
	strict(t, p.get("/audit?kind=auth"), &auth)
	if len(auth.Records) == 0 {
		t.Fatal("no auth rows")
	}
	for _, rec := range auth.Records {
		if rec.SignatureStatus != contract.SignatureStatusNotApplicable || !strings.HasPrefix(rec.Action, "auth.") {
			t.Fatalf("%+v", rec)
		}
	}

	// verification reflects the keys as they are now: rekeying does not make old approvals look forged, because revoked
	// keys stay in the table; replacing a key's bytes would
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE device_keys SET public_key=? WHERE device_id=? AND purpose='approval'`, x963(newKey()), p.id)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	var after contract.AuditList
	strict(t, p.get("/audit?kind=decisions"), &after)
	for _, rec := range after.Records {
		if rec.SignatureStatus == contract.SignatureStatusVerified {
			t.Fatal("audit view must re-verify against the stored key, not trust the recorded result")
		}
	}
}

func TestAuditPaginationAndErrors(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	for i := 0; i < 5; i++ {
		e.clk.Advance(time.Second)
		p.get("/auth/me")
		e.auditAttempt(t)
	}
	var page contract.AuditList
	strict(t, p.get("/audit?limit=2"), &page)
	if len(page.Records) != 2 || page.NextBefore == nil {
		t.Fatalf("%+v", page)
	}
	seen := map[string]bool{}
	for _, r := range page.Records {
		seen[r.ID] = true
	}
	var next contract.AuditList
	strict(t, p.get("/audit?limit=100&before="+page.NextBefore.Format("2006-01-02T15:04:05.000Z")), &next)
	for _, r := range next.Records {
		if r.At.After(page.NextBefore.Time) {
			t.Fatalf("not older than the cursor: %v", r.At)
		}
	}
	for _, bad := range []string{"kind=nope", "limit=0", "limit=501", "before=yesterday"} {
		if r := p.get("/audit?" + bad); r.Code != 400 {
			t.Errorf("%s: %d", bad, r.Code)
		}
	}
}

// refused probes leave a trace even when nobody is authenticated, and the table cannot be flooded
func (e *env) auditAttempt(t *testing.T) {
	e.get("", "/snapshot")
}

func TestAuditThrottleBoundsRefusedRequestRows(t *testing.T) {
	e := newEnv(t)
	for i := 0; i < 400; i++ {
		e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": "mallory@example.com"}})
	}
	n := e.auditCount("api.owner_check", "denied")
	if n < 1 || n > 130 {
		t.Fatalf("%d audit rows for 400 refused requests", n)
	}
	e.clk.Advance(time.Minute)
	e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": "mallory@example.com"}})
	var detail string
	if err := e.st.Read().QueryRowContext(e.ctx, `SELECT detail FROM audit_log WHERE action='api.owner_check' ORDER BY at DESC, id DESC LIMIT 1`).Scan(&detail); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(detail, "suppressed_before") {
		t.Fatalf("suppressed rows are not accounted for: %s", detail)
	}
}

func TestOriginComesFromForwardedFor(t *testing.T) {
	e := newEnv(t)
	e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"X-Forwarded-For": "100.101.102.103, 10.0.0.1"}})
	var addr string
	if err := e.st.Read().QueryRowContext(e.ctx, `SELECT remote_addr FROM audit_log WHERE action='api.unauthorized' LIMIT 1`).Scan(&addr); err != nil {
		t.Fatal(err)
	}
	if addr != "100.101.102.103" {
		t.Fatalf("remote_addr %q", addr)
	}
}
