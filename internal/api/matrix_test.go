package api_test

import (
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/contract"
)

func concretePath(p string) string {
	return regexp.MustCompile(`\{[a-z_]+\}`).ReplaceAllString(p, "x")
}

// §20.1 "route-scope exhaustiveness": every route is classified, and the classification is what the router enforces.
func TestRoutesMatchDocs(t *testing.T) {
	e := newEnv(t)
	got := map[string]bool{}
	for _, r := range e.srv.Routes() {
		got[r.Method+" "+r.Path] = true
	}
	doc, err := os.ReadFile("../../docs/api.md")
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{}
	re := regexp.MustCompile("`((?:GET|POST|PUT|DELETE)(?:`/`(?:GET|POST|PUT|DELETE))*) (/[^\\s`?]*)(?:\\?[^`]*)?`")
	for _, m := range re.FindAllStringSubmatch(string(doc), -1) {
		for _, method := range strings.Split(m[1], "`/`") {
			want[method+" "+m[2]] = true
		}
	}
	for k := range want {
		if !got[k] {
			t.Errorf("docs/api.md lists %q but no such route is registered", k)
		}
	}
	for k := range got {
		if !want[k] {
			t.Errorf("route %q is registered but not documented in docs/api.md", k)
		}
	}
	if len(got) < 30 {
		t.Fatalf("suspiciously few routes: %d", len(got))
	}
}

// Every route that is not explicitly public requires a bearer; the public set is exactly the three of docs/api.md §1.
func TestPublicRoutesAreExactlyThree(t *testing.T) {
	e := newEnv(t)
	var pub []string
	for _, r := range e.srv.Routes() {
		if r.Public {
			pub = append(pub, r.Method+" "+r.Path)
		}
		if r.Public && r.Scope != "" {
			t.Errorf("public route %s carries a scope", r.Path)
		}
	}
	sort.Strings(pub)
	want := []string{"POST /auth/challenge", "POST /auth/pair", "POST /auth/session"}
	if strings.Join(pub, ",") != strings.Join(want, ",") {
		t.Fatalf("public routes = %v, want %v", pub, want)
	}
}

func TestOwnerCheck(t *testing.T) {
	e := newEnv(t)
	cases := []struct {
		name   string
		hdr    map[string]string
		remote string
		want   int
	}{
		{"owner", nil, "", 401}, // passes the owner check, then fails bearer
		{"owner, different case", map[string]string{"Tailscale-User-Login": "Owner@Example.com"}, "", 401},
		{"other tailnet user", map[string]string{"Tailscale-User-Login": "mallory@example.com"}, "", 403},
		{"no identity header", map[string]string{"Tailscale-User-Login": ""}, "", 403},
		{"non-loopback peer", nil, "100.64.0.9:4000", 403},
		{"ipv6 loopback", nil, "[::1]:4000", 401},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			for _, path := range []string{"/snapshot", "/auth/pair", "/no/such/route"} {
				r := e.do(req{method: "GET", path: path, hdr: c.hdr, remote: c.remote})
				want := c.want
				switch {
				case c.want == 403:
				case path == "/no/such/route":
					want = 404
				case path == "/auth/pair":
					want = 405 // GET on a POST route, but only after the owner check passed
				}
				if r.Code != want {
					t.Errorf("%s: status %d, want %d (%s)", path, r.Code, want, r.Body)
				}
				if c.want == 403 && r.errCode(t) != contract.ErrorCodeForbidden {
					t.Errorf("%s: code %s", path, r.errCode(t))
				}
			}
		})
	}
	if e.auditCount("api.owner_check", "denied") == 0 {
		t.Fatal("owner-check failures are not audited")
	}
}

func TestOwnerCheckDevMode(t *testing.T) {
	e := newEnv(t, func(c *api.Config) { c.DevInsecureLocal = true })
	if r := e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": ""}}); r.Code != 401 {
		t.Fatalf("dev mode, no header: %d", r.Code)
	}
	if r := e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": "mallory@example.com"}}); r.Code != 403 {
		t.Fatalf("dev mode must still reject a wrong identity: %d", r.Code)
	}
	if r := e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": ""}, remote: "100.64.0.9:1"}); r.Code != 403 {
		t.Fatalf("dev mode must still reject non-loopback peers: %d", r.Code)
	}
}

func TestEmptyOwnerLoginRejectsEverything(t *testing.T) {
	e := newEnv(t, func(c *api.Config) { c.OwnerLogin = "" })
	if r := e.get("", "/snapshot"); r.Code != 403 {
		t.Fatalf("status %d", r.Code)
	}
}

func TestBearerMatrix(t *testing.T) {
	e := newEnv(t)
	live := e.pair()
	expired := e.pair()
	loggedOut := e.pair()
	revoked := e.pair()

	if r := loggedOut.do("POST", "/auth/logout", nil, nil); r.Code != 200 {
		t.Fatalf("logout %d", r.Code)
	}
	if err := e.svc.RevokeDevice(e.ctx, revoked.id, "test"); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(16 * time.Minute) // every token minted so far is now past its 15-minute life
	fresh := e.pair()               // minted after the advance: the one valid token
	_ = expired
	_ = live

	bad := map[string]string{
		"missing":        "",
		"garbage":        "not-a-token",
		"prefix only":    "vtk_",
		"wrong length":   "vtk_AAAA",
		"expired":        expired.token,
		"logged out":     loggedOut.token,
		"revoked device": revoked.token,
		"never issued":   "vtk_" + strings.Repeat("A", 43),
	}
	xff := 0
	for _, rt := range e.srv.Routes() {
		if rt.Public {
			continue
		}
		path := concretePath(rt.Path)
		for name, tok := range bad {
			// each probe comes from its own tailnet peer so the per-IP failure limiter does not mask the 401
			xff++
			r := e.do(req{method: rt.Method, path: path, token: tok, body: "{}", hdr: map[string]string{"X-Forwarded-For": fmt.Sprintf("100.64.%d.%d", xff/250, xff%250+1)}})
			if r.Code != 401 {
				t.Errorf("%s %s with %s token: status %d, want 401", rt.Method, rt.Path, name, r.Code)
				continue
			}
			if r.errCode(t) != contract.ErrorCodeUnauthorized {
				t.Errorf("%s %s: code %s", rt.Method, rt.Path, r.errCode(t))
			}
			if r.Header.Get("WWW-Authenticate") == "" {
				t.Errorf("%s %s: 401 without WWW-Authenticate", rt.Method, rt.Path)
			}
		}
	}
	// a wrong scheme is not a bearer either, even with a valid token
	r := e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Authorization": "Basic " + fresh.token}})
	if r.Code != 401 {
		t.Fatalf("Basic scheme accepted: %d", r.Code)
	}
	r = e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Authorization": "bearer " + fresh.token}})
	if r.Code != 200 {
		t.Fatalf("lower-case scheme rejected: %d", r.Code)
	}
	if r := fresh.get("/snapshot"); r.Code != 200 {
		t.Fatalf("valid token rejected: %d %s", r.Code, r.Body)
	}
	if e.auditCount("api.unauthorized", "denied") == 0 {
		t.Fatal("bearer failures are not audited")
	}
}

// A token must stop working the moment its device is revoked, without waiting for expiry.
func TestRevokedDeviceCutsTokenImmediately(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	if r := p.get("/auth/me"); r.Code != 200 {
		t.Fatal(r.Code)
	}
	if err := e.svc.RevokeDevice(e.ctx, p.id, "stolen"); err != nil {
		t.Fatal(err)
	}
	if r := p.get("/auth/me"); r.Code != 401 {
		t.Fatalf("revoked device still authenticated: %d", r.Code)
	}
}

// The scope table, exhaustively: a device holding exactly one scope reaches exactly the routes of that scope.
func TestScopeMatrix(t *testing.T) {
	e := newEnv(t)
	phones := map[contract.Scope]*phone{}
	for _, sc := range allScopes {
		phones[sc] = e.pair(sc)
	}
	for _, rt := range e.srv.Routes() {
		if rt.Public || rt.Path == "/auth/logout" { // logout revokes the very token the matrix is probing with
			continue
		}
		path := concretePath(rt.Path)
		for sc, p := range phones {
			// every phone has its own 60/min budget; the matrix is ~35 routes so stay under it
			r := e.do(req{method: rt.Method, path: path, token: p.token, body: "{}", hdr: map[string]string{"Idempotency-Key": "k"}})
			allowed := rt.Scope == "" || rt.Scope == sc
			if allowed && r.Code == 403 && strings.Contains(string(r.Body), "lacks the") {
				t.Errorf("%s %s: %s device refused with 403: %s", rt.Method, rt.Path, sc, r.Body)
			}
			if !allowed {
				if r.Code != 403 || r.errCode(t) != contract.ErrorCodeForbidden {
					t.Errorf("%s %s: %s device got %d, want 403 forbidden", rt.Method, rt.Path, sc, r.Code)
				}
			}
		}
	}
	if e.auditCount("api.scope_denied", "denied") == 0 {
		t.Fatal("scope violations are not audited")
	}
}

func TestRateLimits(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	n := 0
	var last resp
	for i := 0; i < 80; i++ {
		last = p.get("/auth/me")
		if last.Code == 429 {
			break
		}
		n++
	}
	if last.Code != 429 || n < 50 || n > 62 {
		t.Fatalf("429 after %d requests (last %d)", n, last.Code)
	}
	if last.Header.Get("Retry-After") == "" || last.errCode(t) != contract.ErrorCodeRateLimited {
		t.Fatalf("429 without Retry-After or code: %v %s", last.Header, last.Body)
	}
	e.clk.Advance(2 * time.Second)
	if r := p.get("/auth/me"); r.Code != 200 {
		t.Fatalf("bucket did not refill: %d", r.Code)
	}
	if e.auditCount("api.rate_limited", "rate_limited") == 0 {
		t.Fatal("rate limiting is not audited")
	}
}

func TestFailedBearerAttemptsAreRateLimitedPerIP(t *testing.T) {
	e := newEnv(t)
	var saw429 bool
	for i := 0; i < 60; i++ {
		r := e.do(req{method: "GET", path: "/snapshot", token: "vtk_" + strings.Repeat("B", 43)})
		if r.Code == 429 {
			saw429 = true
			break
		}
		if r.Code != 401 {
			t.Fatalf("status %d", r.Code)
		}
	}
	if !saw429 {
		t.Fatal("token guessing is not throttled")
	}
}

func TestPublicRoutesAreRateLimitedPerIP(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/auth/pair", "/auth/challenge", "/auth/session"} {
		var saw429 bool
		for i := 0; i < 40; i++ {
			r := e.do(req{method: "POST", path: path, body: "{}", hdr: map[string]string{"X-Forwarded-For": "100.64.1.1"}})
			if r.Code == 429 {
				saw429 = true
				break
			}
		}
		if !saw429 {
			t.Errorf("%s is not rate limited", path)
		}
	}
	// a different tailnet peer has its own budget
	if r := e.do(req{method: "POST", path: "/auth/pair", body: "{}", hdr: map[string]string{"X-Forwarded-For": "100.64.2.2"}}); r.Code == 429 {
		t.Fatal("limit is shared across peers")
	}
}
