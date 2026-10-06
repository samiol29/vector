package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/ratelimit"
	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/contract"
)

// handlerTimeout bounds every non-streaming handler.
const handlerTimeout = 15 * time.Second

// call is one authenticated (or public) request as seen by a handler.
type call struct {
	s      *Server
	w      http.ResponseWriter
	r      *http.Request
	ctx    context.Context
	p      tokens.Principal // zero for public routes
	origin auth.Origin
}

func (c *call) json(status int, v any) *apiError { writeJSON(c.w, status, v); return nil }
func (c *call) ack() *apiError                   { return c.json(http.StatusOK, contract.Ack{Ok: true}) }

// route is one entry of the scope table. scope "" means "any authenticated device" (bearer only).
type route struct {
	method, path string
	public       bool
	scope        contract.Scope
	ipLimit      *ratelimit.Limiter // public routes: per remote address
	handle       func(c *call) *apiError
	stream       bool // exempt from the handler timeout; parses no body
}

// Routes lists "METHOD /path scope" for every registered route, for the exhaustiveness test and docs checks.
func (s *Server) Routes() []RouteInfo {
	out := make([]RouteInfo, 0, len(s.table))
	for _, r := range s.table {
		out = append(out, RouteInfo{Method: r.method, Path: r.path, Public: r.public, Scope: r.scope})
	}
	return out
}

// RouteInfo describes a route for tests and tooling.
type RouteInfo struct {
	Method, Path string
	Public       bool
	Scope        contract.Scope
}

func (s *Server) routes() []route { return s.table }

// buildRoutes is the scope table (docs/api.md §2–§4, spec §10). Adding a route here without adding it to docs/api.md,
// or the reverse, fails TestRoutesMatchDocs.
func (s *Server) buildRoutes() []route {
	const (
		obs  = contract.ScopeObserve
		appr = contract.ScopeApprove
		chk  = contract.ScopeChecks
		adm  = contract.ScopeAdmin
	)
	return []route{
		// §2 authentication
		{method: "POST", path: "/auth/pair", public: true, ipLimit: s.pairLim, handle: (*call).pair},
		{method: "POST", path: "/auth/challenge", public: true, ipLimit: s.lim.ChallengeIP, handle: (*call).challenge},
		{method: "POST", path: "/auth/session", public: true, ipLimit: s.sessionLim, handle: (*call).session},
		{method: "POST", path: "/auth/rekey-approval", handle: (*call).rekeyApproval},
		{method: "POST", path: "/auth/logout", handle: (*call).logout},
		{method: "GET", path: "/auth/me", handle: (*call).me},

		// §3 reads (observe)
		{method: "GET", path: "/snapshot", scope: obs, handle: (*call).snapshot},
		{method: "GET", path: "/sessions", scope: obs, handle: (*call).listSessions},
		{method: "GET", path: "/sessions/{id}", scope: obs, handle: (*call).getSession},
		{method: "GET", path: "/sessions/{id}/events", scope: obs, handle: (*call).sessionEvents},
		{method: "GET", path: "/events", scope: obs, handle: (*call).listEvents},
		{method: "GET", path: "/permissions", scope: obs, handle: (*call).listPermissions},
		{method: "GET", path: "/permissions/{id}", scope: obs, handle: (*call).getPermission},
		{method: "GET", path: "/audit", scope: obs, handle: (*call).audit},
		{method: "GET", path: "/projects", scope: obs, handle: (*call).listProjects},
		{method: "GET", path: "/projects/{id}", scope: obs, handle: (*call).getProject},
		{method: "GET", path: "/checks/{check_id}/runs", scope: obs, handle: (*call).checkRuns},
		{method: "GET", path: "/settings", scope: obs, handle: (*call).settings},
		{method: "GET", path: "/health", scope: obs, handle: (*call).health},
		{method: "GET", path: "/stream", scope: obs, stream: true, handle: (*call).stream},

		// §4 actions
		{method: "POST", path: "/permissions/{id}/decision", scope: appr, handle: (*call).decide},
		{method: "POST", path: "/checks/{check_id}/run", scope: chk, handle: (*call).runCheck},
		{method: "POST", path: "/checks/runs/{id}/cancel", scope: chk, handle: (*call).cancelRun},
		{method: "POST", path: "/admin/challenge", scope: adm, handle: (*call).adminChallenge},
		{method: "PUT", path: "/projects/{id}/settings", scope: adm, handle: (*call).putProjectSettings},
		{method: "PUT", path: "/settings/notifications", scope: adm, handle: (*call).putNotifications},
		{method: "PUT", path: "/settings/privacy", scope: adm, handle: (*call).putPrivacy},
		{method: "POST", path: "/push/apns", scope: obs, handle: func(c *call) *apiError { return c.pushAPNs(false) }},
		{method: "DELETE", path: "/push/apns", scope: obs, handle: func(c *call) *apiError { return c.pushAPNs(true) }},
		{method: "POST", path: "/push/live-activity", scope: obs, handle: func(c *call) *apiError { return c.pushLiveActivity(false) }},
		{method: "DELETE", path: "/push/live-activity", scope: obs, handle: func(c *call) *apiError { return c.pushLiveActivity(true) }},
		{method: "PUT", path: "/push/capabilities", scope: obs, handle: (*call).putCapabilities},
		{method: "GET", path: "/devices", scope: adm, handle: (*call).listDevices},
		{method: "DELETE", path: "/devices/{id}", scope: adm, handle: (*call).revokeDevice},
	}
}

func clientIP(o auth.Origin) string { return o.RemoteAddr }

// wrap builds the per-route pipeline.
func (s *Server) wrap(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c := &call{s: s, w: w, r: r, origin: s.origin(r)}
		if e := s.pipeline(c, rt); e != nil {
			writeErr(w, e)
		}
	}
}

func (s *Server) pipeline(c *call, rt route) *apiError {
	r := c.r
	if r.ContentLength > MaxBodyBytes {
		return &apiError{status: http.StatusRequestEntityTooLarge, code: contract.ErrorCodeBadRequest, msg: "request body exceeds 64 KiB"}
	}
	if r.Body != nil && !rt.stream {
		r.Body = http.MaxBytesReader(c.w, r.Body, MaxBodyBytes)
	}
	if rt.public {
		if rt.ipLimit != nil && !rt.ipLimit.Allow(clientIP(c.origin)) {
			e := errRate(10)
			s.deny(r, "", "api.rate_limited", e, map[string]any{"route": rt.method + " " + rt.path})
			return e
		}
	} else {
		tok, ok := tokens.ParseBearer(r.Header.Get("Authorization"))
		var p tokens.Principal
		var err error
		if ok {
			p, err = s.auth.Authenticate(r.Context(), tok)
		}
		if !ok || err != nil {
			if ok && !errors.Is(err, tokens.ErrUnauthorized) {
				s.log.Error("api: authenticate", "err", err)
				return errUnavailable("authentication is temporarily unavailable")
			}
			e := errUnauthorized()
			if !s.failLim.Allow(clientIP(c.origin)) {
				e = errRate(30)
			}
			s.deny(r, "", "api.unauthorized", e, map[string]any{"route": rt.method + " " + rt.path})
			return e
		}
		c.p = p
		if !s.lim.Requests.Allow(p.DeviceID) {
			e := errRate(1)
			s.deny(r, p.DeviceID, "api.rate_limited", e, map[string]any{"route": rt.method + " " + rt.path})
			return e
		}
		if rt.scope != "" && !p.Has(rt.scope) {
			e := errForbidden("device lacks the " + string(rt.scope) + " scope")
			s.deny(r, p.DeviceID, "api.scope_denied", e, map[string]any{"route": rt.method + " " + rt.path, "scope": string(rt.scope)})
			return e
		}
	}
	ctx := r.Context()
	if !rt.stream {
		_ = http.NewResponseController(c.w).SetWriteDeadline(time.Now().Add(handlerTimeout + 5*time.Second))
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, handlerTimeout)
		defer cancel()
	}
	c.ctx = ctx
	return rt.handle(c)
}
