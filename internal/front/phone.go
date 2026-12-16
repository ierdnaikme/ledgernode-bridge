package front

import (
	"net/http"
	"sort"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// healthBody is GET /healthz's answer.
var healthBody = wire.MustMarshal(wire.Object{"status": "ok"})

// Routes is the phone port's route table (spec/api.md, section 2). A route whose handler is nil
// answers 503 until it is built.
func Routes() []Route {
	return []Route{
		{Method: http.MethodGet, Pattern: "/healthz", Cap: NoBody, Handler: http.HandlerFunc(health)},
		{Method: http.MethodPost, Pattern: "/v1/pair/complete", Cap: 2 << 10},
		{Method: http.MethodGet, Pattern: "/v1/sync/challenge", Cap: NoBody, Auth: AuthToken},
		{Method: http.MethodPost, Pattern: "/v1/sync", Cap: 8 << 10, Auth: AuthSigned, Op: wire.OpSync},
		{Method: http.MethodGet, Pattern: "/v1/sync/{job_id}", Cap: NoBody, Auth: AuthToken},
		{Method: http.MethodGet, Pattern: "/v1/outbox", Cap: NoBody, Auth: AuthToken},
		{Method: http.MethodGet, Pattern: "/v1/outbox/{export_id}", Cap: NoBody, Auth: AuthToken},
		{Method: http.MethodPost, Pattern: "/v1/outbox/{export_id}/ack", Cap: 1 << 10, Auth: AuthSigned, Op: wire.OpAck},
		{Method: http.MethodPost, Pattern: "/v1/outbox/{export_id}/reject", Cap: 32 << 10, Auth: AuthSigned, Op: wire.OpReject},
		{Method: http.MethodGet, Pattern: "/eb/callback", Cap: NoBody},
		{Method: http.MethodGet, Pattern: "/gc/callback/{state}", Cap: NoBody},
	}
}

// SetHandler gives the route with this method and pattern its handler.
func SetHandler(routes []Route, method, pattern string, h http.Handler) {
	for i := range routes {
		if routes[i].Method == method && routes[i].Pattern == pattern {
			routes[i].Handler = h
			return
		}
	}
	panic("front: no route " + method + " " + pattern)
}

// SetBefore gives the route with this method and pattern a check that runs before its body is read.
func SetBefore(routes []Route, method, pattern string, before func(http.ResponseWriter, *http.Request) bool) {
	for i := range routes {
		if routes[i].Method == method && routes[i].Pattern == pattern {
			routes[i].Before = before
			return
		}
	}
	panic("front: no route " + method + " " + pattern)
}

// health never starts a vault process.
func health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthBody)
}

type clientKey struct{}

// Client returns the client key front found for a request on the phone port.
func Client(r *http.Request) string {
	k, _ := r.Context().Value(clientKey{}).(string)
	return k
}

// Gatekeeper runs after a request's client is known and before its route: the limits. It answers
// and returns false to stop the request.
type Gatekeeper func(w http.ResponseWriter, r *http.Request, client string) bool

// PhoneHandler serves 8787. In order: the answer headers, the Host, duplicate headers, the client
// address, the gatekeeper, the route (404, 405 with Allow), the route's own check before the body, the token and the revoke marker (401), the
// body rules (400, 413), the signature (401), the body's type (400), then the route's handler.
func PhoneHandler(s Settings, routes []Route, gate Gatekeeper, auth *Auth) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetHeaders(w.Header())
		path := r.URL.Path
		if !HostAllowed(s, PhonePort, r.Host, r.Method, path) {
			WriteError(w, api.ForbiddenHost)
			return
		}
		if DuplicateHeader(r) != "" {
			WriteError(w, api.InvalidRequest)
			return
		}
		// Every request, the health check included, carries exactly one client address.
		client, err := ClientKey(s, PhonePort, r.Header)
		if err != nil {
			WriteError(w, api.InvalidRequest)
			return
		}
		r = withValue(r, clientKey{}, client)
		if gate != nil && !gate(w, r, client) {
			return
		}
		rt, vals, allow := match(routes, path, r.Method)
		if rt == nil {
			if len(allow) > 0 && strings.HasPrefix(path, "/v1/") {
				sort.Strings(allow)
				w.Header().Set("Allow", strings.Join(allow, ", "))
				WriteError(w, api.MethodNotAllowed)
				return
			}
			WriteError(w, api.NotFound)
			return
		}
		for k, v := range vals {
			r.SetPathValue(k, v)
		}
		if rt.Before != nil && !rt.Before(w, r) {
			return
		}
		var phone *Phone
		if rt.Auth != AuthNone {
			ok := false
			if auth != nil {
				phone, ok = auth.Phone(r)
			}
			if !ok {
				WriteError(w, api.Unauthorized)
				return
			}
			r = withValue(r, phoneKey{}, phone)
		}
		body, ok := readBody(w, r, rt)
		if !ok {
			return
		}
		if rt.Auth == AuthSigned && !phone.Verify(r, rt.Op, body) {
			WriteError(w, api.Unauthorized)
			return
		}
		if rt.Cap != NoBody {
			if !jsonType(r) {
				WriteError(w, api.InvalidRequest)
				return
			}
			r = withValue(r, bodyKey{}, body)
		}
		if rt.Handler == nil {
			WriteError(w, api.Unavailable)
			return
		}
		rt.Handler.ServeHTTP(w, r)
	})
}
