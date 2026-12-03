package front

import (
	"context"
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
		{Method: http.MethodGet, Pattern: "/v1/sync/challenge", Cap: NoBody},
		{Method: http.MethodPost, Pattern: "/v1/sync", Cap: 8 << 10},
		{Method: http.MethodGet, Pattern: "/v1/sync/{job_id}", Cap: NoBody},
		{Method: http.MethodGet, Pattern: "/v1/outbox", Cap: NoBody},
		{Method: http.MethodGet, Pattern: "/v1/outbox/{export_id}", Cap: NoBody},
		{Method: http.MethodPost, Pattern: "/v1/outbox/{export_id}/ack", Cap: 1 << 10},
		{Method: http.MethodPost, Pattern: "/v1/outbox/{export_id}/reject", Cap: 32 << 10},
		{Method: http.MethodGet, Pattern: "/eb/callback", Cap: NoBody},
		{Method: http.MethodGet, Pattern: "/gc/callback/{state}", Cap: NoBody},
	}
}

// health never starts a vault process.
func health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, healthBody)
}

type clientKey struct{}

// Client returns the client key front found for a request on the phone port: "" for GET /healthz
// without an address.
func Client(r *http.Request) string {
	k, _ := r.Context().Value(clientKey{}).(string)
	return k
}

// Gatekeeper runs after a request's client is known and before its route: the limits. It answers
// and returns false to stop the request.
type Gatekeeper func(w http.ResponseWriter, r *http.Request, client string) bool

// PhoneHandler serves 8787. In order: the answer headers, the Host, duplicate headers, the client
// address, the gatekeeper, the route (404, 405 with Allow), the body rules, then the route's handler.
func PhoneHandler(s Settings, routes []Route, gate Gatekeeper) http.Handler {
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
		client, err := ClientKey(s, PhonePort, r.Header)
		if err != nil {
			// The health check may come from inside the container, past no ingress.
			if r.Method != http.MethodGet || path != "/healthz" {
				WriteError(w, api.InvalidRequest)
				return
			}
			client = ""
		}
		r = r.WithContext(context.WithValue(r.Context(), clientKey{}, client))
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
		if !checkBody(w, r, rt) {
			return
		}
		if rt.Handler == nil {
			WriteError(w, api.Unavailable)
			return
		}
		rt.Handler.ServeHTTP(w, r)
	})
}
