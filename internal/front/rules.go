package front

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
)

// Port names the three ports (spec/api.md).
type Port int

// The three ports.
const (
	PhonePort         Port = 8787 // the phone API, the bank callbacks, the health check
	AdminPort         Port = 8788 // the admin page through the ingress
	AdminLoopbackPort Port = 8789 // the admin page from the host's own 127.0.0.1:8788
)

// Loopback names: the only Host values on 8789 (spec/api.md, section 1).
var loopbackHosts = map[string]bool{"localhost:8788": true, "127.0.0.1:8788": true}

// HostAllowed reports whether a request may come by this Host on this port. localhost is accepted
// on 8787 for GET /healthz only.
func HostAllowed(s Settings, port Port, host, method, path string) bool {
	switch port {
	case PhonePort:
		return host == s.PhoneHost || (host == "localhost" && method == http.MethodGet && path == "/healthz")
	case AdminPort:
		return host == s.AdminHost
	case AdminLoopbackPort:
		return loopbackHosts[host]
	}
	return false
}

// AdminOrigin is the exact Origin a changing admin request must carry: the origin of the name it
// came by.
func AdminOrigin(s Settings, port Port, host string) (string, bool) {
	switch {
	case port == AdminPort && host == s.AdminHost:
		return "https://" + s.AdminHost, true
	case port == AdminLoopbackPort && loopbackHosts[host]:
		return "http://" + host, true
	}
	return "", false
}

// singleHeaders may appear at most once in a request (spec/api.md, section 1).
var singleHeaders = []string{"Host", "Content-Type", "Content-Length", "Authorization", "Idempotency-Key", "Range", "X-LNB-Signature"}

// DuplicateHeader returns the first header the request repeats that must appear once, or "".
func DuplicateHeader(r *http.Request) string {
	for _, h := range singleHeaders {
		if len(r.Header.Values(h)) > 1 {
			return h
		}
	}
	return ""
}

// ErrNoAddress reports a request without exactly one client address in its profile's header.
var ErrNoAddress = errors.New("front: no single client address")

// LoopbackClient is the one client every connection on 8789 counts as: the host itself.
const LoopbackClient = "loopback"

// ClientKey identifies the client a request came from, for the limits: on 8787 and 8788 from exactly
// one header, the one the profile names, holding exactly one address; IPv6 counts per /64. On 8789 no
// header is read: every connection is the host's own. No other header is ever read.
func ClientKey(s Settings, port Port, h http.Header) (string, error) {
	if port == AdminLoopbackPort {
		return LoopbackClient, nil
	}
	values := h.Values(s.Profile.AddressHeader())
	if len(values) != 1 {
		return "", ErrNoAddress
	}
	a, err := netip.ParseAddr(strings.TrimSpace(values[0]))
	if err != nil || a.Zone() != "" {
		return "", ErrNoAddress
	}
	a = a.Unmap()
	if a.Is4() {
		return "v4:" + a.String(), nil
	}
	p, err := a.Prefix(64)
	if err != nil {
		return "", ErrNoAddress
	}
	return "v6:" + p.String(), nil
}

// SetHeaders sets the headers every answer carries (spec/api.md, section 1).
func SetHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	h.Set("Permissions-Policy", "camera=(), geolocation=(), microphone=(), payment=(), usb=()")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
}

// WriteError answers with an error code's status and its body, {"error":"<code>"}.
func WriteError(w http.ResponseWriter, code api.Code) {
	writeJSON(w, code.Status(), code.Body())
}

func writeJSON(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	w.WriteHeader(status)
	_, _ = w.Write(body) //nolint:gosec // canonical JSON for the phone, never a page
}

// NoBody is a route's cap when it takes no body.
const NoBody = -1

// Route is one route of the phone port (spec/api.md, section 2). Pattern segments in braces match one
// non-empty segment, which the handler reads with r.PathValue.
type Route struct {
	Method  string
	Pattern string
	Cap     int64    // the body cap in bytes, or NoBody
	Auth    AuthKind // what the route asks of the phone
	Op      string   // the signed operation, for AuthSigned
	// Before, if set, runs after the route matched and before the token or the body is read; it
	// answers and returns false to stop the request.
	Before  func(w http.ResponseWriter, r *http.Request) bool
	Handler http.Handler
}

// match returns the route for a path and method. When none takes the method but some serve the path,
// it returns their methods, for Allow.
func match(routes []Route, path, method string) (*Route, map[string]string, []string) {
	segs := strings.Split(path, "/")
	var best *Route
	var bestVals map[string]string
	bestScore := -1
	var allow []string
	for i := range routes {
		rt := &routes[i]
		vals, score, ok := matchPattern(rt.Pattern, segs)
		if !ok {
			continue
		}
		if rt.Method != method {
			if !contains(allow, rt.Method) {
				allow = append(allow, rt.Method)
			}
			continue
		}
		if score > bestScore {
			best, bestVals, bestScore = rt, vals, score
		}
	}
	return best, bestVals, allow
}

// matchPattern matches path segments against a pattern; the score counts literal segments, so the
// most literal route wins.
func matchPattern(pattern string, segs []string) (map[string]string, int, bool) {
	ps := strings.Split(pattern, "/")
	if len(ps) != len(segs) {
		return nil, 0, false
	}
	var vals map[string]string
	score := 0
	for i, p := range ps {
		if name, ok := strings.CutPrefix(p, "{"); ok {
			if segs[i] == "" {
				return nil, 0, false
			}
			if vals == nil {
				vals = map[string]string{}
			}
			vals[strings.TrimSuffix(name, "}")] = segs[i]
			continue
		}
		if p != segs[i] {
			return nil, 0, false
		}
		score++
	}
	return vals, score, true
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// readBody applies a route's body rules: no body where it takes none, and at most its cap, declared
// or read. It answers the error itself and returns false when the request stops here.
func readBody(w http.ResponseWriter, r *http.Request, rt *Route) ([]byte, bool) {
	hasBody := r.ContentLength != 0 || len(r.TransferEncoding) > 0
	if rt.Cap == NoBody {
		if hasBody {
			WriteError(w, api.InvalidRequest)
			return nil, false
		}
		return nil, true
	}
	if r.ContentLength > rt.Cap {
		WriteError(w, api.PayloadTooLarge)
		return nil, false
	}
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.Cap))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		WriteError(w, api.PayloadTooLarge)
		return nil, false
	case err != nil:
		WriteError(w, api.InvalidRequest)
		return nil, false
	}
	return b, true
}

// jsonType reports whether a request says its body is exactly application/json.
func jsonType(r *http.Request) bool {
	mt, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	return err == nil && mt == "application/json" && len(params) == 0
}
