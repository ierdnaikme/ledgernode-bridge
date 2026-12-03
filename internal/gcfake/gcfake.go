// Package gcfake is a local fake of GoCardless's Bank Account Data API for tests: one secret pair that
// mints access tokens, and requests checked against them. No test calls the real provider.
package gcfake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Server is a running fake.
type Server struct {
	srv *httptest.Server

	mu        sync.Mutex
	secretID  string
	secretKey string
	tokens    map[string]bool
	requests  []string
	failures  map[string]failure
	next      int
}

type failure struct {
	status int
	body   string
}

// New starts a fake that accepts one secret pair. Close it when done.
func New(secretID, secretKey string) *Server {
	s := &Server{secretID: secretID, secretKey: secretKey, tokens: map[string]bool{}, failures: map[string]failure{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/token/new/", s.token)
	s.srv = httptest.NewServer(s.record(mux))
	return s
}

// URL is the fake's base URL.
func (s *Server) URL() string { return s.srv.URL }

// Close stops the fake.
func (s *Server) Close() { s.srv.Close() }

// Requests returns "METHOD /path" for every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

// Count returns how many requests so far started with prefix ("METHOD /path").
func (s *Server) Count(prefix string) int {
	n := 0
	for _, r := range s.Requests() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
}

// Fail makes every request whose path starts with prefix answer status with body, until Heal.
func (s *Server) Fail(prefix string, status int, body string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures[prefix] = failure{status: status, body: body}
}

// Heal ends every Fail.
func (s *Server) Heal() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.failures)
}

func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		var f *failure
		for prefix, v := range s.failures {
			if strings.HasPrefix(r.URL.Path, prefix) {
				f = &v
				break
			}
		}
		s.mu.Unlock()
		if f != nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(f.status)
			_, _ = w.Write([]byte(f.body))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SecretID  string `json:"secret_id"`
		SecretKey string `json:"secret_key"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	defer s.mu.Unlock()
	if req.SecretID != s.secretID || req.SecretKey != s.secretKey {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"summary": "Authentication failed", "status_code": 401})
		return
	}
	s.next++
	token := "token-" + strings.Repeat("t", 8) + "-" + string(rune('a'+s.next%26))
	s.tokens[token] = true
	writeJSON(w, http.StatusOK, map[string]any{"access": token, "access_expires": 86400, "refresh": "unused", "refresh_expires": 2592000})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
