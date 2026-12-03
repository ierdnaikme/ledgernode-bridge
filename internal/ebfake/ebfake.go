// Package ebfake is a local fake of Enable Banking's API for tests: applications registered with a
// pasted public key, and requests checked against it as Enable Banking checks them. No test calls the
// real provider.
package ebfake

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
)

// Server is a running fake.
type Server struct {
	srv *httptest.Server

	mu       sync.Mutex
	apps     map[string]*app // by application id
	requests []string        // "METHOD /path" of every request
}

type app struct {
	key       *rsa.PublicKey
	redirects []string
	active    bool
}

// New starts a fake. Close it when done.
func New() *Server {
	s := &Server{apps: map[string]*app{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /application", s.application)
	s.srv = httptest.NewServer(s.record(mux))
	return s
}

// URL is the fake's base URL.
func (s *Server) URL() string { return s.srv.URL }

// Close stops the fake.
func (s *Server) Close() { s.srv.Close() }

// Register registers an application with a public key pasted as PEM text and its redirect URLs, as
// the control panel does.
func (s *Server) Register(appID, publicKeyPEM string, redirects ...string) error {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil || block.Type != "PUBLIC KEY" {
		return errors.New("ebfake: not a PEM public key")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return err
	}
	key, ok := pub.(*rsa.PublicKey)
	if !ok {
		return errors.New("ebfake: not an RSA key")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.apps[appID] = &app{key: key, redirects: redirects, active: true}
	return nil
}

// Requests returns "METHOD /path" for every request so far.
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func (s *Server) record(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.Method+" "+r.URL.Path)
		s.mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// authorize checks the request's RS256 token against the application its key id names, and answers
// 401 as Enable Banking does when it fails.
func (s *Server) authorize(w http.ResponseWriter, r *http.Request) (*app, bool) {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.Split(token, ".")
	if !ok || len(parts) != 3 {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "WRONG_CREDENTIALS_PROVIDED"})
		return nil, false
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err == nil {
		err = json.Unmarshal(raw, &header)
	}
	s.mu.Lock()
	a := s.apps[header.Kid]
	s.mu.Unlock()
	sig, sigErr := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || sigErr != nil || header.Alg != "RS256" || a == nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "WRONG_CREDENTIALS_PROVIDED"})
		return nil, false
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if rsa.VerifyPKCS1v15(a.key, crypto.SHA256, digest[:], sig) != nil {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "WRONG_CREDENTIALS_PROVIDED"})
		return nil, false
	}
	return a, true
}

func (s *Server) application(w http.ResponseWriter, r *http.Request) {
	a, ok := s.authorize(w, r)
	if !ok {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": "Example application", "environment": "SANDBOX",
		"active": a.active, "redirect_urls": a.redirects})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
