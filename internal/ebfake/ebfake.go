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
	"strconv"
	"strings"
	"sync"
)

// Server is a running fake.
type Server struct {
	srv *httptest.Server

	mu       sync.Mutex
	apps     map[string]*app     // by application id
	sessions map[string]*session // by session id
	accounts map[string]*Account // by uid
	failures map[string]failure  // by path prefix
	banks    []Bank
	auths    []Authorization
	codes    map[string]int // code → authorization index
	hold     chan struct{}  // while set, POST /sessions waits for it to close
	requests []string       // "METHOD /path" of every request
}

// Account is an account the fake bank holds: what a session lists, its rows and its balance.
type Account struct {
	UID      string
	Name     string
	Currency string
	IBAN     string
	Rows     []Row
	Balance  string // the closing booked balance, signed; "" has none
}

// Row is one booked transaction.
type Row struct {
	Reference  string
	Date       string // YYYY-MM-DD
	Amount     string // unsigned decimal
	Debit      bool
	Payee      string
	Remittance []string
}

// Bank is one entry of the catalog.
type Bank struct {
	Name    string
	Country string
	// ConsentSeconds is the bank's maximum consent validity; 0 publishes none.
	ConsentSeconds int64
	// Accounts are what a session at this bank shares once the person logs in.
	Accounts []*Account
}

// Authorization is one authorization Bridge started: what it asked for.
type Authorization struct {
	Bank        string
	Country     string
	State       string
	RedirectURL string
	ValidUntil  string
}

type session struct {
	accounts   []string
	validUntil string
}

type failure struct {
	status int
	body   string
}

type app struct {
	key       *rsa.PublicKey
	redirects []string
	active    bool
}

// New starts a fake. Close it when done.
func New() *Server {
	s := &Server{apps: map[string]*app{}, sessions: map[string]*session{}, accounts: map[string]*Account{},
		failures: map[string]failure{}, codes: map[string]int{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /application", s.application)
	mux.HandleFunc("GET /aspsps", s.aspsps)
	mux.HandleFunc("POST /auth", s.auth)
	mux.HandleFunc("POST /sessions", s.createSession)
	mux.HandleFunc("GET /sessions/{id}", s.sessionDetails)
	mux.HandleFunc("DELETE /sessions/{id}", s.deleteSession)
	mux.HandleFunc("GET /accounts/{uid}/transactions", s.transactions)
	mux.HandleFunc("GET /accounts/{uid}/balances", s.balances)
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

// AddBank adds a bank to the catalog.
func (s *Server) AddBank(b Bank) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.banks = append(s.banks, b)
}

// Authorizations returns every authorization started so far.
func (s *Server) Authorizations() []Authorization {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Authorization(nil), s.auths...)
}

func (s *Server) aspsps(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(w, r); !ok {
		return
	}
	country := r.URL.Query().Get("country")
	s.mu.Lock()
	out := []map[string]any{}
	for _, b := range s.banks {
		if country == "" || b.Country == country {
			e := map[string]any{"name": b.Name, "country": b.Country, "psu_types": []string{"personal"}}
			if b.ConsentSeconds > 0 {
				e["maximum_consent_validity"] = b.ConsentSeconds
			}
			out = append(out, e)
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"aspsps": out})
}

func (s *Server) auth(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(w, r); !ok {
		return
	}
	var req struct {
		Access struct {
			ValidUntil string `json:"valid_until"`
		} `json:"access"`
		ASPSP struct {
			Name    string `json:"name"`
			Country string `json:"country"`
		} `json:"aspsp"`
		State       string `json:"state"`
		RedirectURL string `json:"redirect_url"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.State == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "WRONG_REQUEST_PARAMETERS"})
		return
	}
	s.mu.Lock()
	s.auths = append(s.auths, Authorization{Bank: req.ASPSP.Name, Country: req.ASPSP.Country, State: req.State,
		RedirectURL: req.RedirectURL, ValidUntil: req.Access.ValidUntil})
	n := len(s.auths)
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]string{"url": "https://bank.example.net/login/" + strconv.Itoa(n)})
}

// Approve is the person logging in at the bank for the authorization started with state: it returns
// the code the bank sends back with the browser.
func (s *Server) Approve(state string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.auths {
		if a.State == state {
			code := "code-" + strconv.Itoa(i+1)
			s.codes[code] = i
			return code, true
		}
	}
	return "", false
}

// HoldSessions makes code exchanges wait until the returned function is called.
func (s *Server) HoldSessions() (release func()) {
	ch := make(chan struct{})
	s.mu.Lock()
	s.hold = ch
	s.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			s.mu.Lock()
			s.hold = nil
			s.mu.Unlock()
			close(ch)
		})
	}
}

// createSession exchanges an approved code for a session that shares the bank's accounts.
func (s *Server) createSession(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(w, r); !ok {
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	hold := s.hold
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	i, ok := s.codes[req.Code]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "WRONG_AUTHORIZATION_CODE"})
		return
	}
	delete(s.codes, req.Code)
	a := s.auths[i]
	var bank *Bank
	for j := range s.banks {
		if s.banks[j].Name == a.Bank && s.banks[j].Country == a.Country {
			bank = &s.banks[j]
		}
	}
	if bank == nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "ASPSP_NOT_FOUND"})
		return
	}
	id := "session-" + strconv.Itoa(len(s.sessions)+1)
	sess := &session{validUntil: a.ValidUntil}
	out := []map[string]any{}
	for _, acc := range bank.Accounts {
		s.accounts[acc.UID] = acc
		sess.accounts = append(sess.accounts, acc.UID)
		out = append(out, accountJSON(acc))
	}
	s.sessions[id] = sess
	writeJSON(w, http.StatusOK, map[string]any{"session_id": id, "accounts": out, "access": map[string]string{"valid_until": a.ValidUntil}})
}

// AddSession makes a session that shares the accounts, as a completed authorization would.
func (s *Server) AddSession(id, validUntil string, accounts ...*Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := &session{validUntil: validUntil}
	for _, a := range accounts {
		s.accounts[a.UID] = a
		sess.accounts = append(sess.accounts, a.UID)
	}
	s.sessions[id] = sess
}

// SetRows replaces an account's rows.
func (s *Server) SetRows(uid string, rows ...Row) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.accounts[uid]; a != nil {
		a.Rows = rows
	}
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

// Count returns how many requests so far were "METHOD /path" with the given prefix.
func (s *Server) Count(prefix string) int {
	n := 0
	for _, r := range s.Requests() {
		if strings.HasPrefix(r, prefix) {
			n++
		}
	}
	return n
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

func accountJSON(a *Account) map[string]any {
	return map[string]any{"uid": a.UID, "name": a.Name, "currency": a.Currency, "identification_hash": "hash-" + a.IBAN,
		"account_id": map[string]any{"iban": a.IBAN}}
}

func (s *Server) sessionDetails(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(w, r); !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess := s.sessions[r.PathValue("id")]
	if sess == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
		return
	}
	data := []map[string]any{}
	for _, uid := range sess.accounts {
		data = append(data, accountJSON(s.accounts[uid]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "AUTHORIZED", "accounts": sess.accounts, "accounts_data": data,
		"access": map[string]any{"valid_until": sess.validUntil}})
}

// Live reports whether a session exists and was not revoked.
func (s *Server) Live(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sessions[id] != nil
}

// Sessions returns the ids of the live sessions.
func (s *Server) Sessions() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for id := range s.sessions {
		out = append(out, id)
	}
	return out
}

func (s *Server) deleteSession(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authorize(w, r); !ok {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sessions[r.PathValue("id")] == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
		return
	}
	delete(s.sessions, r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]string{})
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) (*Account, bool) {
	if _, ok := s.authorize(w, r); !ok {
		return nil, false
	}
	s.mu.Lock()
	a := s.accounts[r.PathValue("uid")]
	s.mu.Unlock()
	if a == nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "NOT_FOUND"})
		return nil, false
	}
	return a, true
}

func (s *Server) transactions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.account(w, r)
	if !ok {
		return
	}
	s.mu.Lock()
	rows := append([]Row(nil), a.Rows...)
	s.mu.Unlock()
	out := []map[string]any{}
	for _, row := range rows {
		indicator, party := "CRDT", "debtor"
		if row.Debit {
			indicator, party = "DBIT", "creditor"
		}
		t := map[string]any{"entry_reference": row.Reference, "transaction_amount": map[string]string{"amount": row.Amount,
			"currency": a.Currency}, "credit_debit_indicator": indicator, "status": "BOOK", "booking_date": row.Date,
			"value_date": row.Date, "remittance_information": row.Remittance}
		if row.Payee != "" {
			t[party] = map[string]string{"name": row.Payee}
		}
		out = append(out, t)
	}
	writeJSON(w, http.StatusOK, map[string]any{"transactions": out})
}

func (s *Server) balances(w http.ResponseWriter, r *http.Request) {
	a, ok := s.account(w, r)
	if !ok {
		return
	}
	out := []map[string]any{}
	if a.Balance != "" {
		amount, indicator := a.Balance, "CRDT"
		if rest, neg := strings.CutPrefix(amount, "-"); neg {
			amount, indicator = rest, "DBIT"
		}
		out = append(out, map[string]any{"balance_type": "CLBD", "balance_amount": map[string]string{"amount": amount,
			"currency": a.Currency}, "credit_debit_indicator": indicator, "reference_date": "2026-12-01"})
	}
	writeJSON(w, http.StatusOK, map[string]any{"balances": out})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
