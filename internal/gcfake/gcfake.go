// Package gcfake is a local fake of GoCardless's Bank Account Data API for tests: one secret pair that
// mints access tokens, and requests checked against them. No test calls the real provider.
package gcfake

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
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

	institutions []*Institution
	agreements   map[string]string // id → institution id
	requisitions map[string]*requisition
	redirects    []string // every requisition's redirect, in order
	accounts     map[string]*Account
	hold         chan struct{} // while set, reading a requisition waits for it to close
}

// Institution is one bank of the catalog, with the accounts a person who logs in there shares.
type Institution struct {
	ID        string
	Name      string
	Countries []string
	Accounts  []*Account
}

// Account is an account at an institution, with its booked rows.
type Account struct {
	ID       string
	Name     string
	Currency string
	IBAN     string
	Rows     []Row
}

// Row is one booked transaction.
type Row struct {
	Reference  string
	Date       string
	Amount     string // signed decimal
	Payee      string
	Remittance string
}

type requisition struct {
	id          string
	institution string
	agreement   string
	redirect    string
	status      string
	accounts    []string
}

type failure struct {
	status int
	body   string
}

// New starts a fake that accepts one secret pair. Close it when done.
func New(secretID, secretKey string) *Server {
	s := &Server{secretID: secretID, secretKey: secretKey, tokens: map[string]bool{}, failures: map[string]failure{},
		agreements: map[string]string{}, requisitions: map[string]*requisition{}, accounts: map[string]*Account{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v2/token/new/", s.token)
	mux.HandleFunc("GET /api/v2/institutions/", s.institutionsList)
	mux.HandleFunc("GET /api/v2/institutions/{id}/", s.institution)
	mux.HandleFunc("POST /api/v2/agreements/enduser/", s.agreement)
	mux.HandleFunc("DELETE /api/v2/agreements/enduser/{id}/", s.ok)
	mux.HandleFunc("POST /api/v2/requisitions/", s.createRequisition)
	mux.HandleFunc("GET /api/v2/requisitions/{id}/", s.readRequisition)
	mux.HandleFunc("DELETE /api/v2/requisitions/{id}/", s.deleteRequisition)
	mux.HandleFunc("GET /api/v2/accounts/{id}/", s.accountMetadata)
	mux.HandleFunc("GET /api/v2/accounts/{id}/details/", s.accountDetails)
	mux.HandleFunc("GET /api/v2/accounts/{id}/transactions/", s.transactions)
	mux.HandleFunc("GET /api/v2/accounts/{id}/balances/", s.balances)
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

// AddInstitution adds a bank to the catalog.
func (s *Server) AddInstitution(i *Institution) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.institutions = append(s.institutions, i)
	for _, a := range i.Accounts {
		s.accounts[a.ID] = a
	}
}

// Redirects returns the redirect address of every requisition, in the order they were made.
func (s *Server) Redirects() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.redirects...)
}

// Link is the person logging in at the bank for the requisition whose redirect ends with state: it
// becomes linked to the institution's accounts.
func (s *Server) Link(state string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.requisitions {
		if strings.HasSuffix(r.redirect, "/gc/callback/"+state) {
			r.status = "LN"
			for _, i := range s.institutions {
				if i.ID == r.institution {
					for _, a := range i.Accounts {
						r.accounts = append(r.accounts, a.ID)
					}
				}
			}
			return true
		}
	}
	return false
}

// Live reports whether a requisition exists and was not deleted.
func (s *Server) Live(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.requisitions[id] != nil
}

// HoldRequisitions makes reading a requisition wait until the returned function is called.
func (s *Server) HoldRequisitions() (release func()) {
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

func (s *Server) ok(w http.ResponseWriter, r *http.Request) {
	if s.authorized(w, r) {
		writeJSON(w, http.StatusOK, map[string]string{"summary": "deleted"})
	}
}

func institutionJSON(i *Institution) map[string]any {
	return map[string]any{"id": i.ID, "name": i.Name, "bic": "EXAMPLEXX", "transaction_total_days": "540",
		"max_access_valid_for_days": "180", "countries": i.Countries}
}

func (s *Server) institutionsList(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	country := r.URL.Query().Get("country")
	s.mu.Lock()
	out := []map[string]any{}
	for _, i := range s.institutions {
		for _, c := range i.Countries {
			if c == country {
				out = append(out, institutionJSON(i))
			}
		}
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) institution(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, i := range s.institutions {
		if i.ID == r.PathValue("id") {
			writeJSON(w, http.StatusOK, institutionJSON(i))
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]any{"summary": "Not found", "status_code": 404})
}

func (s *Server) agreement(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	var req struct {
		InstitutionID string `json:"institution_id"`
		History       int    `json:"max_historical_days"`
		Access        int    `json:"access_valid_for_days"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	id := "agr-" + strconv.Itoa(len(s.agreements)+1)
	s.agreements[id] = req.InstitutionID
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "institution_id": req.InstitutionID,
		"max_historical_days": req.History, "access_valid_for_days": req.Access, "accepted": ""})
}

func (s *Server) requisitionJSON(q *requisition) map[string]any {
	accounts := q.accounts
	if accounts == nil {
		accounts = []string{}
	}
	return map[string]any{"id": q.id, "status": q.status, "accounts": accounts, "agreement": q.agreement,
		"institution_id": q.institution, "link": "https://bank.example.net/gc/" + q.id}
}

func (s *Server) createRequisition(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	var req struct {
		Redirect      string `json:"redirect"`
		InstitutionID string `json:"institution_id"`
		Agreement     string `json:"agreement"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	s.mu.Lock()
	q := &requisition{id: "req-" + strconv.Itoa(len(s.redirects)+1), institution: req.InstitutionID,
		agreement: req.Agreement, redirect: req.Redirect, status: "CR"}
	s.requisitions[q.id] = q
	s.redirects = append(s.redirects, req.Redirect)
	out := s.requisitionJSON(q)
	s.mu.Unlock()
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) readRequisition(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	s.mu.Lock()
	hold := s.hold
	s.mu.Unlock()
	if hold != nil {
		<-hold
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	q := s.requisitions[r.PathValue("id")]
	if q == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"summary": "Not found", "status_code": 404})
		return
	}
	writeJSON(w, http.StatusOK, s.requisitionJSON(q))
}

func (s *Server) deleteRequisition(w http.ResponseWriter, r *http.Request) {
	if !s.authorized(w, r) {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.requisitions[r.PathValue("id")] == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"summary": "Not found", "status_code": 404})
		return
	}
	delete(s.requisitions, r.PathValue("id"))
	writeJSON(w, http.StatusOK, map[string]string{"summary": "Requisition deleted"})
}

func (s *Server) account(w http.ResponseWriter, r *http.Request) (*Account, bool) {
	if !s.authorized(w, r) {
		return nil, false
	}
	s.mu.Lock()
	a := s.accounts[r.PathValue("id")]
	s.mu.Unlock()
	if a == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"summary": "Not found", "status_code": 404})
		return nil, false
	}
	return a, true
}

func (s *Server) accountMetadata(w http.ResponseWriter, r *http.Request) {
	if a, ok := s.account(w, r); ok {
		institution := ""
		s.mu.Lock()
		for _, i := range s.institutions {
			for _, x := range i.Accounts {
				if x == a {
					institution = i.ID
				}
			}
		}
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, map[string]any{"id": a.ID, "status": "READY", "iban": a.IBAN, "institution_id": institution})
	}
}

func (s *Server) accountDetails(w http.ResponseWriter, r *http.Request) {
	if a, ok := s.account(w, r); ok {
		writeJSON(w, http.StatusOK, map[string]any{"account": map[string]any{"resourceId": a.ID, "iban": a.IBAN,
			"currency": a.Currency, "name": a.Name}})
	}
}

func (s *Server) transactions(w http.ResponseWriter, r *http.Request) {
	a, ok := s.account(w, r)
	if !ok {
		return
	}
	booked := []map[string]any{}
	s.mu.Lock()
	for _, row := range a.Rows {
		t := map[string]any{"entryReference": row.Reference, "bookingDate": row.Date, "valueDate": row.Date,
			"transactionAmount":                 map[string]string{"amount": row.Amount, "currency": a.Currency},
			"remittanceInformationUnstructured": row.Remittance}
		if strings.HasPrefix(row.Amount, "-") {
			t["creditorName"] = row.Payee
		} else {
			t["debtorName"] = row.Payee
		}
		booked = append(booked, t)
	}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{"transactions": map[string]any{"booked": booked, "pending": []any{}}})
}

func (s *Server) balances(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.account(w, r); ok {
		writeJSON(w, http.StatusOK, map[string]any{"balances": []any{}})
	}
}

// authorized checks the request's bearer token.
func (s *Server) authorized(w http.ResponseWriter, r *http.Request) bool {
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	s.mu.Lock()
	known := ok && s.tokens[token]
	s.mu.Unlock()
	if !known {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"summary": "Invalid token", "status_code": 401})
	}
	return known
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
