// Package adminweb serves the admin page inside the vault process on connections front handed over
// unread (spec/api.md, sections 1 and 6; spec/operations.md, section 3).
package adminweb

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

const (
	// Cookie names use the __Host- prefix: Secure, HttpOnly, SameSite=Strict, Path=/, no Domain.
	sessionCookieName  = "__Host-lnbridge_session"
	formCSRFCookieName = "__Host-lnbridge_form_csrf"

	tokenBytes       = 32
	maxSessions      = 8
	formCSRFLifetime = 15 * time.Minute

	bootCSRFNonceBytes = 16
	bootCSRFMACBytes   = 16
	bootCSRFSize       = bootCSRFNonceBytes + 8 + bootCSRFMACBytes
)

var (
	errInvalidSession = errors.New("adminweb: invalid session")
	errInvalidCSRF    = errors.New("adminweb: invalid CSRF token")
	errTooMany        = errors.New("adminweb: too many sessions")
)

// Session is one authenticated admin browser session, bound to a vaultproc.Work.
type Session struct {
	Work      *vaultproc.Work
	CSRFToken string

	digest     [sha256.Size]byte
	csrfDigest [sha256.Size]byte

	mu      sync.Mutex
	cred    []byte   // derived passphrase credential, wiped when the session ends
	notices []string // what finished in the background, for the next banks page
	pending int      // bank authorizations finishing in the background
}

// note leaves a line for the session's next banks page.
func (s *Session) note(line string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notices = append(s.notices, line)
}

// takeNotes returns the lines left since the last call, and how many authorizations still finish.
func (s *Session) takeNotes() ([]string, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.notices
	s.notices = nil
	return n, s.pending
}

func (s *Session) finishing(delta int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pending += delta
}

// Wipe erases the session's derived credential.
func (s *Session) Wipe() {
	s.mu.Lock()
	defer s.mu.Unlock()
	wire.Wipe(s.cred)
	s.cred = nil
}

// credential returns a copy of the session's derived passphrase credential, which opens the vault
// without running Argon2id again, or false once the session has ended. The caller wipes the copy.
func (s *Session) credential() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cred == nil {
		return nil, false
	}
	return append([]byte(nil), s.cred...), true
}

// sessionStore holds live admin sessions in vault-process memory only. Process exit erases every
// session by construction.
type sessionStore struct {
	mu       sync.Mutex
	sessions map[[sha256.Size]byte]*Session
}

func newSessionStore() *sessionStore {
	return &sessionStore{sessions: make(map[[sha256.Size]byte]*Session, 2)}
}

// create issues a new session bound to work and returns the raw session cookie value and session.
// When work ends (sign-out, idle timeout, or hard limit), the session is removed and wiped.
func (s *sessionStore) create(work *vaultproc.Work, derivedCred []byte) (string, *Session, error) {
	sessToken, sessDigest, err := newRandomToken()
	if err != nil {
		return "", nil, err
	}
	csrfToken, csrfDigest, err := newRandomToken()
	if err != nil {
		return "", nil, err
	}
	credCopy := make([]byte, len(derivedCred))
	copy(credCopy, derivedCred)

	sess := &Session{
		Work:       work,
		CSRFToken:  csrfToken,
		digest:     sessDigest,
		csrfDigest: csrfDigest,
		cred:       credCopy,
	}

	s.mu.Lock()
	if len(s.sessions) >= maxSessions {
		s.mu.Unlock()
		sess.Wipe()
		return "", nil, errTooMany
	}
	s.sessions[sessDigest] = sess
	s.mu.Unlock()

	go func() {
		<-work.Done()
		s.deleteByDigest(sessDigest)
	}()

	return sessToken, sess, nil
}

// authenticate validates the session cookie and touches the session's idle clock.
func (s *sessionStore) authenticate(sessionToken string) (*Session, error) {
	digest, err := decodeTokenDigest(sessionToken)
	if err != nil {
		return nil, errInvalidSession
	}
	s.mu.Lock()
	sess := s.sessions[digest]
	s.mu.Unlock()
	if sess == nil {
		return nil, errInvalidSession
	}
	if !sess.Work.Touch() {
		s.deleteByDigest(digest)
		return nil, errInvalidSession
	}
	return sess, nil
}

// verifyCSRF checks a submitted form CSRF token against the session's bound CSRF token.
func (s *Session) verifyCSRF(submitted string) error {
	digest, err := decodeTokenDigest(submitted)
	if err != nil {
		return errInvalidCSRF
	}
	if subtle.ConstantTimeCompare(s.csrfDigest[:], digest[:]) != 1 {
		return errInvalidCSRF
	}
	return nil
}

func (s *sessionStore) deleteByDigest(digest [sha256.Size]byte) {
	s.mu.Lock()
	sess := s.sessions[digest]
	delete(s.sessions, digest)
	s.mu.Unlock()
	if sess != nil {
		sess.Wipe()
	}
}

func (s *sessionStore) clear() {
	s.mu.Lock()
	all := make([]*Session, 0, len(s.sessions))
	for k, sess := range s.sessions {
		all = append(all, sess)
		delete(s.sessions, k)
	}
	s.mu.Unlock()
	for _, sess := range all {
		sess.Work.End()
		sess.Wipe()
	}
}

func newRandomToken() (string, [sha256.Size]byte, error) {
	raw := make([]byte, tokenBytes)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", [sha256.Size]byte{}, fmt.Errorf("adminweb: random token: %w", err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	digest := sha256.Sum256(raw)
	wire.Wipe(raw)
	return encoded, digest, nil
}

func decodeTokenDigest(encoded string) ([sha256.Size]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(raw) != tokenBytes || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return [sha256.Size]byte{}, errInvalidSession
	}
	digest := sha256.Sum256(raw)
	wire.Wipe(raw)
	return digest, nil
}

// bootCSRF signs process-ephemeral pre-login form tokens.
type bootCSRF struct {
	key [32]byte
}

func newBootCSRF() (bootCSRF, error) {
	var b bootCSRF
	if _, err := io.ReadFull(rand.Reader, b.key[:]); err != nil {
		return bootCSRF{}, fmt.Errorf("adminweb: boot CSRF key: %w", err)
	}
	return b, nil
}

func (b bootCSRF) issue(purpose string, now time.Time, lifetime time.Duration) (string, error) {
	token := make([]byte, bootCSRFSize)
	if _, err := io.ReadFull(rand.Reader, token[:bootCSRFNonceBytes]); err != nil {
		return "", fmt.Errorf("adminweb: form CSRF token: %w", err)
	}
	expiry := now.UTC().Add(lifetime).Unix()
	if expiry < 0 {
		return "", errors.New("adminweb: form CSRF expiry precedes epoch")
	}
	binary.BigEndian.PutUint64(token[bootCSRFNonceBytes:], uint64(expiry))
	mac := b.mac(purpose, token[:bootCSRFNonceBytes+8])
	copy(token[bootCSRFNonceBytes+8:], mac[:bootCSRFMACBytes])
	return base64.RawURLEncoding.EncodeToString(token), nil
}

func (b bootCSRF) verify(purpose, encoded string, now time.Time) bool {
	token, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil || len(token) != bootCSRFSize || base64.RawURLEncoding.EncodeToString(token) != encoded {
		return false
	}
	mac := b.mac(purpose, token[:bootCSRFNonceBytes+8])
	if !hmac.Equal(mac[:bootCSRFMACBytes], token[bootCSRFNonceBytes+8:]) {
		return false
	}
	expiry := binary.BigEndian.Uint64(token[bootCSRFNonceBytes : bootCSRFNonceBytes+8])
	if expiry > uint64(1)<<62 {
		return false
	}
	return now.UTC().Unix() < int64(expiry) //nolint:gosec // bounded above
}

func (b bootCSRF) mac(purpose string, body []byte) [sha256.Size]byte {
	w := hmac.New(sha256.New, b.key[:])
	_, _ = w.Write([]byte(purpose))
	_, _ = w.Write([]byte{0})
	_, _ = w.Write(body)
	var sum [sha256.Size]byte
	copy(sum[:], w.Sum(nil))
	return sum
}

func setHostCookie(w http.ResponseWriter, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		MaxAge:   maxAge,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearHostCookie(w http.ResponseWriter, name string) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(1, 0),
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
	})
}
