package limits

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// Messages between the vault process and front about the limits that front keeps.
const (
	// KindSignInCheck: the vault process asks whether a client may try to sign in (body: the client
	// key). Front answers with an empty body, or the seconds to wait as decimal text.
	KindSignInCheck = "signin-check"
	// KindSignInFailed: the vault process tells front that a sign-in failed (body: the client key).
	KindSignInFailed = "signin-failed"
	// KindAdminClosed: the vault process tells front that it closed one admin connection.
	KindAdminClosed = "admin-closed"
)

// maxClientKey bounds a client key on the link: "v6:" and a /64 prefix, or "loopback".
const maxClientKey = 64

// OnVaultRequest is front's answer to the vault process's requests (Supervisor.OnRequest).
func (l *Limits) OnVaultRequest(m link.Message) link.Message {
	if m.Kind != KindSignInCheck || len(m.Body) > maxClientKey {
		return link.Message{Kind: vaultproc.KindError, Body: []byte("unknown request")}
	}
	if blocked, wait := l.SignIns.Blocked(string(m.Body)); blocked {
		return link.Message{Kind: KindSignInCheck, Body: []byte(strconv.Itoa(RetryAfter(wait)))}
	}
	return link.Message{Kind: KindSignInCheck}
}

// OnVaultMessage counts what the vault process reports, and says whether the message was one of
// these.
func (l *Limits) OnVaultMessage(m link.Message) bool {
	switch m.Kind {
	case KindSignInFailed:
		if len(m.Body) <= maxClientKey {
			l.SignIns.Add(string(m.Body))
		}
		return true
	case KindAdminClosed:
		l.AdminClosed()
		return true
	}
	return false
}

// Asker is the vault process's end of the link (vaultproc.Server).
type Asker interface {
	Ask(ctx context.Context, m link.Message) (link.Message, error)
	Notify(kind string, body []byte) error
}

// CheckSignIn asks front whether the client may try to sign in now. It returns 0 when it may, or how
// long to wait; the page says so, and there is no lockout beyond that.
func CheckSignIn(ctx context.Context, a Asker, client string) (time.Duration, error) {
	m, err := a.Ask(ctx, link.Message{Kind: KindSignInCheck, Body: []byte(client)})
	if err != nil {
		return 0, err
	}
	if m.Kind != KindSignInCheck {
		return 0, fmt.Errorf("limits: front answered %q: %s", m.Kind, m.Body)
	}
	if len(m.Body) == 0 {
		return 0, nil
	}
	s, err := strconv.Atoi(string(m.Body))
	if err != nil || s < 1 {
		return 0, errors.New("limits: malformed answer")
	}
	return time.Duration(s) * time.Second, nil
}

// ReportSignInFailure tells front that a sign-in from the client failed.
func ReportSignInFailure(a Asker, client string) error {
	return a.Notify(KindSignInFailed, []byte(client))
}

// ReportAdminClosed tells front that the vault process closed an admin connection.
func ReportAdminClosed(a Asker) error { return a.Notify(KindAdminClosed, nil) }
