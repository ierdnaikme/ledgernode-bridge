package commands

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/pairing"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/pair"
	"github.com/ierdnaikme/ledgernode-bridge/internal/qrterm"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// PairWindow is how long a pairing secret is good for (spec/pairing.md, section 1).
const PairWindow = 10 * time.Minute

// pairSlack is the time a pairing leaves before the command's own limit, to store the pairing and
// make the new root.
const pairSlack = time.Minute

// Pair is `lnbridge pair [-r plain|color]`: it asks for the passphrase and opens the passphrase slot
// before it shows anything, asks whether to replace a paired phone, shows the QR and its text, and
// pairs the first phone that proves it saw them (spec/pairing.md, sections 1 and 9).
func Pair(env Env) control.Command {
	return func(s *control.Session) int {
		style, ok := pairStyle(s.Args()[1:])
		if !ok {
			_ = s.Print("usage: lnbridge pair [-r plain|color]\n")
			return statusFailed
		}
		if !env.Root.HasVault() {
			_ = s.Print("Bridge is not set up yet: run lnbridge setup first.\n")
			return statusFailed
		}
		origin := "https://" + env.PhoneHost
		if !pair.ValidOrigin(origin) {
			_ = s.Print("The phone API's name (LNB_PHONE_HOST) is not set: the QR needs it.\n")
			return statusFailed
		}

		cred, ok := askPassphrase(s, env)
		if !ok {
			return statusFailed
		}
		defer wire.Wipe(cred.Secret)

		g, _, err := gate.Current(env.Root)
		if err != nil {
			return fail(s, "pair", err)
		}
		if g.Pairing != nil {
			answer, err := s.Ask("A phone is paired. Pair a new phone in its place? It keeps working until the new one has paired. [y/N] ")
			if err != nil {
				return statusFailed
			}
			if a := strings.ToLower(strings.TrimSpace(answer)); a != "y" && a != "yes" {
				_ = s.Print("Nothing changed.\n")
				return statusFailed
			}
		}
		bridgeKey, err := vault.LoadBridgeKey(env.Root)
		if err != nil {
			return fail(s, "pair", err)
		}
		public := bridgeKey.Public().(ed25519.PublicKey)
		wire.Wipe(bridgeKey)

		secret := make([]byte, pair.SecretSize)
		for wire.IsZero(secret) {
			if _, err := rand.Read(secret); err != nil {
				return fail(s, "pair", err)
			}
		}
		qr := pair.QR{BridgeKey: public, Origin: origin, Secret: secret}
		text, err := qr.Text()
		if err != nil {
			wire.Wipe(secret)
			return fail(s, "pair", err)
		}
		drawing, err := qrterm.Draw(text, style)
		if err != nil {
			wire.Wipe(secret)
			return fail(s, "pair", err)
		}
		until := env.now().Add(PairWindow)
		if w := vaultproc.WorkFrom(s.Context()); w != nil && w.Deadline().Add(-pairSlack).Before(until) {
			until = w.Deadline().Add(-pairSlack)
		}
		requests, err := env.Pairing.Open(qr, until)
		if err != nil {
			wire.Wipe(secret)
			return fail(s, "pair", err)
		}
		defer env.Pairing.Close()

		minutes := int(until.Sub(env.now()).Round(time.Minute) / time.Minute)
		_ = s.Print("%s\n%s\n\nScan the QR with LedgerNode, or paste the line under it. It works once, for %d minutes,\n"+
			"and only here: never show it on a web page or send it anywhere. Ctrl-C stops.\n", drawing, text, minutes)
		wire.Wipe(text)

		timer := time.NewTimer(until.Sub(env.now()))
		defer timer.Stop()
		select {
		case r := <-requests:
			return pairPhone(s, env, cred, r)
		case <-timer.C:
			_ = s.Print("The QR expired, and no phone paired. Run pair again for a new one.\n")
			return statusFailed
		case <-s.Context().Done():
			return statusFailed
		}
	}
}

// pairStyle reads pair's options.
func pairStyle(args []string) (qrterm.Style, bool) {
	switch {
	case len(args) == 0:
		return qrterm.Inverted, true
	case len(args) == 2 && args[0] == "-r":
		style, err := qrterm.StyleOf(args[1])
		return style, err == nil
	}
	return "", false
}

// askPassphrase asks for the passphrase without echo and opens the passphrase slot with it.
func askPassphrase(s *control.Session, env Env) (vault.Credential, bool) {
	passphrase, err := s.AskSecret("Passphrase: ")
	if err != nil {
		return vault.Credential{}, false
	}
	defer wire.Wipe(passphrase)
	release, err := env.Life.Argon2(s.Context(), vaultproc.FromTerminal)
	if err != nil {
		return vault.Credential{}, false
	}
	cred, err := vault.PreparePassphrase(env.Root, passphrase)
	release()
	if errors.Is(err, vault.ErrWrongCredential) {
		_ = s.Print("That passphrase opens nothing.\n")
		return vault.Credential{}, false
	}
	if err != nil {
		fail(s, "pair", err)
		return vault.Credential{}, false
	}
	return cred, true
}

// pairPhone stores the pairing of a phone that passed, answers it, and tells the terminal.
func pairPhone(s *control.Session, env Env, cred vault.Credential, r *pairing.Request) int {
	answer := link.Message{Kind: vaultproc.KindError, Body: []byte("the pairing could not be stored")}
	defer func() { r.Answer(answer) }()
	_ = s.Print("A phone has sent a valid pairing request. Pairing it...\n")
	p, err := storePairing(s.Context(), env, cred, r)
	if err != nil {
		if durable.IsNoRoom(err) {
			answer = link.Message{Kind: pairing.KindNoRoom}
			_ = s.Print("There is no room on disk to store the pairing. Make room, then run pair again.\n")
			return statusFailed
		}
		return fail(s, "pair", err)
	}
	answer = link.Message{Kind: pairing.KindAnswer, Body: p.Answer}
	msg := "The phone is paired."
	if p.Replaced > 0 {
		msg = "The phone is paired, and the phone it replaces is shut out."
	}
	_ = s.Print("%s\n", msg)
	if p.RotateError != nil && !errors.Is(p.RotateError, vault.ErrReopen) {
		_ = s.Print("The vault's new key could not be made yet (%v); Bridge tries again at the next open.\n", p.RotateError)
	}
	return statusOK
}

func storePairing(ctx context.Context, env Env, cred vault.Credential, r *pairing.Request) (vault.Paired, error) {
	sess, err := vault.Open(ctx, env.Root, cred, env.now())
	if err != nil {
		return vault.Paired{}, err
	}
	p, err := sess.Pair(ctx, r.Phone, r.Body, env.now())
	if err != nil {
		if !durable.IsCrash(err) {
			_ = sess.Close()
		}
		return vault.Paired{}, err
	}
	// The pairing is stored and the answer good: a close that fails leaves the open marks, and the
	// next open starts again.
	_ = sess.Close()
	return p, nil
}
