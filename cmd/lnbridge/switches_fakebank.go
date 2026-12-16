//go:build fakebank

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"os"
	"strings"
	"time"
	"unsafe"

	"github.com/ierdnaikme/ledgernode-bridge/internal/commands"
	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/eb"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/fetch"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/providers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// Test-only switches. They exist only in a build with the fakebank tag; the release build has none.
//
//   - LNB_TEST_MUTANT=vault-dumpable leaves the vault process dumpable, so a test can show that it
//     notices when the protection is missing. LNB_TEST_MUTANT=log-callback-state makes front log each
//     bank callback's state, so the log audit can show that it finds one.
//   - The message test-secret makes the vault process place a known secret in memory and answer with
//     its address, more than an attacker would know.
//   - test-challenge answers the phone's current challenge, 32 random bytes that stand for one.
//   - LNB_TEST_CONTROL_DIR puts the control socket in another directory, and LNB_TEST_LISTEN=any
//     makes front listen on free ports of 127.0.0.1, so tests can run side by side.
//   - LNB_TEST_DATA and LNB_TEST_IDENTITY put /data and /identity elsewhere.
//   - LNB_TEST_EB_API names a fake of Enable Banking's API: syncs and the admin page then use the real
//     provider clients against it instead of the fake bank. LNB_TEST_GC_API names one of GoCardless's.
//   - LNB_TEST_SCENARIO names the fake bank's scenario a sync fetches from (default small). While the
//     file LNB_TEST_SLOW_FILE names exists, each fetch of an account's rows waits for it to go.
//   - The terminal commands test-echo and test-wait exist for the control socket's tests.
//   - test-work begins work of the kind its body names (sync, command or admin) and ends it after the
//     time in its last 8 bytes (nanoseconds); the answer is the error, if any.
func mutant(name string) bool { return os.Getenv("LNB_TEST_MUTANT") == name }

// testSecretPattern repeats to fill the test secret; a test looks for it.
const testSecretPattern = "lnbridge-test-secret-0123456789!" //nolint:gosec // a marker to search memory for, not a credential

const (
	kindTestSecret    = "test-secret"
	kindTestChallenge = "test-challenge"
	kindTestWork      = "test-work"
)

// testSecret stays reachable for the life of the process. Go's heap doesn't move.
var testSecret []byte

func testHandlers(s *vaultproc.Server, life *vaultproc.Life) {
	s.Handle(kindTestSecret, func(link.Message) link.Message {
		if testSecret == nil {
			testSecret = bytes.Repeat([]byte(testSecretPattern), 2048)
		}
		addr := uint64(uintptr(unsafe.Pointer(&testSecret[0]))) //nolint:gosec // the address is the point of the test
		return link.Message{Kind: kindTestSecret, Body: binary.BigEndian.AppendUint64(nil, addr)}
	})
	s.Handle(kindTestChallenge, func(link.Message) link.Message {
		h, err := life.Challenge("phone", func(_, _ time.Time) (vaultproc.Held, error) {
			return vaultproc.Held{Body: []byte(rand.Text())}, nil
		})
		if err != nil {
			return vaultproc.Refuse(err)
		}
		return link.Message{Kind: kindTestChallenge, Body: h.Body}
	})
	s.Handle(kindTestWork, func(m link.Message) link.Message {
		if len(m.Body) < 8 {
			return vaultproc.Refuse(os.ErrInvalid)
		}
		kinds := map[string]vaultproc.Kind{"sync": vaultproc.KindSync, "command": vaultproc.KindCommand, "admin": vaultproc.KindAdmin}
		name := string(m.Body[:len(m.Body)-8])
		d := time.Duration(binary.BigEndian.Uint64(m.Body[len(m.Body)-8:])) //nolint:gosec // a test's duration
		w, err := life.Begin(kinds[name], name)
		if err != nil {
			return vaultproc.Refuse(err)
		}
		go func() {
			select {
			case <-time.After(d):
			case <-w.Context().Done():
			}
			w.End()
		}()
		return link.Message{Kind: kindTestWork}
	})
}

func controlDir() string {
	if d := os.Getenv("LNB_TEST_CONTROL_DIR"); d != "" {
		return d
	}
	return control.DefaultDir
}

func testCommand(name string) bool { return strings.HasPrefix(name, "test-") }

func addTestCommands(m map[string]control.Command, env commands.Env) {
	// test-echo asks for a line and a secret, says what it got (the secret's length only), then
	// repeats lines until "quit".
	m["test-echo"] = func(s *control.Session) int {
		line, err := s.Ask("Name: ")
		if err != nil {
			return 1
		}
		secret, err := s.AskSecret("Passphrase: ")
		if err != nil {
			return 1
		}
		_ = s.Print("got %q and a secret of %d bytes\n", line, len(secret))
		clear(secret)
		for {
			line, err := s.Ask("> ")
			if err != nil {
				return 1
			}
			if line == "quit" {
				_ = s.Print("bye\n")
				return 0
			}
			_ = s.Print("echo %s\n", line)
		}
	}
	// test-wait waits until it is ended.
	m["test-wait"] = func(s *control.Session) int {
		_ = s.Print("waiting\n")
		<-s.Context().Done()
		return 1
	}
	// test-install-bank installs a fakebank scenario's connection and account into the vault.
	m["test-install-bank"] = func(s *control.Session) int {
		scenario := fakebank.Small
		if len(s.Args()) >= 2 {
			scenario = fakebank.Scenario(s.Args()[1])
		}
		pass, err := s.AskSecret("Passphrase: ")
		if err != nil {
			return 1
		}
		defer clear(pass)
		sess, err := vault.Open(s.Context(), env.Root, vault.Passphrase(pass), time.Now())
		if err != nil {
			_ = s.Print("open failed: %v\n", err)
			return 1
		}
		inst, err := fakebank.Install(s.Context(), sess.DB().DB, scenario, fakebank.EnableBanking, time.Now())
		closeErr := sess.Close()
		if err != nil {
			_ = s.Print("install failed: %v\n", err)
			return 1
		}
		if closeErr != nil {
			_ = s.Print("close failed: %v\n", closeErr)
			return 1
		}
		_ = s.Print("installed %s account=%s\n", scenario, inst.AccountKey)
		return 0
	}
}

func listenAddrs() front.Addrs {
	if os.Getenv("LNB_TEST_LISTEN") == "any" {
		return front.Addrs{Phone: "127.0.0.1:0", Admin: "127.0.0.1:0", AdminLoopback: "127.0.0.1:0"}
	}
	return front.DefaultAddrs
}

func dataRoot() vaultfs.Root {
	r := vaultfs.Default
	if d := os.Getenv("LNB_TEST_DATA"); d != "" {
		r.Data = d
	}
	if d := os.Getenv("LNB_TEST_IDENTITY"); d != "" {
		r.Identity = d
	}
	return r
}

// banks are the fake bank's scenario, or, when LNB_TEST_EB_API names a fake of Enable Banking's API,
// the real provider clients against it.
func banks(settings front.Settings) vaultproc.Banks {
	if os.Getenv("LNB_TEST_EB_API") != "" {
		return func(db *sql.DB, now time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
			return providers.Sources(db, providerConfig(settings))
		}
	}
	scenario := fakebank.Scenario(os.Getenv("LNB_TEST_SCENARIO"))
	if scenario == "" {
		scenario = fakebank.Small
	}
	slow := os.Getenv("LNB_TEST_SLOW_FILE")
	return func(_ *sql.DB, now time.Time) (fetch.TransactionSource, fetch.GoCardlessSource, error) {
		b, err := fakebank.New(scenario, now)
		if err != nil {
			return nil, nil, err
		}
		return slowSource{src: b.EnableBanking(), file: slow}, b.GoCardless(), nil
	}
}

// providerConfig is how this build reaches the providers: LNB_TEST_EB_API and LNB_TEST_GC_API, when
// set, name fakes of Enable Banking's and GoCardless's APIs.
func providerConfig(settings front.Settings) providers.Config {
	return providers.Config{PhoneHost: settings.PhoneHost, EnableBankingAPI: os.Getenv("LNB_TEST_EB_API"),
		GoCardlessAPI: os.Getenv("LNB_TEST_GC_API"), GoCardlessSandbox: settings.GoCardlessSandbox}
}

// slowSource waits while a file exists, so a test can stop a vault process in the middle of a fetch.
type slowSource struct {
	src  fetch.TransactionSource
	file string
}

func (s slowSource) Transactions(ctx context.Context, uid, from, to string) ([]eb.Transaction, error) {
	for s.file != "" {
		if _, err := os.Stat(s.file); err != nil {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(50 * time.Millisecond):
		}
	}
	return s.src.Transactions(ctx, uid, from, to)
}
