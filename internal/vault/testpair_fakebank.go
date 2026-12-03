//go:build fakebank

package vault

import (
	"context"
	"crypto/rand"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Test-only helpers: they exist only in a build with the fakebank tag.

// LightArgon2ForTests makes new passphrase slots use Argon2id's lowest accepted cost. Call it before
// any setup, once.
func LightArgon2ForTests() {
	newArgon2 = func(salt []byte) unlock.Argon2 {
		return unlock.Argon2{MemoryKiB: unlock.MinMemoryKiB, Passes: unlock.MinPasses, Parallelism: 1, Salt: salt}
	}
}

// TestPhone is a phone that PairForTests paired: everything the phone keeps.
type TestPhone struct {
	RecipientID     wire.UUID
	SlotID          wire.UUID
	Credential      []byte // the device unlock credential, 32 bytes
	Token           string // 43 characters of base64url
	SigningKey      []byte // P-256 private scalar, 32 bytes
	RecipientKey    []byte // P-256 private scalar, 32 bytes
	SigningPublic   []byte
	RecipientPublic []byte
}

// PairForTests stores a pairing in the open vault as pairing will: a device slot of the session's root,
// the pairing with the token's digest and the phone's keys, its outbox row, and the repaired gate.
// The markers' directory exists since setup.
func PairForTests(ctx context.Context, s *Session) (TestPhone, error) {
	p := TestPhone{RecipientID: wire.NewUUID(), SlotID: wire.NewUUID(), Credential: make([]byte, 32)}
	token := make([]byte, 32)
	seeds := make([]byte, 64)
	for _, b := range [][]byte{p.Credential, token, seeds} {
		if _, err := rand.Read(b); err != nil {
			return p, err
		}
	}
	p.Token = wire.B64(token)
	p.SigningPublic, p.SigningKey = wire.DeriveP256(seeds[:32])
	p.RecipientPublic, p.RecipientKey = wire.DeriveP256(seeds[32:])
	ks, err := unlock.DeriveSlot(p.Credential, s.ConnectorID(), unlock.KindDevice, p.SlotID)
	if err != nil {
		return p, err
	}
	ks.Wipe()
	w, err := unlock.Wrap(rand.Reader, s.rootKey, ks.Public, unlock.WrapperAAD(s.ConnectorID(), p.RecipientID, unlock.KindDevice, p.SlotID, s.Epoch()))
	if err != nil {
		return p, err
	}
	installation := wire.NewUUID()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO slots(slot_id, kind, recipient_id, public_key, wrapper_enc, wrapper_ct, created_at)
          VALUES (?, 'device', ?, ?, ?, ?, 0)`, []any{p.SlotID.Bytes(), p.RecipientID.Bytes(), ks.Public, w.Enc, w.CT}},
		{`INSERT INTO pairing(singleton, recipient_id, slot_id, installation_id, token_sha256, signing_key,
          recipient_key, recipient_key_id, paired_at) VALUES (1, ?, ?, ?, ?, ?, ?, ?, 0)`,
			[]any{p.RecipientID.Bytes(), p.SlotID.Bytes(), installation.Bytes(), wire.SHA256(token), p.SigningPublic,
				p.RecipientPublic, wire.SHA256(p.RecipientPublic)}},
		{`INSERT INTO pairing_outbox(recipient_id, watermark, manifest_version) VALUES (?, 0, 0)`, []any{p.RecipientID.Bytes()}},
	} {
		if _, err := s.DB().ExecContext(ctx, q.sql, q.args...); err != nil {
			return p, err
		}
	}
	return p, s.repairGate(ctx)
}

// NoRoomForTests makes the room checks of a rotation find no free bytes while on is true, so a test can
// leave a rotation owed.
func NoRoomForTests(on bool) {
	if on {
		freeBytes = func(string) (uint64, error) { return 0, nil }
		return
	}
	freeBytes = durable.FreeBytes
}
