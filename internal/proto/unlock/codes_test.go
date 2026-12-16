package unlock

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vectors"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func TestPassphraseSlotsArgon2(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	for _, v := range vectors.L(t, d, "passphrase_slots") {
		a := vectors.Get(t, v, "argon2id")
		params := Argon2{
			MemoryKiB:   uint32(vectors.N(t, a, "memory_kib")), //nolint:gosec // vector values are small
			Passes:      uint32(vectors.N(t, a, "passes")),     //nolint:gosec // vector values are small
			Parallelism: uint8(vectors.N(t, a, "parallelism")), //nolint:gosec // vector values are small
			Salt:        vectors.Hex(t, a, "salt_hex"),
		}
		start := time.Now()
		cred, err := PassphraseCredential([]byte(vectors.S(t, v, "passphrase")), params)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: Argon2id took %v", v["name"], time.Since(start))
		if hex.EncodeToString(cred) != vectors.S(t, v, "credential_hex") {
			t.Errorf("%s: credential differs", v["name"])
		}
	}
}

func TestArgon2Bounds(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	salt := bytes.Repeat([]byte{1}, 16)
	rej := vectors.L(t, d, "argon2id_rejections")
	if len(rej) != 6 {
		t.Fatalf("%d rejections", len(rej))
	}
	for _, r := range rej {
		p := Argon2{MemoryKiB: uint32(vectors.N(t, r, "memory_kib")), Passes: uint32(vectors.N(t, r, "passes")), Parallelism: uint8(vectors.N(t, r, "parallelism")), Salt: salt} //nolint:gosec // vector values fit
		start := time.Now()
		if _, err := PassphraseCredential([]byte("x"), p); !errors.Is(err, ErrArgon2Bounds) {
			t.Errorf("%s: %v", r["name"], err)
		}
		if time.Since(start) > 50*time.Millisecond {
			t.Errorf("%s: refused only after running", r["name"])
		}
	}
	if _, err := PassphraseCredential([]byte("x"), Argon2{MemoryKiB: MinMemoryKiB, Passes: 1, Parallelism: 1, Salt: salt[:15]}); !errors.Is(err, ErrArgon2Bounds) {
		t.Error("a 15-byte salt was accepted")
	}
	if _, err := PassphraseCredential([]byte("x"), Argon2{MemoryKiB: MinMemoryKiB, Passes: 1, Parallelism: 1, Salt: salt}); err != nil {
		t.Fatalf("control at the lowest cost: %v", err)
	}
}

func TestRecoveryCode(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	rc := vectors.Get(t, d, "recovery_code")
	key := vectors.Hex(t, rc, "key_hex")
	if RecoveryText(key) != vectors.S(t, rc, "text") {
		t.Fatalf("printed form differs: %s", RecoveryText(key))
	}
	variants := vectors.L(t, rc, "variants")
	if len(variants) != 5 {
		t.Fatalf("%d variants", len(variants))
	}
	for _, v := range variants {
		got, err := ParseRecovery(v["text"].(string))
		if err != nil || !bytes.Equal(got, key) {
			t.Errorf("%s: %v", v["name"], err)
		}
	}
	rej := vectors.L(t, rc, "rejections")
	if len(rej) != 8 {
		t.Fatalf("%d rejections", len(rej))
	}
	for _, r := range rej {
		if _, err := ParseRecovery(r["text"].(string)); !errors.Is(err, wire.Name(r["error"].(string))) {
			t.Errorf("%s: %v, want %s", r["name"], err, r["error"])
		}
	}
}

func TestPassphrases(t *testing.T) {
	d := vectors.Load(t, "unlock-v1.json")
	g, err := GeneratedPassphrase(vectors.Hex(t, d, "generated_passphrase", "random_hex"))
	if err != nil || g != vectors.S(t, d, "generated_passphrase", "text") {
		t.Fatalf("generated passphrase %q (%v)", g, err)
	}
	if err := CheckChosenPassphrase(g); err != nil {
		t.Fatalf("a generated passphrase breaks the chosen rules: %v", err)
	}
	rej := vectors.L(t, d, "chosen_passphrase_rejections")
	if len(rej) != 5 {
		t.Fatalf("%d rejections", len(rej))
	}
	for _, r := range rej {
		if err := CheckChosenPassphrase(r["text"].(string)); !errors.Is(err, ErrPassphraseInvalid) {
			t.Errorf("%s accepted", r["name"])
		}
	}
	if err := CheckChosenPassphrase("correct horse battery staple"); err != nil {
		t.Fatalf("control: %v", err)
	}
}

func BenchmarkArgon2Default(b *testing.B) {
	p := NewArgon2(bytes.Repeat([]byte{2}, 16))
	for b.Loop() {
		if _, err := PassphraseCredential([]byte("y7sf-7x7n-yvvz-hyft-zfyf-vzqz"), p); err != nil {
			b.Fatal(err)
		}
	}
}
