package envelope

import (
	"bytes"
	"crypto/ed25519"
	"testing"

	"github.com/cloudflare/circl/hpke"
)

type cryptoFixture struct {
	recipientPublic  []byte
	recipientPrivate []byte
	signer           ed25519.PrivateKey
	metadata         Metadata
	payload          []byte
	hpkeRandomness   []byte
}

func newCryptoFixture(t testing.TB) cryptoFixture {
	t.Helper()
	scheme := hpke.KEM_P256_HKDF_SHA256.Scheme()
	publicKey, privateKey := scheme.DeriveKeyPair(bytes.Repeat([]byte{0x31}, scheme.SeedSize()))
	publicBytes, err := publicKey.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := privateKey.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	_, signer, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x42}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	connectorID, err := ParseUUID("123e4567-e89b-42d3-a456-426614174000")
	if err != nil {
		t.Fatal(err)
	}
	exportID, err := ParseUUID("018f6b8c-7a2d-4a5e-9c11-223344556677")
	if err != nil {
		t.Fatal(err)
	}
	metadata := Metadata{
		ConnectorID: connectorID,
		ExportID:    exportID,
		CreatedAt:   1_775_808_000,
		ExpiresAt:   1_778_486_400,
	}

	return cryptoFixture{
		recipientPublic:  publicBytes,
		recipientPrivate: privateBytes,
		signer:           signer,
		metadata:         metadata,
		payload:          []byte(`{"schema_version":1,"export_id":"018f6b8c-7a2d-4a5e-9c11-223344556677","created_at":"2026-04-10T08:00:00Z","accounts":[],"transactions":[]}`),
		hpkeRandomness:   bytes.Repeat([]byte{0x53}, scheme.EncapsulationSeedSize()),
	}
}

func (f cryptoFixture) seal(t testing.TB) []byte {
	t.Helper()
	encoded, err := Seal(bytes.NewReader(f.hpkeRandomness), f.recipientPublic, f.signer, f.metadata, f.payload)
	if err != nil {
		t.Fatal(err)
	}

	return encoded
}
