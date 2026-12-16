package envelope

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/cloudflare/circl/hpke"
)

func TestSealOpenRoundTrip(t *testing.T) {
	t.Parallel()
	fixture := newCryptoFixture(t)

	encoded, err := Seal(bytes.NewReader(fixture.hpkeRandomness), fixture.recipientPublic, fixture.signer, fixture.metadata, fixture.payload)
	if err != nil {
		t.Fatalf("Seal() error = %v", err)
	}
	if len(encoded) != HeaderSize+EncapsulatedKeySize+len(fixture.payload)+AEADOverhead+SignatureSize {
		t.Fatalf("Seal() length = %d", len(encoded))
	}

	result, err := Open(encoded, fixture.recipientPrivate, fixture.signer.Public().(ed25519.PublicKey), OpenOptions{
		ExpectedConnectorID: fixture.metadata.ConnectorID,
		Now:                 time.Unix(1_778_486_401, 0),
	})
	if err != nil {
		t.Fatalf("Open() error = %v", err)
	}
	if !bytes.Equal(result.Plaintext, fixture.payload) {
		t.Fatal("Open() plaintext mismatch")
	}
	if !result.Expired {
		t.Fatal("Open() Expired = false, want advisory warning")
	}
	if result.Header.ConnectorID != fixture.metadata.ConnectorID || result.Header.ExportID != fixture.metadata.ExportID {
		t.Fatal("Open() metadata mismatch")
	}
}

func TestOpenRejectsTamperingAndWrongKeys(t *testing.T) {
	t.Parallel()
	fixture := newCryptoFixture(t)
	encoded := fixture.seal(t)

	tests := []struct {
		name       string
		mutate     func([]byte)
		privateKey []byte
		signer     ed25519.PublicKey
		connector  [16]byte
		want       ErrorCode
	}{
		{
			name: "ciphertext",
			mutate: func(value []byte) {
				value[HeaderSize+EncapsulatedKeySize] ^= 0x01
			},
			want: CodeSignature,
		},
		{
			name: "signature",
			mutate: func(value []byte) {
				value[len(value)-1] ^= 0x01
			},
			want: CodeSignature,
		},
		{
			name:   "connector",
			mutate: func([]byte) {},
			connector: func() [16]byte {
				value := fixture.metadata.ConnectorID
				value[0] ^= 0x01
				return value
			}(),
			want: CodeConnectorID,
		},
	}

	otherScheme := hpke.KEM_P256_HKDF_SHA256.Scheme()
	_, otherPrivate := otherScheme.DeriveKeyPair(bytes.Repeat([]byte{0x91}, otherScheme.SeedSize()))
	otherPrivateBytes, err := otherPrivate.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, struct {
		name       string
		mutate     func([]byte)
		privateKey []byte
		signer     ed25519.PublicKey
		connector  [16]byte
		want       ErrorCode
	}{name: "recipient", mutate: func([]byte) {}, privateKey: otherPrivateBytes, want: CodeRecipientKeyID})

	_, otherSigner, err := ed25519.GenerateKey(bytes.NewReader(bytes.Repeat([]byte{0x92}, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	tests = append(tests, struct {
		name       string
		mutate     func([]byte)
		privateKey []byte
		signer     ed25519.PublicKey
		connector  [16]byte
		want       ErrorCode
	}{name: "signer", mutate: func([]byte) {}, signer: otherSigner.Public().(ed25519.PublicKey), want: CodeSigningKeyID})

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := bytes.Clone(encoded)
			test.mutate(candidate)
			privateKey := test.privateKey
			if privateKey == nil {
				privateKey = fixture.recipientPrivate
			}
			signer := test.signer
			if signer == nil {
				signer = fixture.signer.Public().(ed25519.PublicKey)
			}
			connector := test.connector
			if allZero(connector[:]) {
				connector = fixture.metadata.ConnectorID
			}
			_, err := Open(candidate, privateKey, signer, OpenOptions{ExpectedConnectorID: connector})
			if got := CodeOf(err); got != test.want {
				t.Fatalf("Open() code = %q, want %q (err %v)", got, test.want, err)
			}
		})
	}
}

func TestHeaderRejectsMalformedLengthsBeforeSlicing(t *testing.T) {
	t.Parallel()
	fixture := newCryptoFixture(t)
	valid := fixture.seal(t)

	tests := []struct {
		name   string
		input  []byte
		mutate func([]byte)
		want   ErrorCode
	}{
		{name: "short header", input: valid[:HeaderSize-1], want: CodeTruncatedHeader},
		{name: "truncated body", input: valid[:len(valid)-1], want: CodeTotalLength},
		{name: "trailing byte", input: append(bytes.Clone(valid), 0), want: CodeTotalLength},
		{
			name:  "oversized ciphertext",
			input: valid,
			mutate: func(value []byte) {
				binary.BigEndian.PutUint64(value[offsetCiphertextLen:], MaxCiphertextSize+1)
			},
			want: CodeCiphertextLength,
		},
		{
			name:  "payload arithmetic",
			input: valid,
			mutate: func(value []byte) {
				binary.BigEndian.PutUint64(value[offsetPayloadSize:], MaxPayloadSize+1)
			},
			want: CodePayloadLength,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			candidate := bytes.Clone(test.input)
			if test.mutate != nil {
				test.mutate(candidate)
			}
			_, err := Open(candidate, fixture.recipientPrivate, fixture.signer.Public().(ed25519.PublicKey), OpenOptions{
				ExpectedConnectorID: fixture.metadata.ConnectorID,
			})
			if got := CodeOf(err); got != test.want {
				t.Fatalf("Open() code = %q, want %q (err %v)", got, test.want, err)
			}
		})
	}
}

func TestSealRejectsPayloadMetadataMismatch(t *testing.T) {
	t.Parallel()
	fixture := newCryptoFixture(t)
	tests := [][]byte{
		bytes.Replace(fixture.payload, []byte(`"schema_version":1`), []byte(`"schema_version":3`), 1),
		bytes.Replace(fixture.payload, []byte(FormatUUID(fixture.metadata.ExportID)), []byte("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"), 1),
		bytes.Replace(fixture.payload, []byte("2026-04-10T08:00:00Z"), []byte("2026-04-10T08:00:01Z"), 1),
	}
	for _, payload := range tests {
		_, err := Seal(bytes.NewReader(fixture.hpkeRandomness), fixture.recipientPublic, fixture.signer, fixture.metadata, payload)
		if got := CodeOf(err); got != CodePayloadBinding {
			t.Fatalf("Seal() code = %q, want %q (err %v)", got, CodePayloadBinding, err)
		}
	}
}

func TestRFC9180BaseP256AES256GCMSanity(t *testing.T) {
	t.Parallel()
	decode := func(value string) []byte {
		decoded, err := hex.DecodeString(value)
		if err != nil {
			t.Fatal(err)
		}
		return decoded
	}
	scheme := hpke.KEM_P256_HKDF_SHA256.Scheme()
	publicKey, err := scheme.UnmarshalBinaryPublicKey(decode("04abc7e49a4c6b3566d77d0304addc6ed0e98512ffccf505e6a8e3eb25c685136f853148544876de76c0f2ef99cdc3a05ccf5ded7860c7c021238f9e2073d2356c"))
	if err != nil {
		t.Fatal(err)
	}
	sender, err := hpkeSuite.NewSender(publicKey, decode("4f6465206f6e2061204772656369616e2055726e"))
	if err != nil {
		t.Fatal(err)
	}
	encapsulated, sealer, err := sender.Setup(bytes.NewReader(decode("a90d3417c3da9cb6c6ae19b4b5dd6cc9529a4cc24efb7ae0ace1f31887a8cd6c")))
	if err != nil {
		t.Fatal(err)
	}
	wantEnc := decode("04c06b4f6bebc7bb495cb797ab753f911aff80aefb86fd8b6fcc35525f3ab5f03e0b21bd31a86c6048af3cb2d98e0d3bf01da5cc4c39ff5370d331a4f1f7d5a4e0")
	if !bytes.Equal(encapsulated, wantEnc) {
		t.Fatal("RFC 9180 encapsulated key mismatch")
	}
	ciphertext, err := sealer.Seal(
		decode("4265617574792069732074727574682c20747275746820626561757479"),
		decode("436f756e742d30"),
	)
	if err != nil {
		t.Fatal(err)
	}
	wantCiphertext := decode("58c61a45059d0c5704560e9d88b564a8b63f1364b8d1fcb3c4c6ddc1d291742465e902cd216f8908da49f8f96f")
	if !bytes.Equal(ciphertext, wantCiphertext) {
		t.Fatal("RFC 9180 ciphertext mismatch")
	}
}

func TestUUIDCanonicalEncoding(t *testing.T) {
	t.Parallel()
	want := "123e4567-e89b-42d3-a456-426614174000"
	parsed, err := ParseUUID(want)
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatUUID(parsed); got != want {
		t.Fatalf("FormatUUID() = %q, want %q", got, want)
	}
	for _, invalid := range []string{"", "123E4567-e89b-42d3-a456-426614174000", "00000000-0000-0000-0000-000000000000"} {
		if _, err := ParseUUID(invalid); err == nil {
			t.Fatalf("ParseUUID(%q) succeeded", invalid)
		}
	}
}

func TestErrorUnwrap(t *testing.T) {
	t.Parallel()
	cause := errors.New("cause")
	err := fail("test", CodeHPKE, cause)
	if !errors.Is(err, cause) || CodeOf(err) != CodeHPKE {
		t.Fatal("typed error does not unwrap")
	}
}
