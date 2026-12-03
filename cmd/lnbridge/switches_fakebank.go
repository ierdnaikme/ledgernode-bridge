//go:build fakebank

package main

import (
	"bytes"
	"encoding/binary"
	"os"
	"unsafe"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
)

// Test-only switches. They exist only in a build with the fakebank tag; the release build has none.
//
//   - LNB_TEST_MUTANT=vault-dumpable leaves the vault process dumpable, so a test can show that it
//     notices when the protection is missing.
//   - The message test-secret makes the vault process place a known secret in memory and answer with
//     its address, more than an attacker would know.
func mutant(name string) bool { return os.Getenv("LNB_TEST_MUTANT") == name }

// testSecretPattern repeats to fill the test secret; a test looks for it.
const testSecretPattern = "lnbridge-test-secret-0123456789!" //nolint:gosec // a marker to search memory for, not a credential

const kindTestSecret = "test-secret"

// testSecret stays reachable for the life of the process. Go's heap doesn't move.
var testSecret []byte

func testMessage(m link.Message) (link.Message, bool) {
	if m.Kind != kindTestSecret {
		return link.Message{}, false
	}
	if testSecret == nil {
		testSecret = bytes.Repeat([]byte(testSecretPattern), 2048)
	}
	addr := uint64(uintptr(unsafe.Pointer(&testSecret[0]))) //nolint:gosec // the address is the point of the test
	return link.Message{Kind: kindTestSecret, ID: m.ID, Body: binary.BigEndian.AppendUint64(nil, addr)}, true
}
