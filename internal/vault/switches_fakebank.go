//go:build fakebank

package vault

import (
	"os"
	"strconv"

	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/unlock"
)

// Test-only switches, read from the environment. They exist only in a build with the fakebank tag;
// the release build has none of them.
//
//   - LNB_TEST_ARGON2_KIB sets the Argon2id memory of new passphrase slots (one pass, one thread), so
//     a harness that runs many processes doesn't spend 256 MiB in each.
//   - LNB_TEST_MUTANT names one known step to break, so a harness can show that it notices:
//     checksums-before-marks, statements-before-manifest, pair-without-markers.
func init() {
	if v := os.Getenv("LNB_TEST_ARGON2_KIB"); v != "" {
		kib, err := strconv.ParseUint(v, 10, 32)
		if err != nil {
			panic("LNB_TEST_ARGON2_KIB: " + err.Error())
		}
		newArgon2 = func(salt []byte) unlock.Argon2 {
			return unlock.Argon2{MemoryKiB: uint32(kib), Passes: 1, Parallelism: 1, Salt: salt} //nolint:gosec // parsed with a 32-bit size
		}
	}
}

func mutant(name string) bool { return os.Getenv("LNB_TEST_MUTANT") == name }
