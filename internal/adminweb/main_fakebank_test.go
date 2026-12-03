//go:build fakebank

package adminweb

import (
	"os"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// TestMain makes new passphrase slots use Argon2id's lowest accepted cost, which a fakebank build
// allows: every test sets up a vault and signs in, and at full cost under the race detector those two
// runs are most of the package's time.
func TestMain(m *testing.M) {
	vault.LightArgon2ForTests()
	os.Exit(m.Run())
}
