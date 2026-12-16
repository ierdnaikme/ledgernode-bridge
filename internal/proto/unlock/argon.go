package unlock

import (
	"runtime/debug"
	"sync"

	"golang.org/x/crypto/argon2"

	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Argon2 holds the Argon2id parameters of a passphrase slot (spec/unlock.md, section 3).
type Argon2 struct {
	MemoryKiB   uint32
	Passes      uint32
	Parallelism uint8
	Salt        []byte // 16 bytes
}

// The parameters Bridge writes for a new slot, and the bounds a reader accepts.
const (
	DefaultMemoryKiB   = 256 << 10
	DefaultPasses      = 3
	DefaultParallelism = 1
	SaltSize           = 16

	MinMemoryKiB   = 8 << 10
	MaxMemoryKiB   = 1 << 20
	MinPasses      = 1
	MaxPasses      = 16
	MinParallelism = 1
	MaxParallelism = 4
)

// ErrArgon2Bounds reports parameters outside the bounds, checked before Argon2id runs.
const ErrArgon2Bounds wire.Name = "slot.argon2_out_of_bounds"

// InBounds checks every parameter, the salt's length included.
func (a Argon2) InBounds() bool {
	return a.MemoryKiB >= MinMemoryKiB && a.MemoryKiB <= MaxMemoryKiB &&
		a.Passes >= MinPasses && a.Passes <= MaxPasses &&
		a.Parallelism >= MinParallelism && a.Parallelism <= MaxParallelism &&
		len(a.Salt) == SaltSize
}

// Equal reports the same parameters and salt.
func (a Argon2) Equal(b Argon2) bool {
	return a.MemoryKiB == b.MemoryKiB && a.Passes == b.Passes && a.Parallelism == b.Parallelism &&
		string(a.Salt) == string(b.Salt)
}

// NewArgon2 returns the default parameters with a new random salt.
func NewArgon2(salt []byte) Argon2 {
	return Argon2{MemoryKiB: DefaultMemoryKiB, Passes: DefaultPasses, Parallelism: DefaultParallelism, Salt: salt}
}

// argonMu runs Argon2id one at a time in a process: each run takes its whole memory cost.
var argonMu sync.Mutex

// PassphraseCredential is Argon2id of the passphrase's exact bytes. The bounds are checked before it
// runs, and the memory is given back to the system after each run.
func PassphraseCredential(passphrase []byte, a Argon2) ([]byte, error) {
	if !a.InBounds() {
		return nil, ErrArgon2Bounds
	}
	argonMu.Lock()
	defer argonMu.Unlock()
	out := argon2.IDKey(passphrase, a.Salt, a.Passes, a.MemoryKiB, a.Parallelism, 32)
	debug.FreeOSMemory()
	return out, nil
}
