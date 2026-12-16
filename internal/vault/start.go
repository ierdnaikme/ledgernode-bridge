package vault

import (
	"errors"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
)

// Start runs when the container starts, before front serves anything (spec/storage.md, section 5): it
// syncs the pointer's directory, then deletes every generation that is neither current nor kept. After
// a kill behind a flip, the old generation would otherwise stay on disk until the next open, and a
// removed secret opens it. It needs no key. When it fails, front starts anyway, and the old generation
// left on disk is one of the signs that a rotation is owed.
func Start(root vaultfs.Root) error {
	p, err := root.ReadPointer()
	if errors.Is(err, vaultfs.ErrNoVault) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := durable.SyncDir("pointer", root.VaultDir()); err != nil {
		return err
	}
	gens, err := root.Generations()
	if err != nil {
		return err
	}
	for _, g := range gens {
		if g == p.Current || g == p.Keep {
			continue
		}
		if err := durable.RemoveAll("generation", root.GenerationDir(g)); err != nil {
			return err
		}
	}
	return nil
}
