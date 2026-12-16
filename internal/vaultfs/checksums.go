package vaultfs

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// ChecksumsFormat is the checksum file's format version.
const ChecksumsFormat = 1

// ErrChecksumsInvalid reports a checksum file that breaks its format.
var ErrChecksumsInvalid = errors.New("vaultfs: the checksum file is not valid")

// Checksums are the digests of one generation's files: the database, its journal when there is one,
// and the gate (spec/storage.md, section 6).
type Checksums struct {
	Database []byte // SHA-256
	Journal  []byte // SHA-256, or nil when there is no journal
	Gate     []byte // SHA-256
}

// Equal compares two sets of digests.
func (c Checksums) Equal(o Checksums) bool {
	return bytes.Equal(c.Database, o.Database) && bytes.Equal(c.Journal, o.Journal) && bytes.Equal(c.Gate, o.Gate)
}

// Encode writes the checksum file's canonical form.
func (c Checksums) Encode() ([]byte, error) {
	if len(c.Database) != sha256.Size || len(c.Gate) != sha256.Size || (c.Journal != nil && len(c.Journal) != sha256.Size) {
		return nil, ErrChecksumsInvalid
	}
	var journal any
	if c.Journal != nil {
		journal = wire.B64(c.Journal)
	}
	return wire.Marshal(wire.Object{
		"database": wire.B64(c.Database), "format": ChecksumsFormat, "gate": wire.B64(c.Gate), "journal": journal,
	})
}

// DecodeChecksums reads a checksum file; any unknown member or another format refuses it.
func DecodeChecksums(b []byte) (Checksums, error) {
	o, err := wire.Parse(b, 512)
	if err != nil || !o.Exact("database", "format", "gate", "journal") {
		return Checksums{}, ErrChecksumsInvalid
	}
	f, ok := o.Int("format")
	if !ok || f != ChecksumsFormat {
		return Checksums{}, ErrChecksumsInvalid
	}
	var c Checksums
	for _, m := range []struct {
		name string
		out  *[]byte
	}{{"database", &c.Database}, {"gate", &c.Gate}} {
		s, ok := o.Str(m.name)
		if !ok {
			return Checksums{}, ErrChecksumsInvalid
		}
		if *m.out, err = wire.UnB64(s, sha256.Size); err != nil {
			return Checksums{}, ErrChecksumsInvalid
		}
	}
	if !o.IsNull("journal") {
		s, ok := o.Str("journal")
		if !ok {
			return Checksums{}, ErrChecksumsInvalid
		}
		if c.Journal, err = wire.UnB64(s, sha256.Size); err != nil {
			return Checksums{}, ErrChecksumsInvalid
		}
	}
	return c, nil
}

func digestFile(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a path this package builds under the vault's root
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

// ComputeChecksums digests a generation's files as they are now.
func (r Root) ComputeChecksums(g Generation) (Checksums, error) {
	var c Checksums
	var err error
	if c.Database, err = digestFile(r.DatabasePath(g)); err != nil {
		return Checksums{}, fmt.Errorf("digest the database: %w", err)
	}
	if c.Gate, err = digestFile(r.GatePath(g)); err != nil {
		return Checksums{}, fmt.Errorf("digest the gate: %w", err)
	}
	c.Journal, err = digestFile(r.JournalPath(g))
	if errors.Is(err, os.ErrNotExist) {
		c.Journal, err = nil, nil
	}
	if err != nil {
		return Checksums{}, fmt.Errorf("digest the journal: %w", err)
	}
	return c, nil
}

// WriteChecksums digests a generation's files and writes its checksum file durably.
func (r Root) WriteChecksums(g Generation) error {
	c, err := r.ComputeChecksums(g)
	if err != nil {
		return err
	}
	b, err := c.Encode()
	if err != nil {
		return err
	}
	return durable.WriteFile("checksums", r.ChecksumsPath(g), b, FileMode)
}

// ReadChecksums reads a generation's checksum file. A missing file is os.ErrNotExist.
func (r Root) ReadChecksums(g Generation) (Checksums, error) {
	b, err := os.ReadFile(r.ChecksumsPath(g))
	if err != nil {
		return Checksums{}, err
	}
	return DecodeChecksums(b)
}
