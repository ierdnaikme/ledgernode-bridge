// Package vaultfs names every file of the two volumes and reads and writes the pointer
// (spec/storage.md, section 1). All writes go through internal/durable.
package vaultfs

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Root is one installation's two volumes. Production uses /data and /identity; tests use their own.
type Root struct {
	Data     string
	Identity string
}

// Default is the container's layout.
var Default = Root{Data: "/data", Identity: "/identity"}

// File modes. The container runs as one user; nothing is for anyone else.
const (
	DirMode  os.FileMode = 0o700
	FileMode os.FileMode = 0o600
)

// VaultDir holds the pointer, the open mark's data copy and the generations.
func (r Root) VaultDir() string { return filepath.Join(r.Data, "vault") }

// PointerPath is /data/vault/pointer.
func (r Root) PointerPath() string { return filepath.Join(r.VaultDir(), "pointer") }

// OpenMarkDataPath is /data/vault/open.
func (r Root) OpenMarkDataPath() string { return filepath.Join(r.VaultDir(), "open") }

// GenerationDir is /data/vault/<generation>.
func (r Root) GenerationDir(g Generation) string { return filepath.Join(r.VaultDir(), string(g)) }

// DatabasePath is the generation's SQLCipher database.
func (r Root) DatabasePath(g Generation) string { return filepath.Join(r.GenerationDir(g), "state.db") }

// JournalPath is the database's rollback journal, present after a crash.
func (r Root) JournalPath(g Generation) string { return r.DatabasePath(g) + "-journal" }

// GatePath is the generation's gate.
func (r Root) GatePath(g Generation) string { return filepath.Join(r.GenerationDir(g), "gate") }

// ChecksumsPath is the generation's checksum file.
func (r Root) ChecksumsPath(g Generation) string {
	return filepath.Join(r.GenerationDir(g), "checksums")
}

// OutboxRoot holds one directory per pairing.
func (r Root) OutboxRoot() string { return filepath.Join(r.Data, "outbox") }

// OutboxDir is /data/outbox/<recipient_id>.
func (r Root) OutboxDir(recipientID wire.UUID) string {
	return filepath.Join(r.OutboxRoot(), recipientID.String())
}

// ManifestPath is the pairing's signed manifest, /data/outbox/<recipient_id>/manifest.
func (r Root) ManifestPath(recipientID wire.UUID) string {
	return filepath.Join(r.OutboxDir(recipientID), "manifest")
}

// BatchPath is one batch file, /data/outbox/<recipient_id>/<export_id>.lnx.
func (r Root) BatchPath(recipientID, exportID wire.UUID) string {
	return filepath.Join(r.OutboxDir(recipientID), exportID.String()+".lnx")
}

// Stored statement file extensions.
const (
	ackExt    = ".ack"
	rejectExt = ".reject"
)

// StatementPath is a stored acknowledgement, /data/outbox/<recipient_id>/<export_id>.ack, or a
// stored reject, <export_id>.reject.
func (r Root) StatementPath(recipientID, exportID wire.UUID, reject bool) string {
	ext := ackExt
	if reject {
		ext = rejectExt
	}
	return filepath.Join(r.OutboxDir(recipientID), exportID.String()+ext)
}

// ParseStatementName reads a stored statement's file name; ok is false for any other name.
func ParseStatementName(name string) (exportID wire.UUID, reject, ok bool) {
	base, found := strings.CutSuffix(name, ackExt)
	if !found {
		if base, found = strings.CutSuffix(name, rejectExt); !found {
			return wire.UUID{}, false, false
		}
		reject = true
	}
	id, err := wire.ParseUUID(base)
	if err != nil || id.String() != base {
		return wire.UUID{}, false, false
	}
	return id, reject, true
}

// ParseBatchName reads a batch file's name; ok is false for any other name.
func ParseBatchName(name string) (exportID wire.UUID, ok bool) {
	base, found := strings.CutSuffix(name, ".lnx")
	if !found {
		return wire.UUID{}, false
	}
	id, err := wire.ParseUUID(base)
	if err != nil || id.String() != base {
		return wire.UUID{}, false
	}
	return id, true
}

// JobsDir holds front's job records.
func (r Root) JobsDir() string { return filepath.Join(r.Data, "jobs") }

// BridgeKeyPath is /identity/bridge.key.
func (r Root) BridgeKeyPath() string { return filepath.Join(r.Identity, "bridge.key") }

// RevokedDir is /identity/revoked-<connector_id>.
func (r Root) RevokedDir(connectorID wire.UUID) string {
	return filepath.Join(r.Identity, "revoked-"+connectorID.String())
}

// OpenMarkIdentityPath is /identity/open-<connector_id>.
func (r Root) OpenMarkIdentityPath(connectorID wire.UUID) string {
	return filepath.Join(r.Identity, "open-"+connectorID.String())
}

// Generation names a generation directory: "gen-" and 32 lowercase hex characters.
type Generation string

// NewGeneration makes a random generation name.
func NewGeneration() Generation {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return Generation("gen-" + hex.EncodeToString(b))
}

// ValidGeneration reports a well-formed generation name.
func ValidGeneration(s string) bool {
	h, ok := strings.CutPrefix(s, "gen-")
	if !ok || len(h) != 32 {
		return false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// Pointer names the current generation and the one kept for a rollback ("" when none).
type Pointer struct {
	Current Generation
	Keep    Generation
}

// PointerFormat is the pointer's format version.
const PointerFormat = 1

// ErrNoVault reports that no pointer exists: no setup has run here.
var ErrNoVault = errors.New("vaultfs: no vault here")

// ErrPointerInvalid reports a pointer that breaks its format.
var ErrPointerInvalid = errors.New("vaultfs: the pointer is not valid")

// Encode writes the pointer's canonical form.
func (p Pointer) Encode() ([]byte, error) {
	if !ValidGeneration(string(p.Current)) || (p.Keep != "" && (!ValidGeneration(string(p.Keep)) || p.Keep == p.Current)) {
		return nil, ErrPointerInvalid
	}
	var keep any
	if p.Keep != "" {
		keep = string(p.Keep)
	}
	return wire.Marshal(wire.Object{"current": string(p.Current), "format": PointerFormat, "keep": keep})
}

// DecodePointer reads a pointer. Any unknown member, another format or a bad name refuses it.
func DecodePointer(b []byte) (Pointer, error) {
	o, err := wire.Parse(b, 256)
	if err != nil || !o.Exact("current", "format", "keep") {
		return Pointer{}, ErrPointerInvalid
	}
	f, ok := o.Int("format")
	cur, okC := o.Str("current")
	if !ok || f != PointerFormat || !okC || !ValidGeneration(cur) {
		return Pointer{}, ErrPointerInvalid
	}
	p := Pointer{Current: Generation(cur)}
	if !o.IsNull("keep") {
		k, ok := o.Str("keep")
		if !ok || !ValidGeneration(k) || k == cur {
			return Pointer{}, ErrPointerInvalid
		}
		p.Keep = Generation(k)
	}
	return p, nil
}

// ReadPointer reads /data/vault/pointer.
func (r Root) ReadPointer() (Pointer, error) {
	b, err := os.ReadFile(r.PointerPath())
	if errors.Is(err, os.ErrNotExist) {
		return Pointer{}, ErrNoVault
	}
	if err != nil {
		return Pointer{}, fmt.Errorf("read the pointer: %w", err)
	}
	return DecodePointer(b)
}

// WritePointer writes the pointer durably: the flip.
func (r Root) WritePointer(p Pointer) error {
	b, err := p.Encode()
	if err != nil {
		return err
	}
	return durable.WriteFile("pointer", r.PointerPath(), b, FileMode)
}

// Generations lists every generation directory, sorted by name.
func (r Root) Generations() ([]Generation, error) {
	entries, err := os.ReadDir(r.VaultDir())
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	var out []Generation
	for _, e := range entries {
		if e.IsDir() && ValidGeneration(e.Name()) {
			out = append(out, Generation(e.Name()))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

// HasVault reports whether a pointer exists.
func (r Root) HasVault() bool {
	_, err := os.Lstat(r.PointerPath())
	return err == nil
}

// MakeDirs makes /data/vault, /data/outbox and /data/jobs if they are missing.
func (r Root) MakeDirs() error {
	for _, d := range []string{r.Data, r.VaultDir(), r.OutboxRoot(), r.JobsDir(), r.Identity} {
		if err := durable.Mkdir("volume", d, DirMode); err != nil {
			return err
		}
	}
	return nil
}
