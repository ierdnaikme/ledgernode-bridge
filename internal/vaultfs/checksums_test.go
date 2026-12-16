package vaultfs

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestChecksumsRoundTripAndRefusals(t *testing.T) {
	r := Root{Data: t.TempDir(), Identity: t.TempDir()}
	g := NewGeneration()
	if err := os.MkdirAll(r.GenerationDir(g), DirMode); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{r.DatabasePath(g), r.GatePath(g)} {
		if err := os.WriteFile(p, []byte(p), FileMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.WriteChecksums(g); err != nil {
		t.Fatal(err)
	}
	c, err := r.ReadChecksums(g)
	if err != nil || c.Journal != nil {
		t.Fatalf("read: %+v, %v", c, err)
	}
	now, err := r.ComputeChecksums(g)
	if err != nil || !c.Equal(now) {
		t.Fatalf("round trip differs: %v", err)
	}
	// A journal changes the digests.
	if err := os.WriteFile(r.JournalPath(g), []byte("j"), FileMode); err != nil {
		t.Fatal(err)
	}
	withJournal, err := r.ComputeChecksums(g)
	if err != nil || withJournal.Journal == nil || c.Equal(withJournal) {
		t.Fatalf("journal not digested: %v", err)
	}
	b, err := withJournal.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if back, err := DecodeChecksums(b); err != nil || !back.Equal(withJournal) {
		t.Fatalf("decode: %v", err)
	}
	// Refusals: an unknown member, another format.
	for _, bad := range [][]byte{
		bytes.Replace(b, []byte(`{"database"`), []byte(`{"extra":1,"database"`), 1),
		bytes.Replace(b, []byte(`"format":1`), []byte(`"format":2`), 1),
	} {
		if bytes.Equal(bad, b) {
			t.Fatal("control: the change did nothing")
		}
		if _, err := DecodeChecksums(bad); !errors.Is(err, ErrChecksumsInvalid) {
			t.Fatalf("%s: %v", bad, err)
		}
	}
}
