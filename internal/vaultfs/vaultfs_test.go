package vaultfs

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
)

func testRoot(t *testing.T) Root {
	t.Helper()
	dir := t.TempDir()
	r := Root{Data: filepath.Join(dir, "data"), Identity: filepath.Join(dir, "identity")}
	if err := r.MakeDirs(); err != nil {
		t.Fatal(err)
	}
	return r
}

func TestPointerRoundTrip(t *testing.T) {
	r := testRoot(t)
	if _, err := r.ReadPointer(); !errors.Is(err, ErrNoVault) {
		t.Fatalf("no pointer: %v", err)
	}
	for _, p := range []Pointer{{Current: NewGeneration()}, {Current: NewGeneration(), Keep: NewGeneration()}} {
		if err := r.WritePointer(p); err != nil {
			t.Fatal(err)
		}
		got, err := r.ReadPointer()
		if err != nil || got != p {
			t.Fatalf("got %+v (%v), want %+v", got, err, p)
		}
	}
	b, _ := Pointer{Current: "gen-00112233445566778899aabbccddeeff"}.Encode()
	if string(b) != `{"current":"gen-00112233445566778899aabbccddeeff","format":1,"keep":null}` {
		t.Fatalf("encoding: %s", b)
	}
}

func TestPointerRefusals(t *testing.T) {
	good := `{"current":"gen-00112233445566778899aabbccddeeff","format":1,"keep":null}`
	if _, err := DecodePointer([]byte(good)); err != nil {
		t.Fatalf("control: %v", err)
	}
	for _, s := range []string{
		`{"current":"gen-00112233445566778899aabbccddeeff","format":1,"keep":null,"next":null}`,
		`{"current":"gen-00112233445566778899aabbccddeeff","format":1}`,
		`{"current":"gen-00112233445566778899aabbccddeeff","format":2,"keep":null}`,
		`{"current":"gen-00112233445566778899AABBCCDDEEFF","format":1,"keep":null}`,
		`{"current":"gen-1","format":1,"keep":null}`,
		`{"current":"../x","format":1,"keep":null}`,
		`{"current":"gen-00112233445566778899aabbccddeeff","format":1,"keep":"gen-00112233445566778899aabbccddeeff"}`,
		`{"format":1,"current":"gen-00112233445566778899aabbccddeeff","keep":null}`,
	} {
		if _, err := DecodePointer([]byte(s)); !errors.Is(err, ErrPointerInvalid) {
			t.Errorf("accepted %s", s)
		}
	}
}

// A write cut short at any step leaves the old pointer or the new one.
func TestPointerWriteCutShort(t *testing.T) {
	for _, step := range []string{"created", "half", "written", "synced"} {
		r := testRoot(t)
		old := Pointer{Current: NewGeneration()}
		if err := r.WritePointer(old); err != nil {
			t.Fatal(err)
		}
		restore := durable.SetHooks(durable.Hooks{Point: func(name string) error {
			if name == "pointer."+step {
				return durable.ErrCrash
			}
			return nil
		}})
		err := r.WritePointer(Pointer{Current: NewGeneration()})
		restore()
		if !durable.IsCrash(err) {
			t.Fatalf("%s: %v", step, err)
		}
		got, err := r.ReadPointer()
		if err != nil || got != old {
			t.Fatalf("%s: pointer is %+v (%v)", step, got, err)
		}
	}
}

func TestPaths(t *testing.T) {
	r := Default
	g := Generation("gen-00112233445566778899aabbccddeeff")
	for got, want := range map[string]string{
		r.PointerPath():      "/data/vault/pointer",
		r.OpenMarkDataPath(): "/data/vault/open",
		r.DatabasePath(g):    "/data/vault/" + string(g) + "/state.db",
		r.GatePath(g):        "/data/vault/" + string(g) + "/gate",
		r.ChecksumsPath(g):   "/data/vault/" + string(g) + "/checksums",
		r.JobsDir():          "/data/jobs",
		r.BridgeKeyPath():    "/identity/bridge.key",
	} {
		if got != want {
			t.Errorf("%s, want %s", got, want)
		}
	}
	if !strings.HasPrefix(string(NewGeneration()), "gen-") || !ValidGeneration(string(NewGeneration())) {
		t.Fatal("new generation name")
	}
}

func TestGenerationsList(t *testing.T) {
	r := testRoot(t)
	a, b := NewGeneration(), NewGeneration()
	for _, g := range []Generation{a, b} {
		if err := os.Mkdir(r.GenerationDir(g), DirMode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(r.VaultDir(), "not-a-generation"), DirMode); err != nil {
		t.Fatal(err)
	}
	got, err := r.Generations()
	if err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}
