// Package releasecheck checks what a release build contains.
package releasecheck

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const (
	module       = "github.com/ierdnaikme/ledgernode-bridge"
	fakebank     = module + "/internal/fakebank"
	releaseTags  = "libsqlite3"
	testOnlyTags = "libsqlite3,fakebank"
	probe        = "./internal/releasecheck/testdata/probe"
)

// goCmd runs the go command at the module root and returns its standard output.
func goCmd(t *testing.T, args ...string) (string, error) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), "go", args...) //nolint:gosec // the test runs the go command on its own module
	cmd.Dir = filepath.Join("..", "..")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return string(out), &goError{err: err, stderr: stderr.String()}
	}
	return string(out), nil
}

type goError struct {
	err    error
	stderr string
}

func (e *goError) Error() string { return e.err.Error() + ": " + strings.TrimSpace(e.stderr) }

// symbols lists a binary's symbols that belong to the fake bank.
func symbols(t *testing.T, binary string) []string {
	t.Helper()
	out, err := goCmd(t, "tool", "nm", binary)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, fakebank+".") {
			found = append(found, strings.TrimSpace(line))
		}
	}
	return found
}

// A release build is made without the fakebank tag. None of its programs may contain the fake
// bank, which could otherwise store rows no bank sent.
func TestReleaseBuildHasNoFakeBank(t *testing.T) {
	if testing.Short() {
		t.Skip("builds every program")
	}
	t.Parallel()
	dir := t.TempDir()

	// No package of a release build depends on the fake bank.
	deps, err := goCmd(t, "list", "-tags", releaseTags, "-deps", "./...")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(deps, fakebank+"\n") {
		t.Fatal("a release build depends on the fake bank")
	}

	// Every program of a release build, built as a release builds it, holds no fake-bank symbol.
	mains, err := goCmd(t, "list", "-tags", releaseTags, "-f", `{{if eq .Name "main"}}{{.ImportPath}}{{end}}`, "./...")
	if err != nil {
		t.Fatal(err)
	}
	programs := strings.Fields(mains)
	if len(programs) == 0 {
		t.Fatal("no program to check")
	}
	for _, program := range programs {
		binary := filepath.Join(dir, filepath.Base(program))
		if _, err := goCmd(t, "build", "-tags", releaseTags, "-o", binary, program); err != nil {
			t.Fatal(err)
		}
		if found := symbols(t, binary); len(found) > 0 {
			t.Errorf("%s holds fake-bank symbols: %v", program, found[:min(len(found), 5)])
		}
	}

	// Controls. A program that imports the fake bank does not build without the tag, and built
	// with it, the same symbol test finds the fake bank.
	if _, err := goCmd(t, "build", "-tags", releaseTags, "-o", filepath.Join(dir, "probe-release"), probe); err == nil {
		t.Fatal("a program importing the fake bank built without the tag")
	}
	withTag := filepath.Join(dir, "probe")
	if _, err := goCmd(t, "build", "-tags", testOnlyTags, "-o", withTag, probe); err != nil {
		t.Fatal(err)
	}
	if len(symbols(t, withTag)) == 0 {
		t.Fatal("control: the symbol test finds nothing in a program that has the fake bank")
	}
	if deps, err := goCmd(t, "list", "-tags", testOnlyTags, "-deps", probe); err != nil || !strings.Contains(deps, fakebank+"\n") {
		t.Fatalf("control: the dependency test misses the fake bank: %v", err)
	}
	_ = os.Remove(withTag)
}
