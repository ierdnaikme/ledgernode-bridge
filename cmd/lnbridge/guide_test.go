package main

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// Every `lnbridge <command>` the guides tell a person to run is one that lnbridge's help lists.
func TestGuidesNameOnlyRealCommands(t *testing.T) {
	t.Parallel()
	var help bytes.Buffer
	usage(&help)
	_, listed, ok := strings.Cut(help.String(), "commands: ")
	if !ok {
		t.Fatalf("the help lists no commands: %q", help.String())
	}
	known := map[string]bool{}
	for _, name := range strings.Fields(listed) {
		known[name] = true
	}
	pages, err := filepath.Glob("../../docs/guide/*.md")
	if err != nil || len(pages) == 0 {
		t.Fatalf("no guides: %v", err)
	}
	seen := 0
	for _, page := range pages {
		b, err := os.ReadFile(page) //nolint:gosec // the repository's own guides
		if err != nil {
			t.Fatal(err)
		}
		names := named.FindAllStringSubmatch(string(b), -1)
		seen += len(names)
		for _, name := range unknown(string(b), known) {
			t.Errorf("%s names `lnbridge %s`, which lnbridge's help doesn't list", filepath.Base(page), name)
		}
	}
	// The control: the guides do name commands, so the loop above checked something.
	if seen < 10 {
		t.Fatalf("found only %d commands in the guides", seen)
	}
	if got := unknown("docker exec -it bridge lnbridge pair\ndocker exec bridge lnbridge frobnicate", known); len(got) != 1 || got[0] != "frobnicate" {
		t.Fatalf("a made-up command was not caught: %v", got)
	}
}

var named = regexp.MustCompile("lnbridge ([a-z][a-z-]*)")

// unknown lists the commands text names after "lnbridge " that known lacks.
func unknown(text string, known map[string]bool) []string {
	var out []string
	for _, m := range named.FindAllStringSubmatch(text, -1) {
		if !known[m[1]] {
			out = append(out, m[1])
		}
	}
	return out
}
