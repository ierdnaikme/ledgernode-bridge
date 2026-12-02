// Command vectorgen writes the protocol test vectors in spec/vectors. Run it from the repository root:
//
//	go run ./internal/cmd/vectorgen
//
// The output is deterministic. Review the diff and commit it together with the spec change it belongs to.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
)

func main() {
	dir := flag.String("out", "spec/vectors", "directory to write the vector files into")
	flag.Parse()
	files := specvec.Generate()
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		// The vectors are public files that are committed, so they are world-readable.
		if err := os.WriteFile(filepath.Join(*dir, n), files[n], 0o644); err != nil { //nolint:gosec // public test vectors
			fmt.Fprintln(os.Stderr, "vectorgen:", err)
			os.Exit(1)
		}
		fmt.Println("wrote", filepath.Join(*dir, n))
	}
}
