// Command probe imports the fake bank. The release check builds it to prove that its symbol test
// finds the fake bank when it is there, and that without the tag the program does not build.
package main

import (
	"fmt"

	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
)

func main() {
	fmt.Println(fakebank.Scenarios())
}
