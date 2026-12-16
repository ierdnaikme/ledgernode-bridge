package fetch

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gocardless"
)

type goldenGoCardlessCase struct {
	Name     string                       `json:"name"`
	Input    json.RawMessage              `json:"input"`
	Unusable bool                         `json:"unusable"`
	Expected *envelope.TransactionContent `json:"expected"`
	Digest   string                       `json:"digest"`
}

// The GoCardless mapping freezes at the first real export. Inputs, expected content, and digests
// are literals in the data file.
func TestNormalizeGoCardlessGolden(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/gocardless-normalization.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []goldenGoCardlessCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no golden cases")
	}
	for _, test := range cases {
		var source gocardless.Transaction
		if err := json.Unmarshal(test.Input, &source); err != nil {
			t.Fatalf("%s: decode input: %v", test.Name, err)
		}
		content, err := normalizeGoCardless(testAccountKey, testBankName, source)
		if test.Unusable {
			if err == nil {
				t.Errorf("%s: want unusable, got %+v", test.Name, content)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: %v", test.Name, err)
			continue
		}
		got, _ := json.Marshal(content)
		want, _ := json.Marshal(test.Expected)
		if !bytes.Equal(got, want) {
			t.Errorf("%s: content = %s, want %s", test.Name, got, want)
		}
		digest, err := content.Digest()
		if err != nil {
			t.Fatalf("%s: %v", test.Name, err)
		}
		if digest != test.Digest {
			t.Errorf("%s: digest = %q, want %q", test.Name, digest, test.Digest)
		}
	}
}

// The "pair:" golden cases are the two bank versions of one card payment. Only the later one
// survives the collapse, and the surviving row is the one whose digest the golden data pins.
func TestGoCardlessGoldenPairCollapsesToTheLaterVersion(t *testing.T) {
	t.Parallel()
	data, err := os.ReadFile("testdata/gocardless-normalization.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases []goldenGoCardlessCase
	if err := json.Unmarshal(data, &cases); err != nil {
		t.Fatal(err)
	}
	var pair []gocardless.Transaction
	var later goldenGoCardlessCase
	for _, test := range cases {
		if !strings.HasPrefix(test.Name, "pair: ") {
			continue
		}
		var source gocardless.Transaction
		if err := json.Unmarshal(test.Input, &source); err != nil {
			t.Fatal(err)
		}
		pair = append(pair, source)
		later = test
	}
	if len(pair) != 2 {
		t.Fatalf("pair cases = %d", len(pair))
	}
	kept, dropped := collapseSupersededVersions(pair, goCardlessVersion)
	if dropped != 1 || len(kept) != 1 {
		t.Fatalf("kept %d dropped %d", len(kept), dropped)
	}
	content, err := normalizeGoCardless(testAccountKey, testBankName, kept[0])
	if err != nil {
		t.Fatal(err)
	}
	if digest, _ := content.Digest(); digest != later.Digest {
		t.Fatalf("digest = %q, want %q", digest, later.Digest)
	}
}
