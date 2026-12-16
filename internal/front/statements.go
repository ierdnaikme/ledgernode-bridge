package front

import (
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"sync"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Statements takes the phone's acknowledgements and rejects (spec/outbox.md, section 8). Front only
// stores them; the next vault open applies them.
type Statements struct {
	Root vaultfs.Root
	Log  *log.Logger

	// mu makes one statement at a time: a decision and the write it leads to are one step.
	mu sync.Mutex
}

var resultStored = wire.MustMarshal(wire.Object{"result": "stored"})
var resultSettled = wire.MustMarshal(wire.Object{"result": "settled"})

func (s *Statements) logf(format string, a ...any) {
	if s.Log != nil {
		s.Log.Printf(format, a...)
	}
}

// Handler is POST /v1/outbox/{export_id}/ack, or /reject when reject is true. The token, the
// marker and the signature were checked before it runs. Then: the body's rules (400); the stored
// statements, then the manifest; the first fitting case; a new statement stored durably before 200.
func (s *Statements) Handler(reject bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		phone := PhoneOf(r)
		exportID, err := wire.ParseUUID(r.PathValue("export_id"))
		if err != nil {
			WriteError(w, api.InvalidRequest)
			return
		}
		body := Body(r)
		st, err := outbox.ParseStatement(reject, exportID, body)
		if err != nil {
			WriteError(w, api.InvalidRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		// The stored statements first, then the manifest: a statement the vault applies between the two
		// reads is no longer listed, and settled is then the right answer.
		stored, err := s.stored(phone)
		if err != nil {
			s.logf("statements: read the stored statements: %v", err)
			WriteError(w, api.InternalError)
			return
		}
		m, err := (&Outbox{Root: s.Root}).currentManifest(phone.RecipientID)
		if err != nil {
			s.logf("statements: read the manifest: %v", err)
			WriteError(w, api.InternalError)
			return
		}
		kinds := map[uint64]outbox.StoredKind{}
		if m != nil {
			for _, x := range stored {
				if x.DeliveryID != m.DeliveryID {
					continue
				}
				kind := outbox.StoredAck
				if x.Reject {
					kind = outbox.StoredReject
				}
				// A forged pair can't hide a reject: a reject wins over an acknowledgement.
				if kinds[x.Number] != outbox.StoredReject {
					kinds[x.Number] = kind
				}
			}
		}
		d, write := outbox.Decide(m, kinds, st)
		if write {
			sig, _ := wire.UnB64(r.Header.Get("X-LNB-Signature"), 64)
			path := s.Root.StatementPath(phone.RecipientID, exportID, reject)
			if err := durable.WriteFile("statement", path, outbox.EncodeStored(sig, body), vaultfs.FileMode); err != nil {
				if durable.IsNoRoom(err) {
					WriteError(w, api.InsufficientStorage)
					return
				}
				s.logf("statements: store: %v", err)
				WriteError(w, api.InternalError)
				return
			}
		}
		switch d {
		case outbox.Stored:
			writeJSON(w, http.StatusOK, resultStored)
		case outbox.Settled:
			writeJSON(w, http.StatusOK, resultSettled)
		case outbox.Invalid:
			WriteError(w, api.InvalidRequest)
		case outbox.OutOfOrder:
			WriteError(w, api.OutOfOrder)
		case outbox.Conflict:
			WriteError(w, api.StatementConflict)
		case outbox.Unavailable:
			WriteError(w, api.Unavailable)
		default:
			s.logf("statements: decision %q", d)
			WriteError(w, api.InternalError)
		}
	})
}

// stored reads the statements in the pairing's outbox that the vault has not applied yet. A file
// counts only if its signature verifies with the pairing's signing key: a forged file can't hide a
// real statement.
func (s *Statements) stored(phone *Phone) ([]*outbox.Statement, error) {
	entries, err := os.ReadDir(s.Root.OutboxDir(phone.RecipientID))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []*outbox.Statement
	for _, e := range entries {
		exportID, reject, ok := vaultfs.ParseStatementName(e.Name())
		if !ok || !e.Type().IsRegular() {
			continue
		}
		b, err := readCapped(s.Root.StatementPath(phone.RecipientID, exportID, reject), outbox.MaxStoredStatement)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue // the vault applied it and removed it meanwhile
			}
			return nil, err
		}
		if len(b) > outbox.MaxStoredStatement {
			continue // no statement Bridge stored: one a forger wrote, ignored like a bad signature
		}
		st, err := outbox.OpenStored(phone.signingKey, phone.ConnectorID, phone.RecipientID, exportID, reject, b)
		if err != nil {
			continue
		}
		out = append(out, st)
	}
	return out, nil
}

// readCapped reads a file up to limit+1 bytes: a longer one is never read whole, and the caller
// takes one of more than limit bytes for no stored statement.
func readCapped(path string, limit int) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // a name the outbox listing gave, parsed as an export id
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, int64(limit)+1))
}
