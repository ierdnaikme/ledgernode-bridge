package front

import (
	"context"
	"log"
	"net/http"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// Caller passes a request to the vault process (vaultproc.Supervisor).
type Caller interface {
	Call(ctx context.Context, m link.Message, start bool) (link.Message, error)
}

// ChallengeHandler is GET /v1/sync/challenge (spec/unlock.md, section 6). Front asks the vault
// process, starting a waiting one when none runs; the vault process makes the challenge from the gate
// it reads itself, and answers the same bytes for as long as the challenge lives. Holding it keeps no
// process alive.
func ChallengeHandler(v Caller, logger *log.Logger) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		phone := PhoneOf(r)
		m, err := v.Call(r.Context(), link.Message{Kind: vaultproc.KindChallenge, Body: phone.RecipientID.Bytes()}, true)
		if err != nil {
			if logger != nil {
				logger.Printf("challenge: %v", err)
			}
			WriteError(w, api.Unavailable)
			return
		}
		switch m.Kind {
		case vaultproc.KindChallenge:
			writeJSON(w, http.StatusOK, m.Body)
		case vaultproc.KindUnauthorized:
			// The pairing changed between front's read of the gate and the vault process's.
			WriteError(w, api.Unauthorized)
		default:
			if logger != nil {
				logger.Printf("challenge: the vault process answered %q: %s", m.Kind, m.Body)
			}
			WriteError(w, api.Unavailable)
		}
	})
}
