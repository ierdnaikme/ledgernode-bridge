package front

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"log"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
)

// The bank callbacks (spec/api.md, section 7) take the browser back from the bank. Front answers at
// once with one constant page and passes the state and code to the vault process, which holds the
// provider's keys and finishes in the background. The page is the same whatever the state, so a
// stranger learns nothing from it, and a person who taps again gets the same page. The state and the
// code stay in memory: no log, no page, no file.

// callbackStyle is the page's own style sheet. 8787 serves no other route, so the page carries it,
// and its CSP allows exactly this text.
const callbackStyle = `body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;` +
	`background:#f4f4f5;color:#18181b;font:16px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}` +
	`main{max-width:28rem;margin:1.5rem;padding:2rem;background:#fff;border:1px solid #e4e4e7;border-radius:14px}` +
	`h1{margin:0 0 .75rem;font-size:1.25rem}p{margin:.5rem 0}` +
	`@media(prefers-color-scheme:dark){body{background:#09090b;color:#fafafa}main{background:#18181b;border-color:#27272a}}`

var callbackCSP = func() string {
	sum := sha256.Sum256([]byte(callbackStyle))
	return "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
		"'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
}()

// CallbackPage is the constant page. It links to no admin port.
var CallbackPage = []byte(`<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Bridge</title><style>` +
	callbackStyle + `</style></head>
<body><main>
<h1>Bridge has the bank's answer</h1>
<p>You can close this page. Go back to Bridge's admin page to see whether the bank is connected.</p>
<p>If it isn't, connect it again from there, and confirm the login in this browser rather than in the bank's app.</p>
</main></body>
</html>
`)

// forwardTimeout bounds one callback's trip to the vault process, after the browser has its page.
const forwardTimeout = 30 * time.Second

// MaxForwarding is how many callbacks front passes on at once. The page is public: past this, a
// callback still gets its page but is dropped, and the owner connects the bank again.
const MaxForwarding = 16

// Callbacks is front's side of the bank callbacks.
type Callbacks struct {
	Vault Caller
	Log   *log.Logger
	// Plant logs each callback's state: a test-only switch (fakebank builds) that shows the log audit
	// can find what it looks for. The release build never sets it.
	Plant bool

	wg         sync.WaitGroup
	mu         sync.Mutex
	forwarding int
}

// Handler serves one provider's callback: Enable Banking's carries the state and the code in its
// query; GoCardless's carries the state in its path, and the query it adds is never read.
func (c *Callbacks) Handler(provider string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cb := link.Callback{Provider: provider}
		if provider == link.CallbackGoCardless {
			cb.State = r.PathValue("state")
		} else {
			q := r.URL.Query()
			cb.State, cb.Code = q.Get("state"), q.Get("code")
		}
		writeCallbackPage(w)
		if c.Plant && c.Log != nil {
			c.Log.Printf("planted for the log audit: %s", cb.State)
		}
		body, err := cb.Encode()
		if err != nil {
			return // no state, or values no authorization of Bridge's carries
		}
		if !c.take() {
			if c.Log != nil {
				c.Log.Printf("bank callback: %d are being passed on already; this one is dropped", MaxForwarding)
			}
			return
		}
		c.wg.Go(func() {
			defer c.give()
			c.forward(body)
		})
	})
}

// take claims one of the MaxForwarding places, if one is free.
func (c *Callbacks) take() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.forwarding >= MaxForwarding {
		return false
	}
	c.forwarding++
	return true
}

func (c *Callbacks) give() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forwarding--
}

// forward passes the callback on without starting a vault process: a state is good only while the
// admin session that made it is open, in a running process.
func (c *Callbacks) forward(body []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), forwardTimeout)
	defer cancel()
	_, err := c.Vault.Call(ctx, link.Message{Kind: link.KindBankCallback, Body: body}, false)
	if err != nil && !errors.Is(err, vaultproc.ErrNotRunning) && c.Log != nil {
		c.Log.Printf("bank callback: the vault process didn't take it: %v", err)
	}
}

// Wait waits for the callbacks being passed on.
func (c *Callbacks) Wait() { c.wg.Wait() }

func writeCallbackPage(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", callbackCSP)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(CallbackPage)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(CallbackPage)
	_ = http.NewResponseController(w).Flush()
}
