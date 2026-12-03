package front

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/durable"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/jobs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultproc"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// vaultStub answers admission as a vault process would be told to, and counts what reaches it.
type vaultStub struct {
	mu       sync.Mutex
	approve  string // the kind to answer
	approves int
	gos      int
	drops    int
}

func (v *vaultStub) Call(_ context.Context, m link.Message, _ bool) (link.Message, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	switch m.Kind {
	case vaultproc.KindSyncApprove:
		v.approves++
		if v.approve != vaultproc.KindSyncApproved {
			return link.Message{Kind: v.approve}, nil
		}
		return link.Message{Kind: v.approve, Body: binary.BigEndian.AppendUint64(nil, uint64(time.Now().Add(api.ProcessingLimit).Unix()))}, nil //nolint:gosec // now
	case vaultproc.KindSyncGo:
		v.gos++
		return link.Message{Kind: vaultproc.KindSyncGo}, nil
	case vaultproc.KindSyncDrop:
		v.drops++
		return link.Message{Kind: vaultproc.KindSyncDrop}, nil
	}
	return link.Message{Kind: vaultproc.KindError}, nil
}

func (v *vaultStub) counts() (int, int, int) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.approves, v.gos, v.drops
}

// syncBody is a sync body of the right form; only the vault process could tell it opens nothing.
func syncBody(t *testing.T, in *gatetest.Installation) []byte {
	t.Helper()
	g := in.Gate()
	rnd := func(n int) []byte {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		return b
	}
	c := specvec.Challenge{ConnectorID: g.ConnectorID.String(), RecipientID: g.Pairing.RecipientID.String(),
		UnlockSlotID: wire.NewUUID().String(), Epoch: g.Epoch, BootID: rnd(32), ChallengeID: rnd(32), Nonce: rnd(32),
		ExpiresAt: time.Now().Add(time.Minute)}
	return specvec.SyncBody("1.0.0 (1)", c.RequestDoc(rnd(65), rnd(109+16)))
}

type syncRig struct {
	in    *gatetest.Installation
	vault *vaultStub
	syncs *Syncs
	h     http.Handler
}

func newSyncRig(t *testing.T) *syncRig {
	t.Helper()
	in := gatetest.New(t)
	store, err := jobs.Open(in.Root.JobsDir(), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	v := &vaultStub{approve: vaultproc.KindSyncApproved}
	s := &Syncs{Vault: v, Jobs: store}
	routes := Routes()
	SetHandler(routes, http.MethodPost, "/v1/sync", s.Post())
	SetHandler(routes, http.MethodGet, "/v1/sync/{job_id}", s.Status())
	settings := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	return &syncRig{in: in, vault: v, syncs: s, h: PhoneHandler(settings, routes, nil, NewAuth(in.Root, nil))}
}

func (r *syncRig) post(key string, body []byte, signed bool) *httptest.ResponseRecorder {
	h := []string{"Content-Type", "application/json", "Idempotency-Key", key}
	if signed {
		h = append(h, "X-LNB-Signature", r.in.Sign(wire.OpSync, key, body, false))
	}
	return serve(r.h, phoneRequest("POST", "/v1/sync", r.in.Token(), body, h...))
}

func (r *syncRig) status(job string) *httptest.ResponseRecorder {
	return serve(r.h, phoneRequest("GET", "/v1/sync/"+job, r.in.Token(), nil))
}

func TestRetryReturnsTheSameJob(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	key, body := wire.NewUUID().String(), syncBody(t, r.in)
	first := r.post(key, body, true)
	if first.Code != 202 {
		t.Fatalf("first: %d %q", first.Code, first.Body.String())
	}
	// The answer was lost; the phone sends the same request again, after its job moved on.
	o, _ := wire.Parse(first.Body.Bytes(), 1024)
	id, _ := o.Str("job_id")
	job, _ := wire.ParseUUID(id)
	r.syncs.OnJob(link.Message{Kind: vaultproc.KindJob, Body: vaultproc.EncodeJob(job, vaultproc.Result{State: api.Running, Class: api.None})})
	again := r.post(key, body, true)
	if again.Code != 202 || again.Body.String() != first.Body.String() {
		t.Fatalf("retry: %d %q, first %q", again.Code, again.Body.String(), first.Body.String())
	}
	if a, g, _ := r.vault.counts(); a != 1 || g != 1 {
		t.Fatalf("the retry reached the vault process: %d approvals, %d gos", a, g)
	}
	// Control: the record is what answered. Without it, the retry goes to the vault process again.
	r2 := newSyncRig(t)
	if w := r2.post(key, body, true); w.Code != 202 {
		t.Fatal(w.Code)
	}
	for _, id := range r2.syncs.Jobs.IDs() {
		_ = r2.syncs.Jobs.Update(id, api.Failed, api.Internal, wire.UUID{}, time.Now())
	}
	r2.syncs.Jobs.Prune(time.Now().Add(2 * jobs.Keep))
	r2.post(key, body, true)
	if a, _, _ := r2.vault.counts(); a != 2 {
		t.Fatalf("without the record: %d approvals", a)
	}
}

func TestIdempotencyConflictAndBusy(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	key := wire.NewUUID().String()
	first := r.post(key, syncBody(t, r.in), true)
	if first.Code != 202 {
		t.Fatal(first.Code)
	}
	expectError(t, r.post(key, syncBody(t, r.in), true), api.IdempotencyConflict)
	expectError(t, r.post(wire.NewUUID().String(), syncBody(t, r.in), true), api.BridgeBusy)
	if a, _, _ := r.vault.counts(); a != 1 {
		t.Fatalf("%d approvals", a)
	}
	// Control: once the job is over, a new key is admitted.
	for _, id := range r.syncs.Jobs.IDs() {
		r.syncs.OnJob(link.Message{Kind: vaultproc.KindJob, Body: vaultproc.EncodeJob(id, vaultproc.Result{State: api.NoChanges, Class: api.None})})
	}
	if w := r.post(wire.NewUUID().String(), syncBody(t, r.in), true); w.Code != 202 {
		t.Fatalf("after the job: %d", w.Code)
	}
}

// A token without a signature never reaches the vault process, so it can't use up the challenge.
func TestUnsignedNeverReachesTheVault(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	body := syncBody(t, r.in)
	for range 10 {
		expectError(t, r.post(wire.NewUUID().String(), body, false), api.Unauthorized)
	}
	if a, _, _ := r.vault.counts(); a != 0 {
		t.Fatalf("%d unsigned requests reached the vault process", a)
	}
	// Control: signed, the same body does.
	r.vault.approve = vaultproc.KindUnauthorized
	expectError(t, r.post(wire.NewUUID().String(), body, true), api.Unauthorized)
	if a, _, _ := r.vault.counts(); a != 1 {
		t.Fatal("a signed request didn't reach the vault process")
	}
}

func TestAdmissionAnswers(t *testing.T) {
	t.Parallel()
	for kind, code := range map[string]api.Code{
		vaultproc.KindChallengeExpired: api.ChallengeExpired,
		vaultproc.KindUnauthorized:     api.Unauthorized,
		vaultproc.KindBusy:             api.BridgeBusy,
		vaultproc.KindError:            api.Unavailable,
	} {
		r := newSyncRig(t)
		r.vault.approve = kind
		expectError(t, r.post(wire.NewUUID().String(), syncBody(t, r.in), true), code)
		if len(r.syncs.Jobs.IDs()) != 0 {
			t.Fatalf("%s stored a record", kind)
		}
	}
	r := newSyncRig(t)
	body := syncBody(t, r.in)
	expectError(t, r.post("not-a-uuid", body, true), api.InvalidRequest)
	expectError(t, r.post(wire.NewUUID().String(), []byte(`{"app_version":"1","request":"x"}`), true), api.InvalidRequest)
	if a, _, _ := r.vault.counts(); a != 0 {
		t.Fatal("a malformed request reached the vault process")
	}
}

// Without room for the record: 507, the approval dropped, nothing run. Not parallel: it sets the
// durable hooks.
func TestNoRoomForTheRecord(t *testing.T) {
	r := newSyncRig(t)
	restore := durable.SetHooks(durable.Hooks{Point: func(string) error { return syscall.ENOSPC }})
	w := r.post(wire.NewUUID().String(), syncBody(t, r.in), true)
	restore()
	expectError(t, w, api.InsufficientStorage)
	if a, g, d := r.vault.counts(); a != 1 || g != 0 || d != 1 {
		t.Fatalf("%d approvals, %d gos, %d drops", a, g, d)
	}
}

func TestStatusRoute(t *testing.T) {
	t.Parallel()
	r := newSyncRig(t)
	w := r.post(wire.NewUUID().String(), syncBody(t, r.in), true)
	o, _ := wire.Parse(w.Body.Bytes(), 1024)
	id, _ := o.Str("job_id")
	got := r.status(id)
	st, err := api.ParseStatus(got.Body.Bytes())
	if got.Code != 200 || err != nil || st.State != api.Queued || !st.TerminalAt.IsZero() {
		t.Fatalf("queued: %d %q %v", got.Code, got.Body.String(), err)
	}
	// The vault process ends; the job is interrupted, and still answered from the record.
	r.syncs.VaultEnded()
	st, err = api.ParseStatus(r.status(id).Body.Bytes())
	if err != nil || st.State != api.Failed || st.Class != api.Interrupted || st.TerminalAt.IsZero() {
		t.Fatalf("interrupted: %+v %v", st, err)
	}
	expectError(t, r.status(wire.NewUUID().String()), api.JobNotFound)
	expectError(t, r.status("nonsense"), api.JobNotFound)
	// Another pairing's job is not found.
	other := newSyncRig(t)
	expectError(t, other.status(id), api.JobNotFound)
}
