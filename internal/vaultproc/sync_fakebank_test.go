//go:build fakebank

package vaultproc

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/link"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

func TestMain(m *testing.M) {
	vault.LightArgon2ForTests()
	os.Exit(m.Run())
}

var testPassphrase = []byte("correct horse battery staple")

// pairedVault is a vault with a paired phone, closed.
type pairedVault struct {
	root  vaultfs.Root
	tp    vault.TestPhone
	phone *phonetest.Phone
}

func newPairedVault(t *testing.T) *pairedVault {
	t.Helper()
	d := t.TempDir()
	root := vaultfs.Root{Data: filepath.Join(d, "data"), Identity: filepath.Join(d, "identity")}
	ctx := context.Background()
	if _, err := vault.Setup(ctx, root, testPassphrase, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := vault.Open(ctx, root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := vault.PairForTests(ctx, s)
	conn := s.ConnectorID()
	if cerr := s.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		t.Fatal(err)
	}
	key, err := vault.LoadBridgeKey(root)
	if err != nil {
		t.Fatal(err)
	}
	phone, err := phonetest.New(key.Public().(ed25519.PublicKey), conn.String(), tp.RecipientID.String(), tp.SlotID.String(),
		tp.Credential, tp.Token, tp.SigningKey)
	if err != nil {
		t.Fatal(err)
	}
	return &pairedVault{root: root, tp: tp, phone: phone}
}

// notes records what the vault process tells front.
type notes struct {
	mu   sync.Mutex
	jobs []Result
	done chan struct{}
}

func (n *notes) Notify(kind string, body []byte) error {
	if kind != KindJob {
		return nil
	}
	_, r, err := DecodeJob(body)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.jobs = append(n.jobs, r)
	n.mu.Unlock()
	if r.State.Terminal() {
		n.done <- struct{}{}
	}
	return nil
}

type harness struct {
	v     *pairedVault
	life  *Life
	ch    *Challenges
	syncs *Syncs
	runs  atomic.Int32
	notes *notes
}

func newHarness(t *testing.T, v *pairedVault) *harness {
	t.Helper()
	h := &harness{v: v, life: NewLife(DefaultLimits(), nil), notes: &notes{done: make(chan struct{}, 8)}}
	h.ch = NewChallenges(v.root, h.life, nil)
	h.syncs = NewSyncs(v.root, h.life, h.ch, func(context.Context, Job) Result {
		h.runs.Add(1)
		return Result{State: api.NoChanges, Class: api.None}
	}, h.notes, nil)
	return h
}

func (h *harness) challenge(t *testing.T) []byte {
	t.Helper()
	b, err := h.ch.Challenge(h.v.tp.RecipientID)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *harness) body(t *testing.T, answer []byte, cred []byte) []byte {
	t.Helper()
	if cred == nil {
		cred = h.v.tp.Credential
	}
	b, err := h.v.phone.SyncBodyWith(answer, "1.0.0 (1)", cred, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (h *harness) approve(job wire.UUID, body []byte) link.Message {
	msg := append(append(job.Bytes(), h.v.tp.RecipientID.Bytes()...), body...)
	return h.syncs.Handle(link.Message{Kind: KindSyncApprove, Body: msg})
}

func (h *harness) send(kind string, job wire.UUID) link.Message {
	return h.syncs.Handle(link.Message{Kind: kind, Body: job.Bytes()})
}

func TestApproveThenGoRunsOnce(t *testing.T) {
	t.Parallel()
	h := newHarness(t, newPairedVault(t))
	first := h.challenge(t)
	// A cancelled Face ID and a second tap read the same challenge, and it still works.
	answer := h.challenge(t)
	if string(answer) != string(first) {
		t.Fatal("the second read gave another challenge")
	}
	body := h.body(t, answer, nil)
	job := wire.NewUUID()
	m := h.approve(job, body)
	if m.Kind != KindSyncApproved || len(m.Body) != 8 {
		t.Fatalf("approve: %q %q", m.Kind, m.Body)
	}
	if h.life.Running(KindSync) != 1 {
		t.Fatal("an approved sync holds no work")
	}
	// A "go" for a job the phone didn't approve runs nothing.
	if m := h.send(KindSyncGo, wire.NewUUID()); m.Kind != KindError {
		t.Fatalf("go for another job: %q", m.Kind)
	}
	if h.runs.Load() != 0 {
		t.Fatal("a job ran before its go")
	}
	if m := h.send(KindSyncGo, job); m.Kind != KindSyncGo {
		t.Fatalf("go: %q %q", m.Kind, m.Body)
	}
	<-h.notes.done
	// A second go runs nothing more: the approval was for one fetch.
	if m := h.send(KindSyncGo, job); m.Kind != KindError {
		t.Fatalf("second go: %q", m.Kind)
	}
	if h.runs.Load() != 1 {
		t.Fatalf("%d runs", h.runs.Load())
	}
	h.notes.mu.Lock()
	got := h.notes.jobs
	h.notes.mu.Unlock()
	if len(got) != 2 || got[0].State != api.Running || got[1].State != api.NoChanges {
		t.Fatalf("states %+v", got)
	}
	// The challenge was used up: the same request again is 410, and fetches nothing.
	if m := h.approve(wire.NewUUID(), body); m.Kind != KindChallengeExpired {
		t.Fatalf("the used challenge: %q", m.Kind)
	}
	if h.runs.Load() != 1 {
		t.Fatal("a second fetch")
	}
	// The job's work ended, and with it the process.
	select {
	case <-h.life.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the process outlived its job")
	}
}

// Five failures with the phone's signature end the challenge; four don't.
func TestFiveSignedFailuresEndTheChallenge(t *testing.T) {
	t.Parallel()
	v := newPairedVault(t)
	wrong := make([]byte, 32)
	_, _ = rand.Read(wrong)
	for _, failures := range []int{MaxSignedFailures - 1, MaxSignedFailures} {
		h := newHarness(t, v)
		answer := h.challenge(t)
		for i := range failures {
			if m := h.approve(wire.NewUUID(), h.body(t, answer, wrong)); m.Kind != KindUnauthorized {
				t.Fatalf("failure %d: %q", i+1, m.Kind)
			}
		}
		m := h.approve(wire.NewUUID(), h.body(t, answer, nil))
		switch {
		case failures < MaxSignedFailures && m.Kind != KindSyncApproved:
			t.Fatalf("after %d failures the right credential: %q", failures, m.Kind)
		case failures == MaxSignedFailures && m.Kind != KindChallengeExpired:
			t.Fatalf("after %d failures the right credential: %q", failures, m.Kind)
		}
	}
}

// A request whose cleartext differs from the challenge's, or names other ids, is 410, not 401, and
// counts nothing.
func TestMismatchIsExpired(t *testing.T) {
	t.Parallel()
	h := newHarness(t, newPairedVault(t))
	answer := h.challenge(t)
	other := newHarness(t, newPairedVault(t))
	if m := h.approve(wire.NewUUID(), other.body(t, other.challenge(t), nil)); m.Kind != KindChallengeExpired {
		t.Fatalf("another challenge's request: %q", m.Kind)
	}
	// Control: the phone's own request is approved.
	if m := h.approve(wire.NewUUID(), h.body(t, answer, nil)); m.Kind != KindSyncApproved {
		t.Fatalf("control: %q", m.Kind)
	}
}

func TestOneSyncAtATime(t *testing.T) {
	t.Parallel()
	h := newHarness(t, newPairedVault(t))
	job := wire.NewUUID()
	if m := h.approve(job, h.body(t, h.challenge(t), nil)); m.Kind != KindSyncApproved {
		t.Fatalf("first: %q", m.Kind)
	}
	if m := h.approve(wire.NewUUID(), h.body(t, h.challenge(t), nil)); m.Kind != KindBusy {
		t.Fatalf("second: %q", m.Kind)
	}
	// Dropped (front couldn't store the record), the approval and its work end.
	if m := h.send(KindSyncDrop, job); m.Kind != KindSyncDrop {
		t.Fatalf("drop: %q", m.Kind)
	}
	if h.send(KindSyncGo, job).Kind != KindError || h.runs.Load() != 0 {
		t.Fatal("a dropped job ran")
	}
	select {
	case <-h.life.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the dropped approval kept the process")
	}
}

// A challenge made before a real rotation answers 410 afterwards; a new one of the new epoch works.
// Not parallel: it sets the vault's rotation hook.
func TestChallengeBeforeRotationExpires(t *testing.T) {
	v := newPairedVault(t)
	h := newHarness(t, v)
	vault.BeforeRotate = h.life.BeforeRotate
	defer func() { vault.BeforeRotate = func(context.Context) {} }()
	before := h.body(t, h.challenge(t), nil)
	ctx := context.Background()
	s, err := vault.Open(ctx, v.root, vault.Passphrase(testPassphrase), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(ctx, vault.Change{}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if m := h.approve(wire.NewUUID(), before); m.Kind != KindChallengeExpired {
		t.Fatalf("a challenge from before the rotation: %q", m.Kind)
	}
	// The phone reads a new one, of epoch 2, and its device slot still opens the new root.
	after := h.challenge(t)
	c, err := v.phone.ReadChallenge(after, time.Now())
	if err != nil || c.Epoch != 2 {
		t.Fatalf("after: epoch %d, %v", c.Epoch, err)
	}
	if m := h.approve(wire.NewUUID(), h.body(t, after, nil)); m.Kind != KindSyncApproved {
		t.Fatalf("after the rotation: %q", m.Kind)
	}
}
