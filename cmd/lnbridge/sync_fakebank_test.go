//go:build fakebank

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/fakebank"
	"github.com/ierdnaikme/ledgernode-bridge/internal/phonetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

var lightArgon2 sync.Once

// pairedInstallation sets up a vault, pairs a phone and connects a fake bank, all closed.
func pairedInstallation(t *testing.T) (vaultfs.Root, *phonetest.Phone) {
	t.Helper()
	lightArgon2.Do(vault.LightArgon2ForTests)
	d := t.TempDir()
	root := vaultfs.Root{Data: filepath.Join(d, "data"), Identity: filepath.Join(d, "identity")}
	ctx := context.Background()
	pass := []byte("correct horse battery staple")
	if _, err := vault.Setup(ctx, root, pass, time.Now()); err != nil {
		t.Fatal(err)
	}
	s, err := vault.Open(ctx, root, vault.Passphrase(pass), time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tp, err := vault.PairForTests(ctx, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fakebank.Install(ctx, s.DB().DB, fakebank.Small, fakebank.EnableBanking, time.Now()); err != nil {
		t.Fatal(err)
	}
	conn := s.ConnectorID()
	if err := s.Close(); err != nil {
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
	return root, phone
}

type phoneClient struct {
	t     *testing.T
	addr  string
	phone *phonetest.Phone
}

func (c *phoneClient) do(method, path string, body []byte, headers ...string) (int, []byte) {
	c.t.Helper()
	req, err := http.NewRequestWithContext(c.t.Context(), method, "http://"+c.addr+path, bytes.NewReader(body))
	if err != nil {
		c.t.Fatal(err)
	}
	req.Host = "bridge.example.com"
	req.Header.Set("X-Forwarded-For", "192.0.2.9")
	req.Header.Set("Authorization", "Bearer "+c.phone.Token)
	for i := 0; i+1 < len(headers); i += 2 {
		req.Header.Set(headers[i], headers[i+1])
	}
	if body == nil {
		req.Body = nil
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// syncRequest reads a challenge and makes a signed sync request for it.
func (c *phoneClient) syncRequest() (key string, body []byte) {
	c.t.Helper()
	status, answer := c.do("GET", "/v1/sync/challenge", nil)
	if status != 200 {
		c.t.Fatalf("challenge: %d %q", status, answer)
	}
	body, err := c.phone.SyncBody(answer, "1.0.0 (1)", time.Now())
	if err != nil {
		c.t.Fatal(err)
	}
	return wire.NewUUID().String(), body
}

func (c *phoneClient) post(key string, body []byte) (int, []byte) {
	c.t.Helper()
	return c.do("POST", "/v1/sync", body, "Content-Type", "application/json", "Idempotency-Key", key,
		"X-LNB-Signature", c.phone.Sign(wire.OpSync, key, body))
}

func jobOf(t *testing.T, accepted []byte) string {
	t.Helper()
	o, err := wire.Parse(accepted, 1024)
	if err != nil {
		t.Fatalf("accepted %q: %v", accepted, err)
	}
	id, _ := o.Str("job_id")
	return id
}

// wait polls the job's status until it matches.
func (c *phoneClient) wait(job string, done func(api.Status) bool) api.Status {
	c.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		status, b := c.do("GET", "/v1/sync/"+job, nil)
		if status != 200 {
			c.t.Fatalf("status: %d %q", status, b)
		}
		st, err := api.ParseStatus(b)
		if err != nil {
			c.t.Fatalf("status body %q: %v", b, err)
		}
		if done(st) {
			return st
		}
		if time.Now().After(deadline) {
			c.t.Fatalf("job %s stayed %s", job, st.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func terminal(st api.Status) bool { return st.State.Terminal() }

func TestServeSyncEndToEnd(t *testing.T) {
	t.Parallel()
	root, phone := pairedInstallation(t)
	_, log := startServe(t, "LNB_TEST_DATA="+root.Data, "LNB_TEST_IDENTITY="+root.Identity, "LNB_TEST_SCENARIO=small")
	c := &phoneClient{t: t, addr: portAddr(t, log, "8787"), phone: phone}

	key, body := c.syncRequest()
	status, accepted := c.post(key, body)
	if status != 202 {
		t.Fatalf("sync: %d %q", status, accepted)
	}
	job := jobOf(t, accepted)
	st := c.wait(job, terminal)
	if st.State != api.DeliveryReady || st.Class != api.None || st.DeliveryID.IsZero() {
		t.Fatalf("job: %+v", st)
	}
	// The phone reads the manifest and downloads what it lists, unchanged.
	status, signed := c.do("GET", "/v1/outbox", nil)
	if status != 200 {
		t.Fatalf("manifest: %d %q", status, signed)
	}
	m, err := outbox.InnerOfOwnManifest(signed)
	if err != nil || m.DeliveryID != st.DeliveryID || len(m.Batches) == 0 {
		t.Fatalf("manifest: %+v, %v", m, err)
	}
	for _, b := range m.Batches {
		status, file := c.do("GET", "/v1/outbox/"+b.ExportID.String(), nil)
		if sum := sha256.Sum256(file); status != 200 || uint64(len(file)) != b.Size || !bytes.Equal(sum[:], b.SHA256) {
			t.Fatalf("batch %d: %d, %d bytes", b.Number, status, len(file))
		}
	}
	// The answer was lost: the same request again gets the first answer, byte for byte, and fetches
	// nothing more.
	if status, again := c.post(key, body); status != 202 || string(again) != string(accepted) {
		t.Fatalf("retry: %d %q", status, again)
	}
	if st2 := c.wait(job, terminal); st2 != st {
		t.Fatalf("the job changed: %+v", st2)
	}
	// A new sync finds the delivery still waiting for the phone: one delivery, one fetch.
	key2, body2 := c.syncRequest()
	status, accepted2 := c.post(key2, body2)
	if status != 202 {
		t.Fatalf("second sync: %d %q", status, accepted2)
	}
	if st := c.wait(jobOf(t, accepted2), terminal); st.State != api.Failed || st.Class != api.DeliveryOpen {
		t.Fatalf("second job: %+v", st)
	}
	// The phone acknowledges each batch it imported; front stores them. The batch before the next
	// must be acknowledged first.
	if len(m.Batches) > 1 {
		last := m.Batches[len(m.Batches)-1]
		body := outbox.AckBody(m.DeliveryID, last.ExportID, last.Number)
		status, b := c.do("POST", "/v1/outbox/"+last.ExportID.String()+"/ack", body, "Content-Type", "application/json",
			"X-LNB-Signature", c.phone.Sign(wire.OpAck, "", body))
		if status != 409 {
			t.Fatalf("the last batch first: %d %q", status, b)
		}
	}
	for _, b := range m.Batches {
		body := outbox.AckBody(m.DeliveryID, b.ExportID, b.Number)
		status, answer := c.do("POST", "/v1/outbox/"+b.ExportID.String()+"/ack", body, "Content-Type", "application/json",
			"X-LNB-Signature", c.phone.Sign(wire.OpAck, "", body))
		if status != 200 || string(answer) != `{"result":"stored"}` {
			t.Fatalf("ack %d: %d %q", b.Number, status, answer)
		}
	}
	// The next sync's open applies them: nothing waits, and the bank has nothing new.
	key3, body3 := c.syncRequest()
	status, accepted3 := c.post(key3, body3)
	if status != 202 {
		t.Fatalf("third sync: %d %q", status, accepted3)
	}
	if st := c.wait(jobOf(t, accepted3), terminal); st.State != api.NoChanges {
		t.Fatalf("after the acknowledgements: %+v", st)
	}
	status, signed = c.do("GET", "/v1/outbox", nil)
	if m2, err := outbox.InnerOfOwnManifest(signed); status != 200 || err != nil || !m2.DeliveryID.IsZero() || m2.Version <= m.Version {
		t.Fatalf("the manifest after: %d %+v %v", status, m2, err)
	}
	// An acknowledgement sent again now is settled.
	b := m.Batches[0]
	again := outbox.AckBody(m.DeliveryID, b.ExportID, b.Number)
	if status, answer := c.do("POST", "/v1/outbox/"+b.ExportID.String()+"/ack", again, "Content-Type", "application/json",
		"X-LNB-Signature", c.phone.Sign(wire.OpAck, "", again)); status != 200 || string(answer) != `{"result":"settled"}` {
		t.Fatalf("an applied ack again: %d %q", status, answer)
	}
	// The vault process exits after each job.
	log.waitFor(t, "the vault process ended", 3)
}

// The vault process killed during a fetch: the job is interrupted, and the next sync works.
func TestServeSyncVaultKilled(t *testing.T) {
	t.Parallel()
	root, phone := pairedInstallation(t)
	slow := filepath.Join(t.TempDir(), "slow")
	if err := os.WriteFile(slow, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	_, log := startServe(t, "LNB_TEST_DATA="+root.Data, "LNB_TEST_IDENTITY="+root.Identity, "LNB_TEST_SLOW_FILE="+slow)
	c := &phoneClient{t: t, addr: portAddr(t, log, "8787"), phone: phone}

	status, accepted := c.post(c.syncRequest())
	if status != 202 {
		t.Fatalf("sync: %d %q", status, accepted)
	}
	job := jobOf(t, accepted)
	c.wait(job, func(st api.Status) bool { return st.State == api.Running })
	pids := regexp.MustCompile(`started a vault process, pid (\d+)`).FindAllStringSubmatch(log.String(), -1)
	if len(pids) == 0 {
		t.Fatalf("no pid in %q", log.String())
	}
	pid, _ := strconv.Atoi(pids[len(pids)-1][1])
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	if st := c.wait(job, terminal); st.State != api.Failed || st.Class != api.Interrupted {
		t.Fatalf("killed: %+v", st)
	}
	_ = os.Remove(slow)
	status, accepted = c.post(c.syncRequest())
	if status != 202 {
		t.Fatalf("next sync: %d %q", status, accepted)
	}
	if st := c.wait(jobOf(t, accepted), terminal); st.State != api.DeliveryReady {
		t.Fatalf("the next sync: %+v", st)
	}
}
