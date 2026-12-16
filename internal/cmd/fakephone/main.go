// Command fakephone is a Go fake phone for end-to-end tests. It uses internal/specvec's
// phone-side readers so Bridge's protocol code is checked against an independent implementation.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/envelope"
	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
)

type phoneState struct {
	BridgeKey     []byte              `json:"bridge_key"`
	BankKey       []byte              `json:"bank_key"`
	ConnectorID   string              `json:"connector_id"`
	RecipientID   string              `json:"recipient_id"`
	UnlockSlotID  string              `json:"unlock_slot_id"`
	Credential    []byte              `json:"credential"`
	Token         string              `json:"token"`
	SigningPriv   []byte              `json:"signing_priv"`
	RecipientPriv []byte              `json:"recipient_priv"`
	HighestEpoch  uint64              `json:"highest_epoch"`
	Outbox        specvec.PhoneOutbox `json:"outbox"`
}

type config struct {
	statePath  string
	bridgeURL  string
	host       string
	clientIP   string
	appVersion string
}

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("fakephone", flag.ContinueOnError)
	var cfg config
	fs.StringVar(&cfg.statePath, "state", "/state/phone.json", "path to persisted phone state")
	fs.StringVar(&cfg.bridgeURL, "bridge", "http://bridge:8787", "bridge base URL")
	fs.StringVar(&cfg.host, "host", "bridge.example.com", "Host header for phone API")
	fs.StringVar(&cfg.clientIP, "client-ip", "198.51.100.10", "X-Forwarded-For address")
	fs.StringVar(&cfg.appVersion, "app-version", "1.0.0", "app_version sent in sync and reject bodies")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, "usage: fakephone [flags] pair|sync|manifest|import|ack|download-stream|job|soak|strangers ...")
		return 2
	}
	var err error
	switch rest[0] {
	case "pair":
		err = cmdPair(cfg, rest[1:])
	case "sync":
		err = cmdSync(cfg, rest[1:])
	case "manifest":
		err = cmdManifest(cfg)
	case "import":
		err = cmdImport(cfg, rest[1:])
	case "ack":
		err = cmdAck(cfg, rest[1:])
	case "download-stream":
		err = cmdDownloadStream(cfg, rest[1:])
	case "job":
		err = cmdJob(cfg, rest[1:])
	case "soak":
		err = cmdSoak(cfg, rest[1:])
	case "strangers":
		err = cmdStrangers(cfg, rest[1:])
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n", rest[0])
		return 2
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "fakephone %s: %v\n", rest[0], err)
		return 1
	}
	return 0
}

func loadState(path string) (phoneState, error) {
	b, err := os.ReadFile(path) //nolint:gosec // user-provided state path flag
	if err != nil {
		return phoneState{}, err
	}
	var st phoneState
	if err := json.Unmarshal(b, &st); err != nil {
		return phoneState{}, err
	}
	return st, nil
}

func saveState(path string, st phoneState) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o600)
}

func (st *phoneState) sign(op, idempotencyKey string, body []byte) (string, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), st.SigningPriv)
	if err != nil {
		return "", err
	}
	msg := specvec.PhoneMessage(op, st.ConnectorID, st.RecipientID, idempotencyKey, body)
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, k, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return specvec.B64(sig), nil
}

// pollInterval spaces a sync job's status polls: one a second, as a phone would (the app polls every
// two seconds), well inside the 120 requests a minute a token is allowed (spec/api.md, section 6). A
// faster poll used the whole allowance during a long build on a slow host, and the requests after it
// were refused.
const pollInterval = time.Second

// backOff waits out a 429's Retry-After and reports whether it did, so a poll asks again.
func backOff(status int, header http.Header) bool {
	if status != http.StatusTooManyRequests {
		return false
	}
	seconds, err := strconv.Atoi(header.Get("Retry-After"))
	if err != nil || seconds < 1 {
		seconds = 1
	}
	time.Sleep(time.Duration(seconds) * time.Second)
	return true
}

func doReq(cfg config, method, path string, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(cfg.bridgeURL, "/")+path, r)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Host = cfg.host
	if cfg.clientIP != "" {
		req.Header.Set("X-Forwarded-For", cfg.clientIP)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, resp.Header, b, err
}

func cmdPair(cfg config, args []string) error {
	fs := flag.NewFlagSet("pair", flag.ContinueOnError)
	var qrText string
	fs.StringVar(&qrText, "qr", "", "QR text (reads stdin if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if qrText == "" {
		b, err := io.ReadAll(os.Stdin)
		if err != nil {
			return err
		}
		qrText = string(b)
	}
	qr, err := specvec.ParseQR([]byte(specvec.StripWhite(qrText)))
	if err != nil {
		return fmt.Errorf("parse QR: %w", err)
	}
	recipient, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	signing, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rb, err := recipient.PublicKey.Bytes()
	if err != nil {
		return err
	}
	sb, err := signing.PublicKey.Bytes()
	if err != nil {
		return err
	}
	ph := specvec.Phone{InstallationID: newUUID(), RecipientKey: specvec.B64(rb), SigningKey: specvec.B64(sb)}
	body := specvec.CompleteBody(specvec.ConfirmationMAC(qr, ph), ph)

	status, _, respBody, err := doReq(cfg, http.MethodPost, "/v1/pair/complete", body, map[string]string{
		"Content-Type": "application/json",
	})
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("POST /v1/pair/complete: status %d: %s", status, respBody)
	}
	bridgeKey, ok := specvec.UnB64(qr.BridgeKey, ed25519.PublicKeySize)
	if !ok {
		return specvec.ErrQRBadKey
	}
	rkPriv, err := recipient.Bytes()
	if err != nil {
		return err
	}
	skPriv, err := signing.Bytes()
	if err != nil {
		return err
	}
	ans, cred, err := specvec.OpenPairAnswer(bridgeKey, respBody, body, rkPriv)
	if err != nil {
		return fmt.Errorf("open pair answer: %w", err)
	}
	bankKey, ok := specvec.UnB64(ans.BankKey, ed25519.PublicKeySize)
	if !ok {
		return errors.New("invalid bank_key in pair answer")
	}
	st := phoneState{
		BridgeKey:     bridgeKey,
		BankKey:       bankKey,
		ConnectorID:   ans.ConnectorID,
		RecipientID:   ans.RecipientID,
		UnlockSlotID:  ans.UnlockSlotID,
		Credential:    cred,
		Token:         ans.Token,
		SigningPriv:   skPriv,
		RecipientPriv: rkPriv,
		HighestEpoch:  ans.Epoch,
	}
	if err := saveState(cfg.statePath, st); err != nil {
		return err
	}
	return writeJSON(map[string]any{
		"connector_id": st.ConnectorID,
		"recipient_id": st.RecipientID,
		"epoch":        st.HighestEpoch,
	})
}

func cmdSync(cfg config, args []string) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	var waitOnly bool
	fs.BoolVar(&waitOnly, "no-poll", false, "return 202 accepted body without polling")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}

	var jobID string
	for attempt := range 2 {
		status, _, chBody, err := doReq(cfg, http.MethodGet, "/v1/sync/challenge", nil, map[string]string{
			"Authorization": "Bearer " + st.Token,
		})
		if err != nil {
			return err
		}
		if status != http.StatusOK {
			return writeJSON(map[string]any{"http_status": status, "error": string(chBody)})
		}
		ch, err := specvec.CheckChallenge(specvec.PhoneState{
			BridgeKey:    st.BridgeKey,
			ConnectorID:  st.ConnectorID,
			RecipientID:  st.RecipientID,
			UnlockSlotID: st.UnlockSlotID,
			HighestEpoch: st.HighestEpoch,
		}, chBody, time.Now())
		if err != nil {
			return writeJSON(map[string]any{"challenge_error": err.Error()})
		}
		if ch.Epoch > st.HighestEpoch {
			st.HighestEpoch = ch.Epoch
			_ = saveState(cfg.statePath, st)
		}
		enc, ct := specvec.Seal(rand.Reader, ch.PublicKey, specvec.InfoUnsealReq, ch.UnsealAAD(), specvec.UnsealPlaintext(st.Credential))
		syncBody := specvec.SyncBody(cfg.appVersion, ch.RequestDoc(enc, ct))
		idem := newUUID()
		sig, err := st.sign("sync", idem, syncBody)
		if err != nil {
			return err
		}
		status, _, postBody, err := doReq(cfg, http.MethodPost, "/v1/sync", syncBody, map[string]string{
			"Authorization":   "Bearer " + st.Token,
			"Content-Type":    "application/json",
			"Idempotency-Key": idem,
			"X-LNB-Signature": sig,
		})
		if err != nil {
			return err
		}
		if status == http.StatusGone && attempt == 0 {
			continue
		}
		if status != http.StatusAccepted {
			return writeJSON(map[string]any{"http_status": status, "error": string(postBody)})
		}
		var accepted struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(postBody, &accepted); err != nil {
			return err
		}
		jobID = accepted.JobID
		if waitOnly {
			return writeJSON(map[string]any{"http_status": status, "job_id": jobID})
		}
		break
	}

	deadline := time.Now().Add(3 * time.Minute)
	for time.Now().Before(deadline) {
		status, header, pollBody, err := doReq(cfg, http.MethodGet, "/v1/sync/"+jobID, nil, map[string]string{
			"Authorization": "Bearer " + st.Token,
		})
		if err != nil {
			return err
		}
		if backOff(status, header) {
			continue
		}
		if status != http.StatusOK {
			return writeJSON(map[string]any{"http_status": status, "error": string(pollBody)})
		}
		var job map[string]any
		if err := json.Unmarshal(pollBody, &job); err != nil {
			return err
		}
		stateStr, _ := job["state"].(string)
		if stateStr != "queued" && stateStr != "running" {
			job["http_status"] = status
			return writeJSON(job)
		}
		time.Sleep(pollInterval)
	}
	return errors.New("timed out waiting for sync job")
}

func fetchManifest(cfg config, st phoneState) (specvec.ManifestResult, specvec.Manifest, []byte, int, error) {
	status, _, body, err := doReq(cfg, http.MethodGet, "/v1/outbox", nil, map[string]string{
		"Authorization": "Bearer " + st.Token,
	})
	if err != nil {
		return specvec.ManifestResult{}, specvec.Manifest{}, nil, 0, err
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return specvec.ManifestResult{}, specvec.Manifest{}, nil, status, nil
	}
	res := specvec.CheckManifest(st.BankKey, st.ConnectorID, st.RecipientID, st.Outbox, body, status == http.StatusNotFound)
	var m specvec.Manifest
	var inner []byte
	if status == http.StatusOK && res.Verdict == specvec.VerdictAccept {
		in, inBytes, err := specvec.OpenDocument(st.BankKey, body, specvec.KindManifest)
		if err == nil {
			m, _ = specvec.ParseManifest(in)
			inner = inBytes
		}
	}
	return res, m, inner, status, nil
}

func cmdManifest(cfg config) error {
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}
	res, m, _, status, err := fetchManifest(cfg, st)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return writeJSON(map[string]any{"http_status": status})
	}
	return writeJSON(map[string]any{
		"http_status": status,
		"verdict":     res.Verdict,
		"version":     m.Version,
		"delivery_id": m.DeliveryID,
		"batch_count": m.BatchCount,
		"import":      res.Import,
		"reack":       res.Reack,
		"rereject":    res.Rereject,
	})
}

type exportPayload struct {
	Accounts []struct {
		SourceAccountKey string `json:"source_account_key"`
		Name             string `json:"name"`
	} `json:"accounts"`
	Transactions []json.RawMessage `json:"transactions"`
}

func cmdImport(cfg config, args []string) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	var cutAt int64
	var rejectFirstAccount, rejectUnnamed bool
	fs.Int64Var(&cutAt, "cut-at", 0, "if > 0, cut each download after N bytes and resume with Range")
	fs.BoolVar(&rejectFirstAccount, "reject-first-account", false, "reject the batch naming its first account")
	fs.BoolVar(&rejectUnnamed, "reject-unnamed", false, "reject the batch naming no account and no row")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}
	res, m, inner, status, err := fetchManifest(cfg, st)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNotFound {
		return writeJSON(map[string]any{"http_status": status})
	}
	if res.Verdict != specvec.VerdictAccept {
		return writeJSON(map[string]any{"verdict": res.Verdict})
	}
	st.Outbox.HighestVersion = m.Version
	st.Outbox.HighestInner = inner
	if err := saveState(cfg.statePath, st); err != nil {
		return err
	}

	batchByNum := map[uint64]specvec.Batch{}
	for _, b := range m.Batches {
		batchByNum[b.Number] = b
	}

	var imported, rejected, totalAccounts, totalTx int
	for _, num := range res.Reack {
		b := batchByNum[num]
		if _, err := sendAck(cfg, &st, m.DeliveryID, b.ExportID, b.Number); err != nil {
			return err
		}
	}
	for _, num := range res.Import {
		b := batchByNum[num]
		raw, err := downloadBatch(cfg, st.Token, b, cutAt)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(raw)
		if !bytes.Equal(sum[:], b.SHA256) {
			return fmt.Errorf("batch %d sha256 mismatch", b.Number)
		}
		var connRaw [16]byte
		copy(connRaw[:], specvec.RawUUID(st.ConnectorID))
		opened, err := envelope.Open(raw, st.RecipientPriv, ed25519.PublicKey(st.BankKey), envelope.OpenOptions{
			ExpectedConnectorID: connRaw,
			Now:                 time.Now(),
		})
		if err != nil {
			return fmt.Errorf("open .lnx batch %d: %w", b.Number, err)
		}
		var payload exportPayload
		if err := json.Unmarshal(opened.Plaintext, &payload); err != nil {
			return fmt.Errorf("parse payload batch %d: %w", b.Number, err)
		}
		if (rejectFirstAccount && len(payload.Accounts) > 0) || rejectUnnamed {
			// A reject that names nothing pauses builds until Bridge's or the app's version changes.
			reason, namedAccounts := "decode.unknown", []string{}
			if !rejectUnnamed {
				reason, namedAccounts = "empty_account_name", []string{payload.Accounts[0].SourceAccountKey}
			}
			if _, err := sendReject(cfg, &st, m.DeliveryID, b.ExportID, b.Number, reason, namedAccounts, []string{}); err != nil {
				return err
			}
			st.Outbox.DeliveryID = m.DeliveryID
			st.Outbox.Rejected = b.Number
			if err := saveState(cfg.statePath, st); err != nil {
				return err
			}
			rejected++
			break
		}
		totalAccounts += len(payload.Accounts)
		totalTx += len(payload.Transactions)
		if _, err := sendAck(cfg, &st, m.DeliveryID, b.ExportID, b.Number); err != nil {
			return err
		}
		st.Outbox.DeliveryID = m.DeliveryID
		st.Outbox.Committed = b.Number
		st.Outbox.Rejected = 0
		if err := saveState(cfg.statePath, st); err != nil {
			return err
		}
		imported++
	}
	return writeJSON(map[string]any{
		"verdict":      res.Verdict,
		"delivery_id":  m.DeliveryID,
		"batch_count":  m.BatchCount,
		"imported":     imported,
		"rejected":     rejected,
		"accounts":     totalAccounts,
		"transactions": totalTx,
	})
}

func downloadBatch(cfg config, token string, b specvec.Batch, cutAt int64) ([]byte, error) {
	url := strings.TrimRight(cfg.bridgeURL, "/") + "/v1/outbox/" + b.ExportID
	if cutAt <= 0 || uint64(cutAt) >= b.Size {
		status, _, data, err := doReq(cfg, http.MethodGet, "/v1/outbox/"+b.ExportID, nil, map[string]string{
			"Authorization": "Bearer " + token,
		})
		if err != nil {
			return nil, err
		}
		if status != http.StatusOK {
			return nil, fmt.Errorf("GET batch %s: status %d", b.ExportID, status)
		}
		return data, nil
	}

	// Part 1: read cutAt bytes, then drop the connection.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Host = cfg.host
	req.Header.Set("X-Forwarded-For", cfg.clientIP)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("GET batch %s part 1: status %d", b.ExportID, resp.StatusCode)
	}
	etag := resp.Header.Get("ETag")
	part1 := make([]byte, cutAt)
	_, err = io.ReadFull(resp.Body, part1)
	_ = resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read part 1: %w", err)
	}

	// Part 2: resume with Range and If-Range.
	status, _, part2, err := doReq(cfg, http.MethodGet, "/v1/outbox/"+b.ExportID, nil, map[string]string{
		"Authorization": "Bearer " + token,
		"Range":         fmt.Sprintf("bytes=%d-", cutAt),
		"If-Range":      etag,
	})
	if err != nil {
		return nil, err
	}
	if status != http.StatusPartialContent {
		return nil, fmt.Errorf("GET batch %s resume: status %d, want 206", b.ExportID, status)
	}
	return append(part1, part2...), nil
}

func sendAck(cfg config, st *phoneState, deliveryID, exportID string, number uint64) (string, error) {
	body := specvec.AckBody(deliveryID, exportID, number)
	sig, err := st.sign("ack", "", body)
	if err != nil {
		return "", err
	}
	status, _, respBody, err := doReq(cfg, http.MethodPost, "/v1/outbox/"+exportID+"/ack", body, map[string]string{
		"Authorization":   "Bearer " + st.Token,
		"Content-Type":    "application/json",
		"X-LNB-Signature": sig,
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("POST ack: status %d: %s", status, respBody)
	}
	return string(respBody), nil
}

func sendReject(cfg config, st *phoneState, deliveryID, exportID string, number uint64, reason string, accounts, rows []string) (string, error) {
	body := specvec.RejectBody(cfg.appVersion, deliveryID, exportID, number, reason, accounts, rows)
	sig, err := st.sign("reject", "", body)
	if err != nil {
		return "", err
	}
	status, _, respBody, err := doReq(cfg, http.MethodPost, "/v1/outbox/"+exportID+"/reject", body, map[string]string{
		"Authorization":   "Bearer " + st.Token,
		"Content-Type":    "application/json",
		"X-LNB-Signature": sig,
	})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", fmt.Errorf("POST reject: status %d: %s", status, respBody)
	}
	return string(respBody), nil
}

func cmdAck(cfg config, args []string) error {
	fs := flag.NewFlagSet("ack", flag.ContinueOnError)
	var deliveryID, exportID string
	var number uint64
	fs.StringVar(&deliveryID, "delivery", "", "delivery UUID")
	fs.StringVar(&exportID, "export", "", "export UUID")
	fs.Uint64Var(&number, "number", 1, "batch number")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}
	if deliveryID == "" {
		deliveryID = newUUID()
	}
	if exportID == "" {
		exportID = newUUID()
	}
	resp, err := sendAck(cfg, &st, deliveryID, exportID, number)
	if err != nil {
		return err
	}
	fmt.Println(resp)
	return nil
}

// cmdDownloadStream reads a batch slowly so a test can revoke the phone mid-download and observe
// the connection cutting off before the full file arrives.
func cmdDownloadStream(cfg config, args []string) error {
	fs := flag.NewFlagSet("download-stream", flag.ContinueOnError)
	var exportID string
	var pauseAfter int
	var pauseFor time.Duration
	fs.StringVar(&exportID, "export", "", "export UUID (default: first waiting batch)")
	fs.IntVar(&pauseAfter, "pause-after", 4096, "bytes to read before pausing")
	fs.DurationVar(&pauseFor, "pause-for", 2*time.Second, "how long to pause after initial read")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}
	if exportID == "" {
		_, m, _, _, err := fetchManifest(cfg, st)
		if err != nil {
			return fmt.Errorf("fetch manifest: %w", err)
		}
		if len(m.Batches) == 0 {
			return errors.New("no waiting batch")
		}
		exportID = m.Batches[0].ExportID
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.bridgeURL, "/")+"/v1/outbox/"+exportID, nil)
	if err != nil {
		return err
	}
	req.Host = cfg.host
	req.Header.Set("X-Forwarded-For", cfg.clientIP)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return writeJSON(map[string]any{"http_status": resp.StatusCode})
	}
	buf := make([]byte, pauseAfter)
	n1, err1 := io.ReadFull(resp.Body, buf)
	// A test waits for this line before it acts, so its action falls inside the pause however
	// long the phone took to start.
	fmt.Fprintln(os.Stderr, "paused")
	time.Sleep(pauseFor)
	rest, err2 := io.ReadAll(resp.Body)
	return writeJSON(map[string]any{
		"http_status":    resp.StatusCode,
		"content_length": resp.ContentLength,
		"read_before":    n1,
		"read_after":     len(rest),
		"total_read":     n1 + len(rest),
		"truncated":      int64(n1+len(rest)) < resp.ContentLength || err1 != nil || err2 != nil,
	})
}

func cmdJob(cfg config, args []string) error {
	fs := flag.NewFlagSet("job", flag.ContinueOnError)
	var jobID string
	var wait bool
	fs.StringVar(&jobID, "id", "", "job UUID")
	fs.BoolVar(&wait, "wait", true, "poll until terminal state")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if jobID == "" {
		return errors.New("missing --id")
	}
	st, err := loadState(cfg.statePath)
	if err != nil {
		return err
	}
	deadline := time.Now().Add(time.Minute)
	for {
		status, header, pollBody, err := doReq(cfg, http.MethodGet, "/v1/sync/"+jobID, nil, map[string]string{
			"Authorization": "Bearer " + st.Token,
		})
		if err != nil {
			return err
		}
		if backOff(status, header) {
			continue
		}
		if status != http.StatusOK {
			return writeJSON(map[string]any{"http_status": status, "error": string(pollBody)})
		}
		var job map[string]any
		if err := json.Unmarshal(pollBody, &job); err != nil {
			return err
		}
		stateStr, _ := job["state"].(string)
		if !wait || (stateStr != "queued" && stateStr != "running") || time.Now().After(deadline) {
			job["http_status"] = status
			return writeJSON(job)
		}
		time.Sleep(pollInterval)
	}
}

func writeJSON(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = fmt.Println(string(b))
	return err
}

func newUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
