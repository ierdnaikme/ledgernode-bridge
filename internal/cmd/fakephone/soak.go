package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/specvec"
)

var soakCSRFRE = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

func cmdSoak(cfg config, args []string) error {
	fs := flag.NewFlagSet("soak", flag.ContinueOnError)
	var adminAddr, adminHost, passphrase string
	var duration, syncInterval, adminInterval time.Duration
	var workers int
	fs.StringVar(&adminAddr, "admin", "bridge:8788", "admin host:port")
	fs.StringVar(&adminHost, "admin-host", "bridge-admin.example.com", "Host header for admin port")
	fs.StringVar(&passphrase, "passphrase", "", "vault passphrase for periodic admin sign-ins")
	fs.DurationVar(&duration, "duration", 30*time.Minute, "total soak duration")
	fs.DurationVar(&syncInterval, "sync-interval", time.Minute, "interval between phone syncs")
	fs.DurationVar(&adminInterval, "admin-interval", 5*time.Minute, "interval between admin sign-ins")
	fs.IntVar(&workers, "workers", 4, "concurrent stranger workers per port")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if passphrase == "" {
		return errors.New("missing --passphrase")
	}

	ctx, cancel := context.WithTimeout(context.Background(), duration)
	defer cancel()

	var (
		stranger8787  atomic.Int64
		stranger8788  atomic.Int64
		phoneSyncs    atomic.Int64
		phoneFailures atomic.Int64
		adminSignIns  atomic.Int64
		adminFailures atomic.Int64
	)

	var wg sync.WaitGroup

	// Strangers hitting 8787 from rotating IPs at and above the 30/min per-IP limit.
	for w := range workers {
		wg.Go(func() {
			client := &http.Client{Timeout: 10 * time.Second}
			i := 0
			for ctx.Err() == nil {
				ip := fmt.Sprintf("203.0.113.%d", 1+(w*50+i)%200)
				i++
				req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(cfg.bridgeURL, "/")+"/v1/outbox", nil)
				if err != nil {
					continue
				}
				req.Host = cfg.host
				req.Header.Set("X-Forwarded-For", ip)
				req.Header.Set("Authorization", "Bearer invalid-stranger-token-000000000000000000000")
				resp, err := client.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					_ = resp.Body.Close()
					stranger8787.Add(1)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(150 * time.Millisecond):
				}
			}
		})
	}

	// Strangers hitting 8788 (GET /ui/login and bad POST /ui/login) from rotating IPs.
	for w := range workers {
		wg.Go(func() {
			i := 0
			for ctx.Err() == nil {
				ip := fmt.Sprintf("198.51.100.%d", 50+(w*40+i)%180)
				i++
				status, _, _, err := rawAdminReq(ctx, adminAddr, "GET", "/ui/login", adminHost, "", ip, nil, nil)
				if err == nil && status > 0 {
					stranger8788.Add(1)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(500 * time.Millisecond):
				}
			}
		})
	}

	// Periodic phone syncs.
	wg.Go(func() {
		ticker := time.NewTicker(syncInterval)
		defer ticker.Stop()
		runOne := func() {
			if err := soakPhoneSync(cfg); err != nil {
				phoneFailures.Add(1)
				_, _ = fmt.Fprintf(flag.CommandLine.Output(), "soak phone sync failed: %v\n", err)
			} else {
				phoneSyncs.Add(1)
			}
		}
		runOne()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOne()
			}
		}
	})

	// Periodic admin sign-in and sign-out from the owner's address.
	wg.Go(func() {
		ticker := time.NewTicker(adminInterval)
		defer ticker.Stop()
		runOne := func() {
			if err := soakAdminSignIn(ctx, adminAddr, adminHost, "198.51.100.2", passphrase); err != nil {
				if ctx.Err() != nil {
					return
				}
				adminFailures.Add(1)
				_, _ = fmt.Fprintf(flag.CommandLine.Output(), "soak admin sign-in failed: %v\n", err)
			} else {
				adminSignIns.Add(1)
			}
		}
		runOne()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				runOne()
			}
		}
	})

	wg.Wait()

	summary := map[string]any{
		"duration":       duration.String(),
		"stranger_8787":  stranger8787.Load(),
		"stranger_8788":  stranger8788.Load(),
		"phone_syncs":    phoneSyncs.Load(),
		"phone_failures": phoneFailures.Load(),
		"admin_logins":   adminSignIns.Load(),
		"admin_failures": adminFailures.Load(),
	}
	_ = writeJSON(summary)
	if phoneFailures.Load() > 0 || adminFailures.Load() > 0 || phoneSyncs.Load() == 0 || adminSignIns.Load() == 0 {
		return fmt.Errorf("soak failed: phone_syncs=%d phone_failures=%d admin_logins=%d admin_failures=%d",
			phoneSyncs.Load(), phoneFailures.Load(), adminSignIns.Load(), adminFailures.Load())
	}
	return nil
}

func soakPhoneSync(cfg config) error {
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
			return fmt.Errorf("challenge status %d", status)
		}
		ch, err := specvec.CheckChallenge(specvec.PhoneState{
			BridgeKey:    st.BridgeKey,
			ConnectorID:  st.ConnectorID,
			RecipientID:  st.RecipientID,
			UnlockSlotID: st.UnlockSlotID,
			HighestEpoch: st.HighestEpoch,
		}, chBody, time.Now())
		if err != nil {
			return err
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
			return fmt.Errorf("POST /v1/sync status %d: %s", status, postBody)
		}
		var accepted struct {
			JobID string `json:"job_id"`
		}
		if err := json.Unmarshal(postBody, &accepted); err != nil {
			return err
		}
		jobID = accepted.JobID
		break
	}
	deadline := time.Now().Add(2 * time.Minute)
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
			return fmt.Errorf("poll status %d", status)
		}
		var job struct {
			State string `json:"state"`
			Class string `json:"failure_class"`
		}
		if err := json.Unmarshal(pollBody, &job); err != nil {
			return err
		}
		if job.State == "no_changes" || job.State == "delivery_ready" || (job.State == "failed" && job.Class == "bridge_rate_limited") {
			return nil
		}
		if job.State == "failed" {
			return fmt.Errorf("sync failed: %s", job.Class)
		}
		time.Sleep(pollInterval)
	}
	return errors.New("sync timed out")
}

func soakAdminSignIn(ctx context.Context, addr, host, clientIP, pass string) error {
	origin := "https://" + host
	deadline := time.Now().Add(75 * time.Second)
	for {
		status, hdr, cookies, body, err := rawAdminReqFull(ctx, addr, "GET", "/ui/login", host, "", clientIP, nil, nil)
		if err != nil {
			return err
		}
		if status == http.StatusTooManyRequests && time.Now().Before(deadline) {
			wait := 2 * time.Second
			if s, err := strconv.Atoi(hdr.Get("Retry-After")); err == nil && s > 0 {
				wait = time.Duration(s) * time.Second
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
				continue
			}
		}
		if status != http.StatusOK {
			return fmt.Errorf("GET /ui/login: status %d", status)
		}
		var formCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == "__Host-lnbridge_form_csrf" {
				formCookie = c
			}
		}
		if formCookie == nil {
			return errors.New("missing form CSRF cookie")
		}
		m := soakCSRFRE.FindStringSubmatch(body)
		if m == nil {
			return errors.New("missing form CSRF input")
		}
		status, hdr, cookies, _, err = rawAdminReqFull(ctx, addr, "POST", "/ui/login", host, origin, clientIP,
			[]*http.Cookie{formCookie}, url.Values{"csrf_token": {m[1]}, "passphrase": {pass}})
		if err != nil {
			return err
		}
		if (status == http.StatusForbidden || status == http.StatusServiceUnavailable || status == http.StatusTooManyRequests) && time.Now().Before(deadline) {
			// A concurrent phone sync may have retired the vault process between GET and POST,
			// rotating the process-ephemeral form CSRF key; reload the login form and try again.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(500 * time.Millisecond):
				continue
			}
		}
		if status != http.StatusSeeOther || hdr.Get("Location") != "/ui/" {
			return fmt.Errorf("POST /ui/login: status %d loc=%q", status, hdr.Get("Location"))
		}
		var sessCookie *http.Cookie
		for _, c := range cookies {
			if c.Name == "__Host-lnbridge_session" {
				sessCookie = c
			}
		}
		if sessCookie == nil {
			return errors.New("missing session cookie")
		}
		status, _, _, body, err = rawAdminReqFull(ctx, addr, "GET", "/ui/", host, "", clientIP, []*http.Cookie{sessCookie}, nil)
		if err != nil {
			return err
		}
		if status != http.StatusOK || !strings.Contains(body, `action="/ui/logout"`) {
			return fmt.Errorf("GET /ui/: status %d", status)
		}
		m = soakCSRFRE.FindStringSubmatch(body)
		if m == nil {
			return errors.New("missing logout CSRF input")
		}
		status, _, _, _, err = rawAdminReqFull(ctx, addr, "POST", "/ui/logout", host, origin, clientIP,
			[]*http.Cookie{sessCookie}, url.Values{"csrf_token": {m[1]}})
		if err != nil {
			return err
		}
		if status != http.StatusSeeOther {
			return fmt.Errorf("POST /ui/logout: status %d", status)
		}
		return nil
	}
}

func rawAdminReq(ctx context.Context, addr, method, path, host, origin, clientIP string, cookies []*http.Cookie, form url.Values) (int, http.Header, string, error) {
	status, hdr, _, body, err := rawAdminReqFull(ctx, addr, method, path, host, origin, clientIP, cookies, form)
	return status, hdr, body, err
}

func rawAdminReqFull(ctx context.Context, addr, method, path, host, origin, clientIP string, cookies []*http.Cookie, form url.Values) (int, http.Header, []*http.Cookie, string, error) {
	conn, err := new(net.Dialer).DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, nil, nil, "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	var body string
	if form != nil {
		body = form.Encode()
	}
	var req strings.Builder
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, path)
	fmt.Fprintf(&req, "Host: %s\r\n", host)
	req.WriteString("Connection: close\r\n")
	if clientIP != "" {
		fmt.Fprintf(&req, "X-Forwarded-For: %s\r\n", clientIP)
	}
	if origin != "" {
		fmt.Fprintf(&req, "Origin: %s\r\n", origin)
	}
	if len(cookies) > 0 {
		parts := make([]string, len(cookies))
		for i, c := range cookies {
			parts[i] = c.Name + "=" + c.Value
		}
		fmt.Fprintf(&req, "Cookie: %s\r\n", strings.Join(parts, "; "))
	}
	if form != nil {
		req.WriteString("Content-Type: application/x-www-form-urlencoded\r\n")
		fmt.Fprintf(&req, "Content-Length: %d\r\n", len(body))
	}
	req.WriteString("\r\n")
	req.WriteString(body)

	if _, err := io.WriteString(conn, req.String()); err != nil {
		return 0, nil, nil, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return 0, nil, nil, "", err
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return 0, nil, nil, "", err
	}
	return resp.StatusCode, resp.Header, resp.Cookies(), string(b), nil
}
