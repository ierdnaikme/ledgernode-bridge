package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/statusreport"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// statusMain is `lnbridge status`: runs in the client process without a key and never starts a
// vault process (spec/operations.md, sections 4 and 6).
func statusMain(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lnbridge status")
		return 2
	}
	r, err := statusreport.Read(dataRoot(), controlDir())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	if !r.SetUp {
		_, _ = fmt.Fprintln(stdout, "Vault: not set up")
	} else {
		if r.Keeping {
			_, _ = fmt.Fprintf(stdout, "Vault: set up (epoch %d, keeping previous generation)\n", r.Epoch)
		} else {
			_, _ = fmt.Fprintf(stdout, "Vault: set up (epoch %d)\n", r.Epoch)
		}
		switch {
		case r.Phone == statusreport.NotPaired:
			_, _ = fmt.Fprintln(stdout, "Phone: not paired")
		case r.MarkersMissing:
			_, _ = fmt.Fprintf(stdout, "Phone: shut out (%s; markers directory missing)\n", r.Recipient)
		case r.Phone == statusreport.ShutOut:
			_, _ = fmt.Fprintf(stdout, "Phone: shut out (%s)\n", r.Recipient)
		default:
			_, _ = fmt.Fprintf(stdout, "Phone: paired (%s)\n", r.Recipient)
		}
		_, _ = fmt.Fprintf(stdout, "Rotation owed: %s\n", yesNo(r.RotationOwed))
		_, _ = fmt.Fprintf(stdout, "Builds paused: %s\n", yesNo(r.BuildsPaused))
		_, _ = fmt.Fprintf(stdout, "Rows left out: %s\n", yesNo(r.RowsLeftOut))
	}
	if s, err := front.SettingsFrom(os.Getenv); err == nil {
		if s.AccessUnconfirmed() {
			_, _ = fmt.Fprintf(stdout, "Cloudflare Access: not confirmed. Put Access in front of %s, then set %s=1 in .env.\n", s.AdminHost, front.EnvAccess)
		}
		if s.GoCardlessSandbox {
			_, _ = fmt.Fprintf(stdout, "GoCardless sandbox: on. Its synthetic bank can be connected; remove %s from .env before you connect real banks.\n", front.EnvGCSandbox)
		}
	}
	if !r.FrontRunning {
		_, _ = fmt.Fprintln(stdout, "Front: not running")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Last phone request (8787): %s\n", formatTime(r.LastPhone))
	_, _ = fmt.Fprintf(stdout, "Last admin request (8788): %s\n", formatTime(r.LastAdmin))
	if r.IngressMayBeDown(time.Now()) {
		_, _ = fmt.Fprintln(stdout, "The phone API has had no request through the ingress for a long time: the ingress may be down.")
	}
	return 0
}

// revokePhoneMain is `lnbridge revoke-phone`: runs in the client process without a key and takes no
// lock, so it works with front stopped (spec/storage.md, section 4).
func revokePhoneMain(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lnbridge revoke-phone")
		return 2
	}
	id, err := markers.RevokePhone(dataRoot())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "revoke-phone: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "Phone %s is shut out. The vault will rotate its key at the next open.\n", id)
	return 0
}

// backupMain is `lnbridge backup`: waits for the vault to close, holds its lock, and writes a tar
// archive of the current generation to stdout (spec/storage.md, section 7). Status and warnings go
// to stderr so stdout stays a clean tar stream.
func backupMain(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lnbridge backup > backup.tar")
		return 2
	}
	report, err := vault.Backup(context.Background(), dataRoot(), stdout, vault.DefaultBackupWait)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "backup: %v\n", err)
		return 1
	}
	if report.RotationOwed {
		_, _ = fmt.Fprintln(stderr, "warning: a rotation is owed; a removed phone may still open this backup. Run `lnbridge rotate` and take a new backup.")
	}
	_, _ = fmt.Fprintf(stderr, "backed up generation %s (epoch %d)\n", report.Generation, report.Epoch)
	return 0
}

// healthcheckMain is `lnbridge healthcheck`: the container's exec health probe. It asks
// http://127.0.0.1:8787/healthz with Host: localhost and the profile's client-address header set to
// 127.0.0.1, needs no key, takes no lock, and starts no vault process.
func healthcheckMain(args []string, stderr io.Writer) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lnbridge healthcheck")
		return 2
	}
	header := front.Caddy.AddressHeader()
	if s, err := front.SettingsFrom(os.Getenv); err == nil {
		header = s.Profile.AddressHeader()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8787/healthz", nil)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	req.Host = "localhost"
	req.Header.Set(header, "127.0.0.1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "healthcheck: %v\n", err)
		return 1
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	_ = resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK || strings.TrimSpace(string(body)) != `{"status":"ok"}` {
		_, _ = fmt.Fprintf(stderr, "healthcheck: status %d\n", resp.StatusCode)
		return 1
	}
	return 0
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func formatTime(t *time.Time) string {
	if t == nil || t.IsZero() {
		return "none"
	}
	return t.UTC().Format(time.RFC3339)
}
