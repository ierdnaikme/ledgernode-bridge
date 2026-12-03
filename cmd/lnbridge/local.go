package main

import (
	"fmt"
	"io"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/gate"
	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vault"
)

// statusMain is `lnbridge status`: runs in the client process without a key and never starts a
// vault process (spec/operations.md, sections 4 and 6).
func statusMain(args []string, stdout, stderr io.Writer) int {
	if len(args) > 1 {
		_, _ = fmt.Fprintln(stderr, "usage: lnbridge status")
		return 2
	}
	root := dataRoot()
	if !root.HasVault() {
		_, _ = fmt.Fprintln(stdout, "Vault: not set up")
	} else {
		g, p, err := gate.Current(root)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "status: %v\n", err)
			return 1
		}
		if p.Keep != "" {
			_, _ = fmt.Fprintf(stdout, "Vault: set up (epoch %d, keeping previous generation)\n", g.Epoch)
		} else {
			_, _ = fmt.Fprintf(stdout, "Vault: set up (epoch %d)\n", g.Epoch)
		}
		switch {
		case g.Pairing == nil:
			_, _ = fmt.Fprintln(stdout, "Phone: not paired")
		case !markers.HasDir(root, g.ConnectorID):
			_, _ = fmt.Fprintf(stdout, "Phone: shut out (%s; markers directory missing)\n", g.Pairing.RecipientID)
		case markers.Refused(root, g.ConnectorID, g.Pairing.RecipientID):
			_, _ = fmt.Fprintf(stdout, "Phone: shut out (%s)\n", g.Pairing.RecipientID)
		default:
			_, _ = fmt.Fprintf(stdout, "Phone: paired (%s)\n", g.Pairing.RecipientID)
		}
		owed, err := vault.RotationOwedOnDisk(root)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "status: %v\n", err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "Rotation owed: %s\n", yesNo(owed))
		_, _ = fmt.Fprintf(stdout, "Builds paused: %s\n", yesNo(g.BuildsPaused))
		_, _ = fmt.Fprintf(stdout, "Rows left out: %s\n", yesNo(g.RowsLeftOut))
	}

	st, running, err := control.ReadStatus(controlDir())
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "status: %v\n", err)
		return 1
	}
	if !running {
		_, _ = fmt.Fprintln(stdout, "Front: not running")
		return 0
	}
	_, _ = fmt.Fprintf(stdout, "Last phone request (8787): %s\n", formatTime(st.Phone))
	_, _ = fmt.Fprintf(stdout, "Last admin request (8788): %s\n", formatTime(st.Admin))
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
