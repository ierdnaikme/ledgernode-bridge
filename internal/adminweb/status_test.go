package adminweb

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/control"
	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/limits"
)

// serveFrontStatus serves a status socket in a new short directory, as front does, answering with st.
func serveFrontStatus(t *testing.T, st control.FrontStatus) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "lnb-status-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // a directory's mode
		t.Fatal(err)
	}
	ln, err := control.ListenStatus(dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		control.ServeStatus(ctx, ln, func() control.FrontStatus { return st }, nil)
		close(done)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return dir
}

func TestStatusPageNotPairedAndFrontNotRunning(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	srv, _, _ := newTestServer(t, root, clk, limits.New(clk.Now))
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/").Body.String()
	for _, want := range []string{"Set up, epoch 1", "Not paired", "lnbridge pair", "front process didn't answer"} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
	// No phone, so a quiet phone API says nothing about the ingress.
	if strings.Contains(body, "may be down") {
		t.Error("an unpaired Bridge warned about the ingress")
	}
}

func TestStatusPageShowsFrontsLastRequests(t *testing.T) {
	clk := newFakeClock()
	root := newTestVault(t, testPass)
	phone := clk.Now().Add(-3 * time.Hour)
	adminAt := clk.Now().Add(-2 * time.Minute)
	dir := serveFrontStatus(t, control.FrontStatus{Phone: &phone, Admin: &adminAt})
	srv, _, _ := newTestServerWith(t, root, clk, limits.New(clk.Now), Config{ControlDir: dir})
	a := signIn(t, srv.Handler(front.AdminPort), testPass)
	body := a.get("/ui/").Body.String()
	for _, want := range []string{"3 hours ago (2026-12-03 09:00 UTC)", "2 minutes ago (2026-12-03 11:58 UTC)"} {
		if !strings.Contains(body, want) {
			t.Errorf("status page lacks %q", want)
		}
	}
}

// TestStatusTemplateShowsEveryFlag renders the page's template with each state a vault can be in.
func TestStatusTemplateShowsEveryFlag(t *testing.T) {
	cases := []struct {
		name string
		data statusData
		want []string
		not  []string
	}{
		{"quiet", statusData{Epoch: 3, Phone: "paired", Recipient: "r-1", FrontRunning: true, LastPhone: "x", LastAdmin: "y"},
			[]string{"Paired", "r-1", "Rotation owed</dt><dd>No", "Builds paused</dt><dd>No", "Rows left out</dt><dd>No"},
			[]string{"may be down", "A rotation is owed", "Builds are paused", "Access", "sandbox"}},
		{"rotation owed", statusData{Phone: "shut-out", Recipient: "r-2", RotationOwed: true},
			[]string{"Shut out", "r-2", "lnbridge rotate", "Rotation owed</dt><dd>Yes"}, nil},
		{"builds paused", statusData{Phone: "paired", BuildsPaused: true},
			[]string{"Builds are paused", "Builds paused</dt><dd>Yes"}, nil},
		{"rows left out", statusData{Phone: "paired", RowsLeftOut: true},
			[]string{"Rows left out</dt><dd>Yes"}, nil},
		{"ingress down", statusData{Phone: "paired", FrontRunning: true, IngressDown: true, QuietDays: 3},
			[]string{"quiet for 3 days", "may be down", "cloudflared"}, nil},
		{"kept generation", statusData{Epoch: 2, Keeping: true}, []string{"generation before the last upgrade is kept"}, nil},
		{"access unconfirmed", statusData{AccessUnconfirmed: true, AdminHost: "bridge-admin.example.com"},
			[]string{"Cloudflare Access is not confirmed", "bridge-admin.example.com", "LNB_ACCESS_CONFIRMED=1"}, nil},
		{"gocardless sandbox", statusData{Phone: "paired", GoCardlessSandbox: true},
			[]string{"GoCardless sandbox is on", "LNB_GOCARDLESS_SANDBOX"}, []string{"Access"}},
	}
	for _, c := range cases {
		var buf bytes.Buffer
		if err := pages.ExecuteTemplate(&buf, "page-status", pageData{Title: "Status", Nav: "status", Page: c.data}); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, w := range c.want {
			if !strings.Contains(buf.String(), w) {
				t.Errorf("%s: lacks %q", c.name, w)
			}
		}
		for _, n := range c.not {
			if strings.Contains(buf.String(), n) {
				t.Errorf("%s: says %q", c.name, n)
			}
		}
	}
}
