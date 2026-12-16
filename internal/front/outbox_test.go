package front

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/gatetest"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// delivery writes batch files of the given sizes and a manifest listing them, as the vault does.
func delivery(t *testing.T, in *gatetest.Installation, sizes ...int) (*outbox.Manifest, [][]byte, []byte) {
	t.Helper()
	recipient := in.RecipientID()
	if err := os.MkdirAll(in.Root.OutboxDir(recipient), 0o700); err != nil {
		t.Fatal(err)
	}
	m := outbox.Manifest{ConnectorID: in.ConnectorID(), RecipientID: recipient, Version: 1, DeliveryID: wire.NewUUID(),
		BatchCount: uint64(len(sizes))}
	var files [][]byte
	for i, n := range sizes {
		b := make([]byte, n)
		_, _ = rand.Read(b)
		sum := sha256.Sum256(b)
		id := wire.NewUUID()
		if err := os.WriteFile(in.Root.BatchPath(recipient, id), b, 0o600); err != nil {
			t.Fatal(err)
		}
		m.Batches = append(m.Batches, outbox.Batch{ExportID: id, Number: uint64(i + 1), SHA256: sum[:], Size: uint64(n)}) //nolint:gosec // small
		files = append(files, b)
	}
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signed := m.Signed(key)
	if err := os.WriteFile(in.Root.ManifestPath(recipient), signed, 0o600); err != nil {
		t.Fatal(err)
	}
	return &m, files, signed
}

type outboxRig struct {
	in   *gatetest.Installation
	box  *Outbox
	addr string
	log  *syncBuffer
	// last is the total of the latest download's body written, as front counts it.
	last atomic.Int64
}

// newOutboxRig serves the phone port on a real TCP listener, with the server's read timeout cut to
// readTimeout and small socket buffers, so that a slow reader holds front's writes back.
func newOutboxRig(t *testing.T, idle, readTimeout time.Duration) *outboxRig {
	t.Helper()
	in := gatetest.New(t)
	logBuf := &syncBuffer{}
	r := &outboxRig{in: in, log: logBuf}
	r.box = &Outbox{Root: in.Root, Log: log.New(logBuf, "", 0), idle: idle, onWrite: func(n int64) { r.last.Store(n) }}
	routes := Routes()
	SetHandler(routes, http.MethodGet, "/v1/outbox", r.box.Manifest())
	SetHandler(routes, http.MethodGet, "/v1/outbox/{export_id}", r.box.Download())
	settings := Settings{Profile: Caddy, PhoneHost: "bridge.example.com", AdminHost: "bridge-admin.example.com"}
	ctx, cancel := context.WithCancel(context.Background())
	srv := newPhoneServer(ctx, PhoneHandler(settings, routes, nil, NewAuth(in.Root, nil)), log.New(logBuf, "", 0))
	srv.ReadTimeout = readTimeout
	srv.ConnContext = func(c context.Context, conn net.Conn) context.Context {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetWriteBuffer(8 << 10)
		}
		return c
	}
	ln, err := new(net.ListenConfig).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.addr = ln.Addr().String()
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { cancel(); _ = srv.Close() })
	return r
}

// open sends a GET on a raw connection with a small receive buffer and returns the response, whose
// body the caller reads at its own pace.
func (r *outboxRig) open(t *testing.T, path string, headers ...string) (*http.Response, net.Conn) {
	t.Helper()
	// The receive buffer is set before the connection is made: set after, Linux has already offered
	// a large window, and the whole batch fits in the kernel's buffers before the test reads a byte.
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 8<<10) //nolint:gosec // a socket descriptor
		}); err != nil {
			return err
		}
		return serr
	}}
	conn, err := d.DialContext(t.Context(), "tcp", r.addr)
	if err != nil {
		t.Fatal(err)
	}
	var req strings.Builder
	fmt.Fprintf(&req, "GET %s HTTP/1.1\r\nHost: bridge.example.com\r\nX-Forwarded-For: 192.0.2.1\r\nAuthorization: Bearer %s\r\n", path, r.in.Token())
	for i := 0; i+1 < len(headers); i += 2 {
		fmt.Fprintf(&req, "%s: %s\r\n", headers[i], headers[i+1])
	}
	req.WriteString("\r\n")
	if _, err := io.WriteString(conn, req.String()); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(conn, 1024), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return resp, conn
}

func (r *outboxRig) get(t *testing.T, path string, headers ...string) (*http.Response, []byte) {
	t.Helper()
	resp, _ := r.open(t, path, headers...)
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return resp, b
}

func TestManifestRoute(t *testing.T) {
	t.Parallel()
	r := newOutboxRig(t, 0, readTimeout)
	resp, b := r.get(t, "/v1/outbox")
	if resp.StatusCode != 404 || string(b) != string(api.NotFound.Body()) {
		t.Fatalf("before the first manifest: %d %q", resp.StatusCode, b)
	}
	_, _, signed := delivery(t, r.in, 400)
	resp, b = r.get(t, "/v1/outbox")
	if resp.StatusCode != 200 || !bytes.Equal(b, signed) || resp.Header.Get("Content-Type") != "application/json" {
		t.Fatalf("the manifest: %d", resp.StatusCode)
	}
}

func TestDownloadRanges(t *testing.T) {
	t.Parallel()
	r := newOutboxRig(t, 0, readTimeout)
	m, files, _ := delivery(t, r.in, 300_000, 500)
	b1 := m.Batches[0]
	path := "/v1/outbox/" + b1.ExportID.String()
	etag := `"` + wire.B64(b1.SHA256) + `"`
	resp, body := r.get(t, path)
	if resp.StatusCode != 200 || !bytes.Equal(body, files[0]) || resp.Header.Get("ETag") != etag ||
		resp.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatalf("whole: %d, %d bytes, etag %q", resp.StatusCode, len(body), resp.Header.Get("ETag"))
	}
	// A resume from the middle, with If-Range: the two parts are the file.
	half := len(files[0]) / 2
	first, conn := r.open(t, path)
	part := make([]byte, half)
	if _, err := io.ReadFull(first.Body, part); err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	resp, rest := r.get(t, path, "Range", fmt.Sprintf("bytes=%d-", half), "If-Range", etag)
	if resp.StatusCode != 206 || resp.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", half, len(files[0])-1, len(files[0])) ||
		!bytes.Equal(append(part, rest...), files[0]) {
		t.Fatalf("resume: %d %q, %d bytes", resp.StatusCode, resp.Header.Get("Content-Range"), len(rest))
	}
	// bytes=a-b, and an end past the file is cut to it.
	if resp, b := r.get(t, path, "Range", "bytes=10-19"); resp.StatusCode != 206 || !bytes.Equal(b, files[0][10:20]) {
		t.Fatalf("a-b: %d", resp.StatusCode)
	}
	if resp, b := r.get(t, path, "Range", fmt.Sprintf("bytes=%d-%d", len(files[0])-5, len(files[0])+100)); resp.StatusCode != 206 || !bytes.Equal(b, files[0][len(files[0])-5:]) {
		t.Fatalf("past the end: %d", resp.StatusCode)
	}
	// If-Range that doesn't match sends the whole file.
	if resp, b := r.get(t, path, "Range", "bytes=10-19", "If-Range", `"other"`); resp.StatusCode != 200 || !bytes.Equal(b, files[0]) {
		t.Fatalf("stale If-Range: %d", resp.StatusCode)
	}
	for _, spec := range []string{"bytes=0-1,5-6", fmt.Sprintf("bytes=%d-", len(files[0])), "bytes=-500", "bytes=20-10",
		"items=0-1", "bytes=x-", "bytes=+1-", "bytes=01-2"} {
		resp, b := r.get(t, path, "Range", spec)
		if resp.StatusCode != 416 || string(b) != string(api.RangeNotSatisfiable.Body()) {
			t.Fatalf("%s: %d", spec, resp.StatusCode)
		}
	}
	// Only a listed batch of this pairing.
	if resp, _ := r.get(t, "/v1/outbox/"+wire.NewUUID().String()); resp.StatusCode != 404 {
		t.Fatalf("unlisted: %d", resp.StatusCode)
	}
	if resp, _ := r.get(t, "/v1/outbox/not-an-id"); resp.StatusCode != 404 {
		t.Fatalf("malformed: %d", resp.StatusCode)
	}
}

// A slow reader is never cut, however long it takes, while a stalled one is cut after the idle time.
// The server's read timeout is shorter than the download: it must not limit it. Loopback's segments
// are 16 to 64 KiB, and a receiver opens its window a segment at a time, so the reader reads
// 16 KiB every 100 ms: a window step then comes well within the idle time, as it does at any rate
// over a real network's 1.4 KiB segments.
func TestSlowReaderFinishesStalledReaderCut(t *testing.T) {
	t.Parallel()
	const idle = 2 * time.Second
	r := newOutboxRig(t, idle, time.Second)
	m, files, _ := delivery(t, r.in, 1536<<10, 8<<20)
	resp, _ := r.open(t, "/v1/outbox/"+m.Batches[0].ExportID.String())
	began := time.Now()
	var got []byte
	buf := make([]byte, 16<<10)
	for {
		n, err := io.ReadFull(resp.Body, buf)
		got = append(got, buf[:n]...)
		if err == io.EOF || err == io.ErrUnexpectedEOF && len(got) == len(files[0]) {
			break
		}
		if err != nil {
			t.Fatalf("slow reader cut after %v and %d bytes: %v; front: %s", time.Since(began), len(got), err, r.log.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	took := time.Since(began)
	if !bytes.Equal(got, files[0]) || took < 3*idle {
		t.Fatalf("slow reader: %d bytes in %v", len(got), took)
	}
	t.Logf("slow reader: %d bytes in %v (idle limit %v, read timeout 1s)", len(got), took, idle)
	if !strings.Contains(r.log.String(), "sent 1572864 bytes") {
		t.Fatalf("front's log: %s", r.log.String())
	}

	// Control: a reader that stops reading is cut once no byte could be sent for the idle time.
	resp, conn := r.open(t, "/v1/outbox/"+m.Batches[1].ExportID.String())
	_ = resp
	var last int64
	lastChange := time.Now()
	deadline := time.Now().Add(15 * time.Second)
	for !strings.Contains(r.log.String(), "download of "+m.Batches[1].ExportID.String()+" ended") {
		if n := r.last.Load(); n != last {
			last, lastChange = n, time.Now()
		}
		if time.Now().After(deadline) {
			t.Fatal("a stalled reader was never cut")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cut := time.Since(lastChange)
	if last >= 8<<20 || cut > idle+time.Second {
		t.Fatalf("stalled: %d bytes written, cut %v after the last progress", last, cut)
	}
	t.Logf("stalled reader cut after %d bytes, %v after the last progress", last, cut)
	_ = conn.Close()
}

// A revoke during a download lets at most one chunk out after the marker.
func TestRevokeDuringDownload(t *testing.T) {
	t.Parallel()
	r := newOutboxRig(t, 0, readTimeout)
	m, files, _ := delivery(t, r.in, 4<<20)
	path := "/v1/outbox/" + m.Batches[0].ExportID.String()
	// Control: without a revoke the whole file comes.
	if resp, b := r.get(t, path); resp.StatusCode != 200 || !bytes.Equal(b, files[0]) {
		t.Fatalf("control: %d, %d bytes", resp.StatusCode, len(b))
	}
	resp, _ := r.open(t, path)
	part := make([]byte, 256<<10)
	if _, err := io.ReadFull(resp.Body, part); err != nil {
		t.Fatal(err)
	}
	r.in.Revoke()
	atMarker := r.last.Load()
	rest, err := io.ReadAll(resp.Body)
	if err == nil && len(part)+len(rest) == len(files[0]) {
		t.Fatal("the whole file came after the revoke")
	}
	after := r.last.Load() - atMarker
	if after > DownloadChunk {
		t.Fatalf("%d bytes written after the marker; at most one chunk (%d) may be", after, DownloadChunk)
	}
	t.Logf("%d bytes written after the marker", after)
}

// One download at a time per pairing: a new one ends the running one.
func TestNewDownloadEndsTheRunningOne(t *testing.T) {
	t.Parallel()
	r := newOutboxRig(t, 0, readTimeout)
	// One chunk for the whole batch: the check before each chunk can't end the first download, only
	// the cut of a blocked write and the check before each piece.
	r.box.chunk = 8 << 20
	m, files, _ := delivery(t, r.in, 8<<20)
	path := "/v1/outbox/" + m.Batches[0].ExportID.String()
	resp, _ := r.open(t, path)
	first := make([]byte, 64<<10)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	// The first download is now held back by its reader, which reads no more until the end: front
	// is blocked in a write with the idle limit (60 seconds) ahead of it.
	if strings.Contains(r.log.String(), "outbox: sent") {
		t.Fatalf("control: the first download ended before the second began: %q", r.log.String())
	}
	if resp2, b := r.get(t, path); resp2.StatusCode != 200 || !bytes.Equal(b, files[0]) {
		t.Fatalf("the new download: %d", resp2.StatusCode)
	}
	// The blocked write ends at once, well before the idle limit, and says why.
	deadline := time.Now().Add(10 * time.Second)
	for !strings.Contains(r.log.String(), "replaced or closed") {
		if time.Now().After(deadline) {
			t.Fatalf("the replaced download is still blocked; log %q", r.log.String())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Contains(r.log.String(), ": write ") {
		t.Fatalf("the replaced download ended as a write error: %q", r.log.String())
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Fatal("the replaced download went on")
	}
}
