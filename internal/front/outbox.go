package front

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/markers"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/outbox"
	"github.com/ierdnaikme/ledgernode-bridge/internal/vaultfs"
	"github.com/ierdnaikme/ledgernode-bridge/internal/wire"
)

// Download limits (spec/api.md, section 4).
const (
	// DownloadIdle ends a download after this long without a byte sent. There is no total.
	DownloadIdle = 60 * time.Second
	// DownloadChunk is the most front reads at once; the revoke marker is checked before each.
	DownloadChunk = 64 << 10
	// downloadPiece is the most front writes at once: the idle deadline moves after each, so a slow
	// reader that takes a whole chunk in more than a minute is never cut.
	downloadPiece = 4 << 10
)

// Outbox serves the manifest and the batches from the outbox without opening the vault
// (spec/outbox.md, sections 3 and 5; api.md, section 4).
type Outbox struct {
	Root vaultfs.Root
	Log  *log.Logger

	// Tests may shorten these.
	idle  time.Duration
	chunk int
	// onWrite, for tests, sees the total bytes of a download's body written so far.
	onWrite func(total int64)

	mu        sync.Mutex
	downloads map[wire.UUID]*download // one per pairing
}

type download struct{ cancel context.CancelFunc }

func (o *Outbox) logf(format string, a ...any) {
	if o.Log != nil {
		o.Log.Printf(format, a...)
	}
}

// readManifest returns the pairing's manifest file, or os.ErrNotExist before its first.
func (o *Outbox) readManifest(recipient wire.UUID) ([]byte, error) {
	f, err := os.Open(o.Root.ManifestPath(recipient))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, wire.MaxSignedDocument+1))
	if err != nil {
		return nil, err
	}
	if len(b) > wire.MaxSignedDocument {
		return nil, errors.New("front: the manifest is too large")
	}
	return b, nil
}

// currentManifest returns the pairing's manifest as front reads it: its own file, unverified (front
// holds no bank-data key), or nil before the first.
func (o *Outbox) currentManifest(recipient wire.UUID) (*outbox.Manifest, error) {
	b, err := o.readManifest(recipient)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	m, err := outbox.InnerOfOwnManifest(b)
	if err != nil {
		return nil, err
	}
	if m.RecipientID != recipient {
		return nil, errors.New("front: the manifest names another pairing")
	}
	return m, nil
}

// Manifest is GET /v1/outbox: the signed manifest as the vault wrote it; 404 before the first.
func (o *Outbox) Manifest() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := o.readManifest(PhoneOf(r).RecipientID)
		switch {
		case errors.Is(err, os.ErrNotExist):
			WriteError(w, api.NotFound)
		case err != nil:
			o.logf("outbox: read the manifest: %v", err)
			WriteError(w, api.InternalError)
		default:
			writeJSON(w, http.StatusOK, b)
		}
	})
}

// Download is GET /v1/outbox/{export_id}: a batch the current manifest lists for this pairing, whole
// or one range. It is written in pieces, the idle deadline moved after each, and the revoke marker
// is checked before each chunk. No http.ServeContent: it never looks at the marker again.
func (o *Outbox) Download() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		phone := PhoneOf(r)
		id, err := wire.ParseUUID(r.PathValue("export_id"))
		if err != nil {
			WriteError(w, api.NotFound)
			return
		}
		m, err := o.currentManifest(phone.RecipientID)
		if err != nil {
			o.logf("outbox: read the manifest: %v", err)
			WriteError(w, api.InternalError)
			return
		}
		var listed *outbox.Batch
		if m != nil {
			listed = m.Listed(id)
		}
		if listed == nil {
			WriteError(w, api.NotFound)
			return
		}
		f, err := os.Open(o.Root.BatchPath(phone.RecipientID, id)) //nolint:gosec // both ids are parsed UUIDs
		if err != nil {
			o.logf("outbox: open batch %s: %v", id, err)
			WriteError(w, api.InternalError)
			return
		}
		defer func() { _ = f.Close() }()
		size := int64(listed.Size) //nolint:gosec // at most a little over 64 MiB
		if fi, err := f.Stat(); err != nil || fi.Size() != size {
			// The next open voids the delivery (spec/outbox.md, section 1).
			o.logf("outbox: batch %s is not the size the manifest lists", id)
			WriteError(w, api.InternalError)
			return
		}
		etag := `"` + wire.B64(listed.SHA256) + `"`
		start, end, partial, ok := rangeOf(r, etag, size)
		if !ok {
			w.Header().Set("Content-Range", "bytes */"+strconv.FormatInt(size, 10))
			WriteError(w, api.RangeNotSatisfiable)
			return
		}
		ctx, done := o.begin(r.Context(), phone.RecipientID)
		defer done()
		o.serve(ctx, w, f, phone, id, etag, size, start, end, partial)
	})
}

// begin registers a pairing's download and ends the one it replaces.
func (o *Outbox) begin(parent context.Context, recipient wire.UUID) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	d := &download{cancel: cancel}
	o.mu.Lock()
	if o.downloads == nil {
		o.downloads = map[wire.UUID]*download{}
	}
	if old := o.downloads[recipient]; old != nil {
		old.cancel()
	}
	o.downloads[recipient] = d
	o.mu.Unlock()
	return ctx, func() {
		cancel()
		o.mu.Lock()
		if o.downloads[recipient] == d {
			delete(o.downloads, recipient)
		}
		o.mu.Unlock()
	}
}

func (o *Outbox) serve(ctx context.Context, w http.ResponseWriter, f *os.File, phone *Phone, id wire.UUID, etag string, size, start, end int64, partial bool) {
	idle, chunk := o.idle, o.chunk
	if idle == 0 {
		idle = DownloadIdle
	}
	if chunk == 0 {
		chunk = DownloadChunk
	}
	rc := http.NewResponseController(w)
	// A download has only the idle limit. net/http clears the server's read deadline when it starts
	// its background read; clearing it here too keeps the read timeout from ever becoming a total
	// limit on a download if that changes, since that read cancels the request when it times out.
	if err := rc.SetReadDeadline(time.Time{}); err != nil {
		o.logf("outbox: clear the read deadline: %v", err)
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("ETag", etag)
	h.Set("Accept-Ranges", "bytes")
	h.Set("Content-Length", strconv.FormatInt(end-start+1, 10))
	status := http.StatusOK
	if partial {
		status = http.StatusPartialContent
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, size))
	}
	began := time.Now()
	_ = rc.SetWriteDeadline(time.Now().Add(idle))
	// A download that is replaced or whose request ends may be blocked in a write to a reader that
	// stopped reading. Ending ctx moves the write deadline to now, so that write returns at once
	// rather than after the idle limit. The deadline is set again before each piece, and ctx is
	// checked after it, so a piece never undoes the cut.
	cutDone := make(chan struct{})
	stopCut := context.AfterFunc(ctx, func() {
		defer close(cutDone)
		_ = rc.SetWriteDeadline(time.Now())
	})
	defer func() {
		// rc must not be used once the handler returns.
		if !stopCut() {
			<-cutDone
		}
	}()
	w.WriteHeader(status)
	buf := make([]byte, chunk)
	var written int64
	stop := func(why string, err error) {
		o.logf("outbox: download of %s ended after %d of %d bytes in %v: %s %v", id, written, end-start+1,
			time.Since(began).Round(time.Millisecond), why, err)
		// Cut the connection: the body is short, and the phone resumes with a range.
		panic(http.ErrAbortHandler)
	}
	failed := func(err error) {
		if ctx.Err() != nil {
			stop("replaced or closed", ctx.Err())
		}
		stop("write", err)
	}
	for off := start; off <= end; {
		if ctx.Err() != nil {
			stop("replaced or closed", ctx.Err())
		}
		if markers.Refused(o.Root, phone.ConnectorID, phone.RecipientID) {
			stop("the phone was revoked", nil)
		}
		n := int(min(int64(chunk), end-off+1))
		if _, err := f.ReadAt(buf[:n], off); err != nil {
			stop("read", err)
		}
		for p := 0; p < n; {
			q := min(p+downloadPiece, n)
			_ = rc.SetWriteDeadline(time.Now().Add(idle))
			if ctx.Err() != nil {
				stop("replaced or closed", ctx.Err())
			}
			if _, err := w.Write(buf[p:q]); err != nil {
				failed(err)
			}
			if err := rc.Flush(); err != nil {
				failed(err)
			}
			written += int64(q - p)
			if o.onWrite != nil {
				o.onWrite(written)
			}
			p = q
		}
		off += int64(n)
	}
	o.logf("outbox: sent %d bytes of %s in %v", written, id, time.Since(began).Round(time.Millisecond))
}

// rangeOf reads the request's range: at most one, bytes=a- or bytes=a-b. With If-Range that doesn't
// match the ETag, the whole file. ok is false for a range front can't serve (416).
func rangeOf(r *http.Request, etag string, size int64) (start, end int64, partial, ok bool) {
	spec := r.Header.Get("Range")
	if spec == "" {
		return 0, size - 1, false, true
	}
	if ir := r.Header.Values("If-Range"); len(ir) > 0 && (len(ir) != 1 || ir[0] != etag) {
		return 0, size - 1, false, true
	}
	rest, found := strings.CutPrefix(spec, "bytes=")
	if !found || strings.Contains(rest, ",") {
		return 0, 0, false, false
	}
	a, b, found := strings.Cut(rest, "-")
	if !found {
		return 0, 0, false, false
	}
	start, err := strconv.ParseInt(a, 10, 64)
	if err != nil || start < 0 || start >= size || a != strconv.FormatInt(start, 10) {
		return 0, 0, false, false
	}
	end = size - 1
	if b != "" {
		e, err := strconv.ParseInt(b, 10, 64)
		if err != nil || e < start || b != strconv.FormatInt(e, 10) {
			return 0, 0, false, false
		}
		end = min(e, size-1)
	}
	return start, end, true, true
}
