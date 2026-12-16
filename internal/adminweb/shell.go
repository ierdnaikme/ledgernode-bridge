package adminweb

import (
	"bytes"
	"embed"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/ierdnaikme/ledgernode-bridge/internal/front"
	"github.com/ierdnaikme/ledgernode-bridge/internal/proto/api"
)

// The admin page is server-rendered without scripts: one style sheet, inline icons, and forms that
// post with the session's CSRF token.

//go:embed templates/*.html
var templateFS embed.FS

//go:embed assets/style.css
var styleCSS []byte

const styleSheetPath = "/ui/assets/style.css"

var pages = template.Must(template.New("").Funcs(template.FuncMap{"stamp": stamp}).ParseFS(templateFS, "templates/*.html"))

// pageData is what every signed-in page's template receives.
type pageData struct {
	Title     string
	Nav       string // the key of the section the page belongs to
	CSRFToken string
	Error     string
	Notice    string
	Container string // the core's container, for the `docker exec -it <name> lnbridge …` hints

	IdleMinutes  int
	TotalMinutes int

	Page any // the page's own data
}

// section is one entry of the navigation.
type section struct {
	Nav   string
	Path  string
	Title string
}

// sections are the signed-in pages, in the navigation's order.
var sections = []section{
	{Nav: "status", Path: "/ui/", Title: "Status"},
	{Nav: "eb", Path: "/ui/eb", Title: "Enable Banking"},
	{Nav: "gc", Path: "/ui/gc", Title: "GoCardless"},
	{Nav: "banks", Path: "/ui/banks", Title: "Banks"},
	{Nav: "phone", Path: "/ui/phone", Title: "Phone"},
	{Nav: "outbox", Path: "/ui/outbox", Title: "Outbox"},
	{Nav: "settings", Path: "/ui/settings", Title: "Settings"},
}

// page starts a signed-in page's data from the request's session.
func page(r *http.Request, nav, title string, data any) pageData {
	p := pageData{Nav: nav, Title: title, Page: data}
	if sess := SessionFrom(r.Context()); sess != nil {
		p.CSRFToken = sess.CSRFToken
		idle, total := sess.Work.Limits()
		p.IdleMinutes, p.TotalMinutes = minutes(idle), minutes(total)
	}
	return p
}

func minutes(d time.Duration) int { return int(d / time.Minute) }

// renderPage writes a signed-in page: the template named "page-<nav>" or name, inside the shell.
func (s *Server) renderPage(w http.ResponseWriter, status int, name string, p pageData) {
	p.Container = s.settings.Container()
	render(w, status, name, p)
}

// render executes a named template into a buffer first, so a template error never sends half a page.
func render(w http.ResponseWriter, status int, name string, data any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		front.WriteError(w, api.InternalError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

// serveStyle serves the one style sheet. It needs no session: the sign-in page uses it too.
func serveStyle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(styleCSS)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(styleCSS)
	}
}

// registerPages adds the signed-in pages. A page a later part of the program has not built yet shows
// its title only.
func (s *Server) registerPages() {
	s.mux.HandleFunc("GET "+styleSheetPath, serveStyle)
	built := map[string]http.HandlerFunc{
		"status":   s.statusPage,
		"settings": s.settingsGet,
		"phone":    s.phoneGet,
		"outbox":   s.outboxGet,
		"eb":       s.ebGet,
		"banks":    s.banksGet,
		"gc":       s.gcGet,
	}
	for _, sec := range sections {
		if sec.Path == "/ui/" {
			continue // served by handleHome, which also answers the signed-out case
		}
		h, ok := built[sec.Nav]
		if !ok {
			h = emptyPage(sec)
		}
		s.Register("GET "+sec.Path, h)
	}
	s.Register("POST /ui/settings", http.HandlerFunc(s.settingsPost))
	s.Register("GET /ui/phone/revoke", http.HandlerFunc(s.phoneRevokeGet))
	s.Register("POST /ui/phone/revoke", http.HandlerFunc(s.phoneRevokePost))
	s.Register("POST /ui/eb/key", http.HandlerFunc(s.ebKeyPost))
	s.Register("GET /ui/eb/replace", http.HandlerFunc(s.ebReplaceGet))
	s.Register("POST /ui/eb/app", http.HandlerFunc(s.ebAppPost))
	s.Register("POST /ui/eb/check", http.HandlerFunc(s.ebCheckPost))
	s.Register("GET /ui/banks/connect", http.HandlerFunc(s.banksConnectGet))
	s.Register("POST /ui/banks/connect", http.HandlerFunc(s.banksConnectPost))
	s.Register("GET /ui/banks/disconnect", http.HandlerFunc(s.banksDisconnectGet))
	s.Register("POST /ui/banks/disconnect", http.HandlerFunc(s.banksDisconnectPost))
	s.Register("POST /ui/gc/check", http.HandlerFunc(s.gcCheckPost))
	s.Register("GET /ui/gc/destroy", http.HandlerFunc(s.gcDestroyGet))
	s.Register("POST /ui/gc/destroy", http.HandlerFunc(s.gcDestroyPost))
}

func emptyPage(sec section) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		render(w, http.StatusOK, "page-empty", page(r, sec.Nav, sec.Title, nil))
	}
}
