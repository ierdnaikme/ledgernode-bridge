package adminweb

import "net/http"

// statusPage is the page a signed-in admin lands on.
func (s *Server) statusPage(w http.ResponseWriter, r *http.Request) {
	renderPage(w, http.StatusOK, "page-empty", page(r, "status", "Status", nil))
}
