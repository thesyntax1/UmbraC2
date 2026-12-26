package link

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
)

// DNS over HTTPS (RFC 8484), on the server side.
//
// The tunnel already speaks DNS wire format end to end: the UDP listener
// hands the datagram to `dnstun.Server.Handle` and writes the answer back.
// DoH is the same wire format carried in an HTTPS request body
// (`application/dns-message`), so the endpoint is a thin shell around the
// one `Handle` the tunnel already has -- a query over HTTPS and a query
// over UDP are the same query to the tunnel, and the channel, the
// sequence bookkeeping and the repeat-answer path are shared.
//
// The route is `/dns-query`.  It is registered beside the beacon routes,
// ahead of the profile catch-all by the mux's longest-pattern rule, so a
// profile can never swallow it.  Without a DNS tunnel configured the
// endpoint answers 404: a DoH listener with nothing behind it would be a
// resolver that resolves nothing, which looks exactly like a broken one.

// dohPath is the route of the DoH endpoint.
const dohPath = "/dns-query"

// maxDoHQuery caps a DoH request body.  A tunnel query is a name of a few
// hundred bytes; the cap is generous headroom, not a budget.
const maxDoHQuery = 8192

// handleDoH turns one HTTP request into one tunnel query and the answer
// back, in the RFC 8484 shapes: POST with the wire format in the body, or
// GET with it base64url in the `dns` parameter.
func (s *Server) handleDoH(w http.ResponseWriter, r *http.Request) {
	if s.DNS == nil {
		http.Error(w, "no dns tunnel", http.StatusNotFound)
		return
	}
	var query []byte
	switch r.Method {
	case http.MethodPost:
		if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/dns-message") {
			http.Error(w, "want application/dns-message", http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxDoHQuery+1))
		if err != nil {
			http.Error(w, "read body: "+err.Error(), http.StatusBadRequest)
			return
		}
		if len(body) > maxDoHQuery {
			http.Error(w, "query too large", http.StatusRequestEntityTooLarge)
			return
		}
		query = body
	case http.MethodGet:
		encoded := r.URL.Query().Get("dns")
		if encoded == "" {
			http.Error(w, "no dns parameter", http.StatusBadRequest)
			return
		}
		decoded, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			decoded, err = base64.URLEncoding.DecodeString(encoded)
		}
		if err != nil {
			http.Error(w, "bad dns parameter", http.StatusBadRequest)
			return
		}
		query = decoded
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if len(query) > maxDoHQuery {
		http.Error(w, "query too large", http.StatusRequestEntityTooLarge)
		return
	}
	answer := s.DNS.Handle(query)
	if answer == nil {
		http.Error(w, "bad query", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}
