package link

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/dnstun"
)

// The DoH endpoint is a shell around the tunnel's Handle, and these tests
// pin the shell: the RFC 8484 shapes (POST body, GET parameter), the
// refusal of everything else, and the answer coming back as
// application/dns-message through the same tunnel a UDP query would use.

var dohB32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// dohWireQuery builds one tunnel query the way a beacon does: the DNS
// wire format for `<seq>.<chunk>.<agent>.<domain>`, TXT in, TXT out.
func dohWireQuery(id uint16, seq uint64, chunk []byte, agent, domain string) []byte {
	payload := "-"
	if len(chunk) > 0 {
		payload = strings.ToLower(dohB32.EncodeToString(chunk))
	}
	name := []string{
		formatSeq(seq),
		payload,
		strings.ToLower(dohB32.EncodeToString([]byte(agent))),
		domain,
	}
	out := make([]byte, 0, 64)
	var word [2]byte
	binary.BigEndian.PutUint16(word[:], id)
	out = append(out, word[:]...)
	binary.BigEndian.PutUint16(word[:], 0x0100)
	out = append(out, word[:]...)
	binary.BigEndian.PutUint16(word[:], 1)
	out = append(out, word[:]...)
	out = append(out, 0, 0, 0, 0, 0, 0)
	for _, label := range name {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	binary.BigEndian.PutUint16(word[:], 16)
	out = append(out, word[:]...)
	binary.BigEndian.PutUint16(word[:], 1)
	out = append(out, word[:]...)
	return out
}

func formatSeq(seq uint64) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 8)
	for i := 7; i >= 0; i-- {
		out[i] = digits[seq&0xf]
		seq >>= 4
	}
	return string(out)
}

func dohServer(t *testing.T) *Server {
	t.Helper()
	dns := dnstun.New(dnstun.Config{Domain: "tunnel.example.com"}, nil)
	s := &Server{DNS: dns}
	// queue one frame for the agent, so the answer has something to carry
	if err := dns.Channel("agent-doh-1").Send([]byte("frame-bytes")); err != nil {
		t.Fatalf("queue frame: %v", err)
	}
	return s
}

func TestDoHPostCarriesATunnelQuery(t *testing.T) {
	s := dohServer(t)
	chunk := []byte{0, 0, 0, 4, 'p', 'i', 'n', 'g'}
	query := dohWireQuery(7, 0, chunk, "agent-doh-1", "tunnel.example.com")

	req := httptest.NewRequest(http.MethodPost, dohPath, bytes.NewReader(query))
	req.Header.Set("Content-Type", "application/dns-message")
	rec := httptest.NewRecorder()
	s.handleDoH(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST answered %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/dns-message" {
		t.Fatalf("Content-Type %q, want application/dns-message", ct)
	}
	// the queued frame, length-prefixed and base32, is in the answer
	prefixed := append([]byte{0, 0, 0, 11}, []byte("frame-bytes")...)
	want := strings.ToLower(dohB32.EncodeToString(prefixed))
	if !bytes.Contains(bytes.ToLower(rec.Body.Bytes()), []byte(want)) {
		t.Fatalf("the answer does not carry the queued frame (want %q in %q)", want, rec.Body.Bytes())
	}

	// the same query again is a repeat: the tunnel answers with the bytes
	// it built for it, so the agent that missed the first answer still
	// gets the same slice
	req2 := httptest.NewRequest(http.MethodPost, dohPath, bytes.NewReader(query))
	req2.Header.Set("Content-Type", "application/dns-message")
	rec2 := httptest.NewRecorder()
	s.handleDoH(rec2, req2)
	if rec2.Code != http.StatusOK || !bytes.Equal(rec2.Body.Bytes(), rec.Body.Bytes()) {
		t.Fatal("a repeated query was not answered with the same bytes")
	}
}

func TestDoHGetCarriesATunnelQuery(t *testing.T) {
	s := dohServer(t)
	query := dohWireQuery(9, 0, nil, "agent-doh-1", "tunnel.example.com")
	target := dohPath + "?dns=" + base64.RawURLEncoding.EncodeToString(query)
	req := httptest.NewRequest(http.MethodGet, target, nil)
	rec := httptest.NewRecorder()
	s.handleDoH(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET answered %d, want 200", rec.Code)
	}
}

func TestDoHRefusals(t *testing.T) {
	s := dohServer(t)

	req := httptest.NewRequest(http.MethodPut, dohPath, strings.NewReader("x"))
	rec := httptest.NewRecorder()
	s.handleDoH(rec, req)
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("PUT answered %d, want 405", rec.Code)
	}

	req = httptest.NewRequest(http.MethodPost, dohPath, strings.NewReader("x"))
	req.Header.Set("Content-Type", "text/plain")
	rec = httptest.NewRecorder()
	s.handleDoH(rec, req)
	if rec.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("a text/plain POST answered %d, want 415", rec.Code)
	}

	bare := &Server{}
	req = httptest.NewRequest(http.MethodPost, dohPath, strings.NewReader("x"))
	rec = httptest.NewRecorder()
	bare.handleDoH(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("without a DNS tunnel the endpoint answered %d, want 404", rec.Code)
	}
}
