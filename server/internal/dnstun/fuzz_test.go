package dnstun

import (
	"io"
	"log/slog"
	"testing"
)

// FuzzHandle: a DNS query is the most exposed input the server has: it
// arrives from any resolver anyone can point at the tunnel domain.  The
// handler must answer or stay silent, but never panic, whatever bytes
// arrive claiming to be a question.
func FuzzHandle(f *testing.F) {
	s := testServerForFuzz(f)
	f.Add(buildQuery(0x4242, queryName(0, []byte("hello"), "AG-1", "tunnel.example.com")))
	f.Add(buildQuery(1, queryName(7, nil, "AG-2", "tunnel.example.com")))
	f.Add([]byte{})
	f.Add([]byte{0, 1, 2, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = s.Handle(data)
	})
}

func testServerForFuzz(f *testing.F) *Server {
	f.Helper()
	// testServer needs a *testing.T; a fuzz target has one only inside
	// Fuzz.  Build the server the same way here.
	return New(Config{Domain: "tunnel.example.com"},
		slog.New(slog.NewTextHandler(io.Discard, nil)))
}
