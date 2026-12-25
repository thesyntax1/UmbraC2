package link_test

// The safety net, proven: a command whose handler panics must be refused,
// with the process — and the connection — still standing afterwards.  A
// bare Server has no hub, so the first handler that reaches for it panics
// exactly the way a bug in any of the 159 handlers would, on input the
// operator controls.

import (
	"io"
	"log/slog"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/link"
)

func TestAPanickingCommandIsRefusedNotFatal(t *testing.T) {
	srv := &link.Server{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}

	_, err := srv.DispatchOperator("admin", "agents.info", map[string]any{"id": "a-1"})
	if err == nil {
		t.Fatal("a panicking command was reported as success")
	}

	// The server is still answering: the panic cost the command, not the
	// process (in this test goroutine, the test itself).
	_, err = srv.DispatchOperator("admin", "no.such.command", nil)
	if err == nil {
		t.Fatal("an unknown command was reported as success")
	}
}
