package hub_test

// The alert webhook: a fired rule POSTs the alert to the outside world.
// Delivery runs in its own goroutine on purpose — a deaf endpoint must not
// stall the event stream every console is reading — so the tests wait on a
// channel rather than assuming the call has happened.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
)

func TestARuleFiresItsWebhook(t *testing.T) {
	received := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	h := newHub(t)
	h.SetAlertRules([]config.AlertRule{
		{Name: "done-hook", Event: "task.result", Webhook: srv.URL},
	}, "test")
	h.Emit(hub.Event{Kind: "task.result", AgentID: "a-1", TaskID: "t-1",
		Data: map[string]any{"code": 0}})

	select {
	case body := <-received:
		var got map[string]any
		if err := json.Unmarshal(body, &got); err != nil {
			t.Fatalf("the webhook body is not JSON: %v (%s)", err, body)
		}
		if got["rule"] != "done-hook" || got["event"] != "task.result" ||
			got["agent_id"] != "a-1" || got["task_id"] != "t-1" {
			t.Fatalf("the webhook body: %s", body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the webhook never fired")
	}
}

// A webhook that refuses every delivery is logged and forgotten: the next
// alert is still attempted, and Emit never waits for the answer.
func TestADeafWebhookDoesNotStopTheAlerts(t *testing.T) {
	hits := make(chan struct{}, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- struct{}{}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	h := newHub(t)
	h.SetAlertRules([]config.AlertRule{
		{Name: "deaf", Event: "task.result", Webhook: srv.URL},
	}, "test")
	h.Emit(hub.Event{Kind: "task.result", AgentID: "a-1", TaskID: "t-2"})
	h.Emit(hub.Event{Kind: "task.result", AgentID: "a-1", TaskID: "t-3"})

	for i := 0; i < 2; i++ {
		select {
		case <-hits:
		case <-time.After(5 * time.Second):
			t.Fatalf("only %d of 2 deliveries were attempted", i)
		}
	}
}
