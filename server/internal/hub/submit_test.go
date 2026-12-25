package hub_test

// The gate every task goes through, and the two rules that stop a task before a
// beacon ever sees it: a burned agent accepts no work, and a quiet window accepts
// none either.
//
// These came out of a test of the store, which showed that the store's Claim does
// not refuse a panicked agent -- the claim is the operator's lock, and an
// operator may still look at the work of a burned host.  So the refusal is here,
// at the moment work is submitted, and it had no test either.

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// anAgent puts an agent in the store of the hub, with the capability the tests
// submit.
func anAgent(t *testing.T, h *hub.Hub, caps []string) {
	t.Helper()
	h.Store().UpsertAgent(&store.Agent{
		ID: "a-1", Host: "db-01", OS: "linux", Arch: "amd64",
		State: store.StateOnline, Caps: caps,
	})
}

// TestAHealthyAgentTakesWork is the control: the gate is not closed for
// everyone.
func TestAHealthyAgentTakesWork(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	task, err := h.SubmitTask("a-1", "triage", nil)
	if err != nil {
		t.Fatalf("a healthy agent was refused: %v", err)
	}
	if task == nil || task.State != store.TaskQueued {
		t.Fatalf("the task: %+v", task)
	}
}

// TestAPanickedAgentTakesNoWork.  The operator said the engagement is over: a
// beacon that wakes up later must not pick up what was queued in the meantime,
// and the error names the agent and the reason.
func TestAPanickedAgentTakesNoWork(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	h.Store().SetPanicked("a-1", true)

	_, err := h.SubmitTask("a-1", "triage", nil)
	if err == nil {
		t.Fatal("a panicked agent took work")
	}
	if !strings.Contains(err.Error(), "panicked") {
		t.Fatalf("the error does not say that the agent was burned: %v", err)
	}
	// And nothing was queued on the way to the refusal: a refused task that
	// still sits in the queue is a task the next check-in delivers.
	if n := h.Store().QueuedCount("a-1"); n != 0 {
		t.Fatalf("a refused task was queued: %d", n)
	}
	// Lifting the panic lets the work through, because the burn is a decision
	// and decisions can be taken back.
	h.Store().SetPanicked("a-1", false)
	if _, err := h.SubmitTask("a-1", "triage", nil); err != nil {
		t.Fatalf("work after the panic was lifted: %v", err)
	}
}

// TestAQuietWindowTakesNoWork.  The quiet window is the operator saying "not
// now": the work is refused with the moment it ends, because an operator who is
// told "quiet" and not "until when" has to guess.
func TestAQuietWindowTakesNoWork(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	h.SetQuiet(true, time.Now().Add(5*time.Minute))

	_, err := h.SubmitTask("a-1", "triage", nil)
	if err == nil {
		t.Fatal("a task was submitted during a quiet window")
	}
	if !errors.Is(err, hub.ErrQuiet) {
		t.Fatalf("the error is not the quiet one: %v", err)
	}
	if !strings.Contains(err.Error(), "until") {
		t.Fatalf("the error does not say when the window ends: %v", err)
	}
}

// TestAnAgentThatCannotDoTheWorkIsToldSo.  The capabilities travel with the
// hello: a task kind the beacon did not declare is a task that fails on the
// host, and the operator learns it now rather than at the next check-in.
func TestAnAgentThatCannotDoTheWorkIsToldSo(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	_, err := h.SubmitTask("a-1", "forensics.wipe", nil)
	if err == nil {
		t.Fatal("a kind the agent cannot do was submitted")
	}
	if !strings.Contains(err.Error(), "does not support") {
		t.Fatalf("the error: %v", err)
	}
	// An agent that declared nothing is an agent built before the hello
	// carried capabilities, and the rule is that it is trusted with
	// everything: a beacon that cannot do a kind fails the task and says so,
	// while a beacon refused every task it could do is a host the operator
	// cannot use.  This is a decision, and it is pinned here so a change to
	// it is a change someone made on purpose.
	h.Store().UpsertAgent(&store.Agent{ID: "a-2", Host: "web-01"})
	if _, err := h.SubmitTask("a-2", "shell", nil); err != nil {
		t.Fatalf("an agent that declared no capabilities was refused: %v", err)
	}
}

// TestAnUnknownAgentOrAKindlessTaskIsRefused, with the error that says which.
func TestAnUnknownAgentOrAKindlessTaskIsRefused(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	if _, err := h.SubmitTask("ghost", "triage", nil); !errors.Is(err, hub.ErrNoSuchAgent) {
		t.Fatalf("an unknown agent: %v", err)
	}
	if _, err := h.SubmitTask("a-1", "", nil); err == nil {
		t.Fatal("a task with no kind was submitted")
	}
}

// TestTheBacklogLimit.  A beacon that stopped checking in must not accumulate
// work without bound: the queue of one agent is capped, and the refusal says
// how many are there.
func TestTheBacklogLimit(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell", "triage"})
	limit := config.DefaultMaxQueuedTasks
	if limit <= 0 {
		t.Skip("this server has no per-agent queue limit")
	}
	for i := 0; i < limit; i++ {
		if _, err := h.SubmitTask("a-1", "triage", nil); err != nil {
			t.Fatalf("task %d of %d: %v", i+1, limit, err)
		}
	}
	_, err := h.SubmitTask("a-1", "triage", nil)
	if err == nil {
		t.Fatal("the queue took one more task than its limit")
	}
	if !strings.Contains(err.Error(), "limit") {
		t.Fatalf("the error does not say what the bound is: %v", err)
	}
}

// TestATaskCanBeHeldUntilItsMoment.  A task with a not_before in the future
// sits in the queue: the delivery batch passes it by without dropping it,
// so work can be queued for a window that has not opened yet.  One whose
// moment has already come is delivered as usual.
func TestATaskCanBeHeldUntilItsMoment(t *testing.T) {
	h := newHub(t)
	anAgent(t, h, []string{"shell"})
	held, err := h.SubmitTaskWithLimits("a-1", "shell", nil, time.Time{}, 0,
		time.Now().UTC().Add(time.Hour))
	if err != nil {
		t.Fatalf("submit held: %v", err)
	}
	if got := h.NextTasks("a-1", 10); len(got) != 0 {
		t.Fatalf("the held task was delivered early: %v", got)
	}
	due, err := h.SubmitTaskWithLimits("a-1", "shell", nil, time.Time{}, 0,
		time.Now().UTC().Add(-time.Hour))
	if err != nil {
		t.Fatalf("submit due: %v", err)
	}
	found := false
	for _, task := range h.NextTasks("a-1", 10) {
		if task.ID == due.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("the due task was not delivered (held: %s)", held.ID)
	}
}
