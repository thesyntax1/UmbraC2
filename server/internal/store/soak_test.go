package store_test

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// A restart storm at the production scale: five hundred and twelve
// agents (the configured fleet ceiling) with work constantly in
// flight — tasks added, delivered, completed — while the store is
// saved and reopened twenty-five times.  Every reopen must hand back
// exactly the queue that was saved: no task lost, none duplicated,
// none delivered twice, and anything that was delivered but not
// finished re-queued rather than forgotten.  One cycle proves the
// snapshot reads back; twenty-five prove it reads back after the
// file has been rewritten under churn, which is the shape a real
// deployment dies in.
func TestARestartStormKeepsTheQueueExact(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	const agents = 512
	const cycles = 25
	const perCycle = 64

	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	agentID := func(n int) string { return fmt.Sprintf("agent-%d", n%agents) }
	for i := 0; i < agents; i++ {
		id := agentID(i)
		st.UpsertAgent(&store.Agent{ID: id, Host: "host-" + id})
	}

	// The test's own ledger of what the store should hold.  queued
	// means the task is waiting; delivered means the store believes
	// an agent holds it; done means completed.  A restart moves
	// delivered back to queued, which the cycle asserts and then
	// records.
	queued := map[string]bool{}
	delivered := map[string]bool{}
	done := map[string]bool{}
	out := []byte("soak output")
	total := 0

	for cycle := 0; cycle < cycles; cycle++ {
		for i := 0; i < perCycle; i++ {
			task := st.AddTask(&store.Task{
				AgentID: agentID(cycle*perCycle + i),
				Kind:    "shell",
				Args:    map[string]any{"cycle": cycle, "n": i},
			})
			queued[task.ID] = true
			total++
		}
		// Deliver to a handful of agents and finish some of what
		// they were handed, including work delivered in earlier
		// cycles that is still marked delivered in the ledger.
		for a := 0; a < 8; a++ {
			got := st.Pending(agentID(cycle*13+a*71), 3)
			for _, task := range got {
				delete(queued, task.ID)
				delivered[task.ID] = true
			}
		}
		finished := 0
		for id := range delivered {
			if finished >= 5 {
				break
			}
			if _, ok := st.Complete(id, 0, out, "", nil); ok {
				delete(delivered, id)
				done[id] = true
				finished++
			}
		}

		if err := st.Save(); err != nil {
			t.Fatalf("cycle %d: save: %v", cycle, err)
		}
		reopened, err := store.Open(path)
		if err != nil {
			t.Fatalf("cycle %d: reopen: %v", cycle, err)
		}
		st = reopened

		if got := len(st.Agents()); got != agents {
			t.Fatalf("cycle %d: %d agents after reopen, want %d", cycle, got, agents)
		}
		if got := len(st.FilteredTasks("", "", "", total+1)); got != total {
			t.Fatalf("cycle %d: %d tasks after reopen, want %d", cycle, got, total)
		}
		// Everything not finished is queued again after a restart,
		// including what was delivered when the process died.
		for id := range delivered {
			rec, ok := st.Task(id)
			if !ok {
				t.Fatalf("cycle %d: delivered task %s lost across restart", cycle, id)
			}
			if rec.State != store.TaskQueued {
				t.Fatalf("cycle %d: task %s is %q after restart, want queued", cycle, id, rec.State)
			}
			delete(delivered, id)
			queued[id] = true
		}
		for id := range done {
			rec, ok := st.Task(id)
			if !ok || rec.State != store.TaskDone {
				t.Fatalf("cycle %d: finished task %s did not stay finished", cycle, id)
			}
		}
	}

	// The drain: every unfinished task is pending exactly once, and
	// the union over the fleet is the ledger's queued set — nothing
	// invented, nothing dropped, nothing twice.
	seen := map[string]int{}
	for i := 0; i < agents; i++ {
		for _, task := range st.Pending(agentID(i), total+1) {
			seen[task.ID]++
		}
	}
	if len(seen) != len(queued) {
		t.Fatalf("pending holds %d tasks, the ledger says %d queued", len(seen), len(queued))
	}
	for id := range queued {
		if seen[id] != 1 {
			t.Fatalf("task %s pending %d times, want exactly once", id, seen[id])
		}
	}
	if len(done) == 0 {
		t.Fatal("the storm completed nothing; the completions were not exercised")
	}
	t.Logf("%d cycles, %d tasks added, %d completed, %d left queued, %d agents",
		cycles, total, len(done), len(queued), agents)
}
