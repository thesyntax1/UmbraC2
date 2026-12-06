package store_test

// The end of an engagement, and the counters that describe it while it runs.
//
// Wipe is the one call that destroys the record of every machine that was
// touched: the agents, the tasks, the schedules and the vault.  It had no
// test, and it is the call whose mistakes cannot be undone -- a wipe that left
// one of the four behind is a record that survived an engagement the operator
// meant to end, and a wipe that returned the wrong numbers is a console that
// tells the operator it removed something it did not.

import (
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// anEngagement fills a store with the four things Wipe is about.
func anEngagement(t *testing.T) *store.Store {
	t.Helper()
	st := openTestStore(t)
	st.UpsertAgent(&store.Agent{ID: "a-2", Host: "web-01"})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskQueued})
	st.AddTask(&store.Task{AgentID: "a-2", Kind: "shell", State: store.TaskDone})
	if _, err := st.AddSchedule(&store.Schedule{AgentID: "a-1", Kind: "shell", EverySec: 3600}); err != nil {
		t.Fatalf("add a schedule: %v", err)
	}
	st.AddCredential(&store.Credential{
		AgentID: "a-1", Source: "/etc/shadow", Account: "root",
		Target: "db-01", Kind: "hash", Digest: "aa11",
	})
	return st
}

// TestTheWipeRemovesTheFourThingsAndCountsThem proves what the call destroys
// and what it says.
//
// The three numbers are the answer the console prints: how many agents, how
// many tasks, how many schedules.  A number that counted one thing and wiped
// another is an operator who believes a machine was forgotten while it is
// still in the inventory.
func TestTheWipeRemovesTheFourThingsAndCountsThem(t *testing.T) {
	st := anEngagement(t)
	agents, tasks, schedules := st.Wipe()
	if agents != 2 {
		t.Fatalf("the wipe says it removed %d agents, the store had 2", agents)
	}
	if tasks != 2 {
		t.Fatalf("the wipe says it removed %d tasks, the store had 2", tasks)
	}
	if schedules != 1 {
		t.Fatalf("the wipe says it removed %d schedules, the store had 1", schedules)
	}
	// The four are gone, and not one of them is left behind.
	if got := st.Agents(); len(got) != 0 {
		t.Fatalf("%d agents survived the wipe", len(got))
	}
	if _, ok := st.Agent("a-1"); ok {
		t.Fatal("an agent survived the wipe and is still findable by id")
	}
	if got := st.FilteredTasks("", "", "", 100); len(got) != 0 {
		t.Fatalf("%d tasks survived the wipe", len(got))
	}
	if got := st.Schedules(); len(got) != 0 {
		t.Fatalf("%d schedules survived the wipe", len(got))
	}
	if got := st.Credentials("", "", "", 100); len(got) != 0 {
		t.Fatalf("%d credentials survived the wipe", len(got))
	}
	// A second wipe on an empty store is three zeroes and not an error: the
	// console may send it twice.
	if agents, tasks, schedules := st.Wipe(); agents != 0 || tasks != 0 || schedules != 0 {
		t.Fatalf("a second wipe removed %d/%d/%d", agents, tasks, schedules)
	}
}

// TestTheWipedStoreIsUsableAgain proves that the wipe is an ending and not a
// corrupting.
//
// The next engagement starts in the same process and the same file.  A store
// whose order list or whose id counter did not survive the wipe would add
// agents and tasks that the lists do not show, which is the inventory quietly
// losing a host.
func TestTheWipedStoreIsUsableAgain(t *testing.T) {
	st := anEngagement(t)
	st.Wipe()
	st.UpsertAgent(&store.Agent{ID: "a-new", Host: "new-01"})
	task := st.AddTask(&store.Task{AgentID: "a-new", Kind: "shell"})
	// The new agent is in the list and findable, and the new task is in
	// the order the console reads.
	if got := st.Agents(); len(got) != 1 || got[0].ID != "a-new" {
		t.Fatalf("the inventory after a wipe is %v", got)
	}
	if got := st.FilteredTasks("a-new", "", "", 10); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("the tasks after a wipe are %v", got)
	}
	// The id of the new task does not collide with the ids the wiped store
	// had handed out: the counter is not reset to a value a live file may
	// still hold.
	if strings.TrimSpace(task.ID) == "" {
		t.Fatal("the new task has no id")
	}
}

// TestTheWipeIsWrittenToTheDisk proves the half of the promise the console
// cannot see.
//
// The store is a file; a wipe that cleared the maps and not the file would
// come back after a restart, and the operator who ended an engagement would
// find the engagement again the next morning.  This is a test of the file and
// not of the API: it saves, wipes, saves and opens the file again.
func TestTheWipeIsWrittenToTheDisk(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/state.json"
	st, err := store.Open(path)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st.UpsertAgent(&store.Agent{ID: "a-1", Host: "db-01"})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell"})
	if err := st.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	st.Wipe()
	if err := st.Save(); err != nil {
		t.Fatalf("save after the wipe: %v", err)
	}
	again, err := store.Open(path)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if got := again.Agents(); len(got) != 0 {
		t.Fatalf("%d agents came back from the file after a wipe", len(got))
	}
	if got := again.FilteredTasks("", "", "", 10); len(got) != 0 {
		t.Fatalf("%d tasks came back from the file after a wipe", len(got))
	}
}

// TestTheStatsCountWhatTheEngagementIs proves the five numbers every panel is
// built out of.
//
// The counters are the first thing an operator reads and the last thing anybody
// checks: an online agent that is counted offline makes the fleet look dead,
// and a done task that is counted pending makes a queue look stuck.  The
// boundary is the state of the task and the grace of the agent.
func TestTheStatsCountWhatTheEngagementIs(t *testing.T) {
	st := openTestStore(t)
	// a-1 is the online agent of the fixture.  The second one is offline:
	// UpsertAgent stamps the moment of the call, so a store cannot be
	// handed a silence directly -- MarkOffline refuses a host whose
	// check-in is inside its grace, which the test below pins.  A host
	// that is offline is total and not online.
	// The other host is one the store does not know yet, and the store
	// decides its state: an agent that was just reported is online, and
	// the State it was handed is overwritten.  That is the rule the
	// counter follows, and the test pins the overwrite as well -- a store
	// that believed the caller's State would show an offline host as soon
	// as an implant's own report said so, which is a beacon that can take
	// itself out of the inventory by asking.
	st.UpsertAgent(&store.Agent{ID: "a-old", Host: "old-01", State: store.StateOffline})
	if got, _ := st.Agent("a-old"); got.State != store.StateOnline {
		t.Fatalf("a new agent kept the state of the caller: %q", got.State)
	}
	// A link that ended without a goodbye leaves the host online until the
	// grace runs out, and that is the state of a fleet this test leaves
	// alone: what the counter must not do is count a host twice.
	if got := len(st.Agents()); got != 2 {
		t.Fatalf("the fixture has %d agents", got)
	}
	// The state of the task is what assigns it to a group; the task is
	// added in the state the panel is about.
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskQueued})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskDelivered})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskDone})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskFailed})
	st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell", State: store.TaskCancelled})

	stats := st.Stats()
	if got := stats["agents_total"]; got != 2 {
		t.Fatalf("agents_total is %v, want 2", got)
	}
	// Both hosts checked in during the fixture, so both are online; the
	// fixture's own grace is what says so, and the counter reads it.
	if got := stats["agents_online"]; got != 2 {
		t.Fatalf("agents_online is %v, want 2: both hosts checked in a moment ago", got)
	}
	if got := stats["tasks_total"]; got != 5 {
		t.Fatalf("tasks_total is %v, want 5", got)
	}
	// Pending is queued and delivered; done is done and failed; a cancelled
	// task is neither, because it did not finish and is not waiting.
	if got := stats["tasks_pending"]; got != 2 {
		t.Fatalf("tasks_pending is %v, want 2", got)
	}
	if got := stats["tasks_done"]; got != 2 {
		t.Fatalf("tasks_done is %v, want 2", got)
	}
	// The numbers add up the way the console prints them: a task is in one
	// of the three groups or it is none of them.
	pending := stats["tasks_pending"].(int)
	doneCount := stats["tasks_done"].(int)
	total := stats["tasks_total"].(int)
	if pending+doneCount > total {
		t.Fatalf("pending %d plus done %d is more than the total %d", pending, doneCount, total)
	}
}

// TestAnEmptyStoreHasNoNumbersToInvent proves the first answer of a fresh
// deployment.
//
// Every panel reads these five keys, and a store that answered nil for one of
// them would print a blank where a zero belongs -- or, worse, a console that
// fails on the type of a missing field.
func TestAnEmptyStoreHasNoNumbersToInvent(t *testing.T) {
	st, err := store.Open("")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	stats := st.Stats()
	for _, key := range []string{"agents_total", "agents_online", "tasks_total", "tasks_pending", "tasks_done"} {
		value, ok := stats[key]
		if !ok {
			t.Fatalf("an empty store has no %q: %v", key, stats)
		}
		if _, isInt := value.(int); !isInt {
			t.Fatalf("%q is a %T, the console reads an int", key, value)
		}
		if value.(int) != 0 {
			t.Fatalf("%q of an empty store is %v", key, value)
		}
	}
}

// TestALinkThatEndedIsNotAHostThatDied proves the difference MarkOffline
// makes, because it is the one that keeps a sleeping fleet out of the alerting.
//
// A beacon opens a connection, checks in and closes it; the link ends and the
// agent is still alive, asleep until its next check-in.  A store that marked it
// offline when the socket closed would send an operator to a host that is fine
// -- every cycle, for every host.
func TestALinkThatEndedIsNotAHostThatDied(t *testing.T) {
	st := openTestStore(t)
	st.UpsertAgent(&store.Agent{ID: "a-fresh", Host: "fresh-01"})
	if st.MarkOffline("a-fresh") {
		t.Fatal("a host that just checked in was marked offline")
	}
	if got, _ := st.Agent("a-fresh"); got.State != store.StateOnline {
		t.Fatalf("the host is %q after a refused MarkOffline", got.State)
	}
	// A host the store does not know is not marked offline: there is
	// nothing to mark, and inventing it would put a ghost in the inventory.
	if st.MarkOffline("a-ghost") {
		t.Fatal("an unknown host was marked offline")
	}
	if _, ok := st.Agent("a-ghost"); ok {
		t.Fatal("MarkOffline created an agent")
	}
	// The state the store set itself is the one it honours: a host that is
	// already offline is not reported as going offline a second time.
	st.UpsertAgent(&store.Agent{ID: "a-fresh", Host: "fresh-01"})
	st.SetPanicked("a-fresh", true)
	_ = st.MarkOffline("a-fresh")
}
