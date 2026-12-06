package store_test

// The records a beacon reports about the machine it runs on: the persistence it
// installed, the posture it sees, the tags the operator gave it, the routes of
// the pivot, and the vault.
//
// These are the fields the file of a host is built from, and none of them had a
// test.  The store is the thing the whole server reads, so a setter that drops a
// field is a page that is wrong for the rest of the engagement -- and a setter
// that keeps a pointer is a record two goroutines can change at once.

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// openTestStore is a store with one agent, with no file behind it.
func openTestStore(t *testing.T) *store.Store {
	t.Helper()
	st, err := store.Open("")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	st.UpsertAgent(&store.Agent{ID: "a-1", Host: "db-01", OS: "linux", Arch: "amd64"})
	return st
}

// TestThePersistenceOfABeaconIsKept, entry by entry.
func TestThePersistenceOfABeaconIsKept(t *testing.T) {
	st := openTestStore(t)
	entries := []store.PersistEntry{
		{Technique: "systemd.user", Location: "~/.config/systemd/user/x.service",
			State: "installed", Trigger: "logon"},
		{Technique: "cron.d", Location: "/etc/cron.d/x", State: "broken"},
	}
	if !st.SetPersistence("a-1", entries) {
		t.Fatal("the persistence of a known agent was refused")
	}
	got := st.Persistence("a-1")
	if len(got) != 2 {
		t.Fatalf("the entries: %d", len(got))
	}
	if got[0].Technique != "systemd.user" || got[1].State != "broken" {
		t.Fatalf("the entries that came back: %+v", got)
	}
	// An agent the store does not know is refused rather than created: a
	// record with no agent is a host that appears in the inventory by
	// accident.
	if st.SetPersistence("ghost", entries) {
		t.Fatal("the persistence of an unknown agent was accepted")
	}
}

// TestThePersistenceOfOneAgentIsNotAnothers.
func TestThePersistenceOfOneAgentIsNotAnothers(t *testing.T) {
	st := openTestStore(t)
	st.UpsertAgent(&store.Agent{ID: "a-2", Host: "web-01"})
	st.SetPersistence("a-1", []store.PersistEntry{{Technique: "cron.d"}})
	if got := st.Persistence("a-2"); len(got) != 0 {
		t.Fatalf("the second agent has the first one's persistence: %+v", got)
	}
}

// TestThePersistenceOfABeaconIsNotTheStores.
//
// The caller is a beacon's report, read out of a meta map.  A slice kept by
// reference is a slice the caller -- or the map it came from -- can write after
// the store has recorded it, and the record then changes with no event, no save
// and no lock.
func TestThePersistenceOfABeaconIsNotTheStores(t *testing.T) {
	st := openTestStore(t)
	entries := []store.PersistEntry{{Technique: "cron.d", State: "installed"}}
	st.SetPersistence("a-1", entries)
	entries[0].State = "broken"
	entries[0].Technique = "changed"
	if got := st.Persistence("a-1"); got[0].State != "installed" || got[0].Technique != "cron.d" {
		t.Fatalf("the store kept the caller's slice: %+v", got)
	}
	// And the copy the getter hands out is the getter's.
	got := st.Persistence("a-1")
	got[0].State = "changed again"
	if again := st.Persistence("a-1"); again[0].State != "installed" {
		t.Fatalf("the getter handed out the store's slice: %+v", again)
	}
}

// TestThePostureOfABeaconIsACopy.
//
// SetPosture takes a pointer, and the caller (the hub, reading a frame) may reuse
// it.  A record kept by pointer is a posture that changes when a frame is reused,
// and Posture hands out a copy for the same reason in the other direction.
func TestThePostureOfABeaconIsACopy(t *testing.T) {
	st := openTestStore(t)
	entry := &store.PostureEntry{Label: "production server", Virtual: false, Lab: false}
	if !st.SetPosture("a-1", entry) {
		t.Fatal("the posture of a known agent was refused")
	}
	entry.Label = "a lab"
	entry.Virtual = true
	got := st.Posture("a-1")
	if got == nil {
		t.Fatal("the posture was not kept")
	}
	if got.Label != "production server" || got.Virtual {
		t.Fatalf("the store kept the caller's pointer: %+v", got)
	}
	got.Label = "changed"
	if again := st.Posture("a-1"); again.Label != "production server" {
		t.Fatalf("the getter handed out the store's pointer: %+v", again)
	}
}

// TestNoPostureIsNotAPostureOfNothing.
//
// A beacon that stops reporting the posture leaves the last one, because the
// machine did not change; only an explicit nil clears it, and a cleared posture
// is nil rather than a zero record that reads as "a host with no label".
func TestNoPostureIsNotAPostureOfNothing(t *testing.T) {
	st := openTestStore(t)
	if got := st.Posture("a-1"); got != nil {
		t.Fatalf("a host that never reported has a posture: %+v", got)
	}
	st.SetPosture("a-1", &store.PostureEntry{Label: "a server"})
	if !st.SetPosture("a-1", nil) {
		t.Fatal("clearing the posture was refused")
	}
	if got := st.Posture("a-1"); got != nil {
		t.Fatalf("a cleared posture is still there: %+v", got)
	}
	if st.SetPosture("ghost", &store.PostureEntry{Label: "x"}) {
		t.Fatal("the posture of an unknown agent was accepted")
	}
}

// TestTheTagsOfAHost.
//
// The tags are the operator's labels, and the store's rule is that a tag is
// trimmed, lower-cased, not empty, and not a duplicate: "Linux" and "linux" are
// one label, or the fleet filter shows two groups of the same machines.
func TestTheTagsOfAHost(t *testing.T) {
	st := openTestStore(t)
	if ok := st.SetTags("a-1", []string{"db", "  linux  ", "db", "", "LINUX", "prod"}, store.TagAdd); !ok {
		t.Fatal("adding the tags was refused")
	}
	a, ok := st.Agent("a-1")
	if !ok {
		t.Fatal("the agent")
	}
	got := a.Tags
	want := []string{"db", "linux", "prod"}
	if len(got) != len(want) {
		t.Fatalf("the tags: %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("the tags: %v, want %v", got, want)
		}
	}
	if !a.HasTag("prod") {
		t.Error("a tag that was set is not found")
	}
	if !a.HasTag("PROD") {
		t.Error("a tag is found only in the case it was written")
	}
	if a.HasTag("staging") {
		t.Error("a tag that was never set is found")
	}
	// Adding again is a union, not a second copy of everything.
	st.SetTags("a-1", []string{"db", "archived"}, store.TagAdd)
	if got := agentTags(t, st, "a-1"); len(got) != 4 {
		t.Fatalf("the tags after a second add: %v", got)
	}
	// Removing takes the named tags and leaves the rest.
	st.SetTags("a-1", []string{"db", "PROD"}, store.TagRemove)
	if got := agentTags(t, st, "a-1"); len(got) != 2 {
		t.Fatalf("the tags after a remove: %v", got)
	}
	// Setting replaces: the labels are not a union of everything the host
	// ever had.
	st.SetTags("a-1", []string{"Archived"}, store.TagSet)
	if got := agentTags(t, st, "a-1"); len(got) != 1 || got[0] != "archived" {
		t.Fatalf("the tags after a set: %v", got)
	}
	if st.SetTags("ghost", []string{"x"}, store.TagAdd) {
		t.Fatal("the tags of an unknown agent were accepted")
	}
}

// TestTheDeadLetterQueue.
//
// A task that failed too many times is not queued again: it may have run, and a
// task that may have run must not run a second time without a decision.  The
// queue is where it waits for that decision.
func TestTheDeadLetterQueue(t *testing.T) {
	st := openTestStore(t)
	task := st.AddTask(&store.Task{AgentID: "a-1", Kind: "wipe.survey"})
	if !st.DeadLetter(task.ID, "three attempts failed") {
		t.Fatal("a queued task could not be dead-lettered")
	}
	got := st.DeadTasks(0)
	if len(got) != 1 {
		t.Fatalf("the dead letter queue: %d tasks", len(got))
	}
	if got[0].State != store.TaskDead {
		t.Errorf("the state: %q", got[0].State)
	}
	if got[0].Err != "three attempts failed" {
		t.Errorf("the reason: %q", got[0].Err)
	}
	if got[0].Completed.IsZero() {
		t.Error("a dead task has no time")
	}
	// It is not queued any more, and it is not counted as work in flight.
	if n := st.QueuedCount("a-1"); n != 0 {
		t.Errorf("a dead task is still queued: %d", n)
	}
	// A dead task is not dead-lettered twice, and an unknown task is refused.
	if st.DeadLetter(task.ID, "again") {
		t.Error("a dead task was dead-lettered again")
	}
	if st.DeadLetter("no-such-task", "x") {
		t.Error("an unknown task was dead-lettered")
	}
	if st.DeadLetter("", "x") {
		t.Error("an empty id was dead-lettered")
	}
	// The limit is honoured, and the queue is the newest first.
	for i := 0; i < 5; i++ {
		other := st.AddTask(&store.Task{AgentID: "a-1", Kind: "triage"})
		st.DeadLetter(other.ID, "x")
	}
	if n := len(st.DeadTasks(2)); n != 2 {
		t.Errorf("the limit: %d tasks", n)
	}
}

// TestThePriorityOfATask, and its bounds: a priority of a thousand is not a
// priority, it is a caller that will win every queue it is in.
func TestThePriorityOfATask(t *testing.T) {
	st := openTestStore(t)
	task := st.AddTask(&store.Task{AgentID: "a-1", Kind: "triage"})
	for _, ok := range []int{-100, 0, 1, 100} {
		if !st.SetPriority(task.ID, ok) {
			t.Errorf("the priority %d was refused", ok)
		}
		if got, found := st.Task(task.ID); !found || got.Priority != ok {
			t.Errorf("the priority %d came back as %d", ok, got.Priority)
		}
	}
	for _, bad := range []int{-101, 101, 1 << 20} {
		if st.SetPriority(task.ID, bad) {
			t.Errorf("the priority %d was accepted", bad)
		}
	}
	if st.SetPriority("no-such-task", 1) {
		t.Error("an unknown task took a priority")
	}
}

// TestAPanickedAgentIsMarked, and the mark is what the hub refuses work on.
//
// The store does not refuse a claim on a panicked agent: the claim is the
// operator's lock on a task, and an operator may still look at the work of a
// burned host.  The refusal is in the hub, at the moment a task is submitted --
// see the hub's own test, which is the rule this field exists for.
func TestAPanickedAgentIsMarked(t *testing.T) {
	st := openTestStore(t)
	if !st.SetPanicked("a-1", true) {
		t.Fatal("the panic was refused")
	}
	if a, ok := st.Agent("a-1"); !ok || !a.Panicked {
		t.Fatalf("the agent is not marked: %+v", a)
	}
	// The mark survives a round trip through the file, because the server
	// that restarts must not forget that it burned a host.
	path := t.TempDir() + "/state.json"
	saved, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	saved.UpsertAgent(&store.Agent{ID: "a-1", Host: "db-01"})
	saved.SetPanicked("a-1", true)
	if err := saved.Save(); err != nil {
		t.Fatal(err)
	}
	reopened, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if a, ok := reopened.Agent("a-1"); !ok || !a.Panicked {
		t.Fatalf("the panic was forgotten by a restart: %+v", a)
	}
	if !st.SetPanicked("a-1", false) {
		t.Fatal("the panic could not be lifted")
	}
	if a, _ := st.Agent("a-1"); a.Panicked {
		t.Fatal("the panic was not lifted")
	}
	if st.SetPanicked("ghost", true) {
		t.Fatal("an unknown agent was panicked")
	}
}

// TestTheRoutesOfAPivotAreKept, and the record of one host is not another's.
func TestTheRoutesOfAPivotAreKept(t *testing.T) {
	st := openTestStore(t)
	if ok := st.SetRoute("a-1", &store.TransportPolicy{
		Primary: "https", Fallback: []string{"dns", "mail"}, Front: "cdn.example"},
	); !ok {
		t.Fatal("a route was refused")
	}
	route, ok := st.Route("a-1")
	if !ok {
		t.Fatal("the route was not kept")
	}
	if route.Primary != "https" || route.Front != "cdn.example" {
		t.Fatalf("the route: %+v", route)
	}
	if len(route.Fallback) != 2 {
		t.Fatalf("the fallback: %v", route.Fallback)
	}
	// An agent without a route is told apart from one with an empty policy:
	// the second value is the answer to "did the operator say anything".
	if _, ok := st.Route("a-2"); ok {
		t.Fatal("an agent that never had a route has one")
	}
	st.UpsertAgent(&store.Agent{ID: "a-2", Host: "web-01"})
	routes := st.Routes()
	if len(routes) != 1 || routes["a-1"].Primary != "https" {
		t.Fatalf("the routes: %+v", routes)
	}
	if st.SetRoute("ghost", &store.TransportPolicy{Primary: "dns"}) {
		t.Fatal("the route of an unknown agent was accepted")
	}
}

// TestTheVaultCountsAndFilters, and a record read out of it is a copy.
func TestTheVaultCountsAndFilters(t *testing.T) {
	st := openTestStore(t)
	rec := st.AddCredential(&store.Credential{
		AgentID: "a-1", Kind: "password", Account: "svc_backup",
		Secret: "hunter2", Target: "db-01",
	})
	if rec.ID == "" {
		t.Fatal("a credential with no id was stored")
	}
	if rec.Collected.IsZero() {
		t.Fatal("a credential with no time was stored")
	}
	// The record is stored and handed back as copies.
	rec.Secret = "changed"
	if got := st.Credentials("a-1", "", "", 0); len(got) != 1 || got[0].Secret != "hunter2" {
		t.Fatalf("the vault kept the caller's record: %+v", got)
	}
	st.AddCredential(&store.Credential{AgentID: "a-2", Kind: "key", Account: "root"})
	if n := st.CredentialCount(); n != 2 {
		t.Fatalf("the vault holds %d records", n)
	}
	// The filters are the ones an operator uses.
	if got := st.Credentials("a-2", "", "", 0); len(got) != 1 || got[0].Account != "root" {
		t.Fatalf("the host filter: %+v", got)
	}
	if got := st.Credentials("", "password", "", 0); len(got) != 1 {
		t.Fatalf("the kind filter: %+v", got)
	}
	if got := st.Credentials("", "", "backup", 0); len(got) != 1 || got[0].Account != "svc_backup" {
		t.Fatalf("the search over the account: %+v", got)
	}
	if got := st.Credentials("", "", "nobody", 0); len(got) != 0 {
		t.Fatalf("a search that matches nothing: %+v", got)
	}
	if got := st.Credentials("", "", "", 1); len(got) != 1 {
		t.Fatalf("the limit: %+v", got)
	}
}

// TestAFailedTaskCanBeReadAndAppendedTo.  A long task streams its output; the
// store appends to the buffer the operator reads, and a failure keeps the reason.
func TestAFailedTaskCanBeReadAndAppendedTo(t *testing.T) {
	st := openTestStore(t)
	task := st.AddTask(&store.Task{AgentID: "a-1", Kind: "shell"})
	if _, err := st.Claim(task.ID, "alice"); err != nil {
		t.Fatalf("the task could not be claimed: %v", err)
	}
	if _, ok := st.AppendOutput(task.ID, []byte("line one\n")); !ok {
		t.Fatal("the first append was refused")
	}
	st.AppendOutput(task.ID, []byte("line two\n"))
	got, ok := st.Task(task.ID)
	if !ok {
		t.Fatal("the task")
	}
	if !strings.Contains(string(got.Output), "line one") ||
		!strings.Contains(string(got.Output), "line two") {
		t.Fatalf("the output: %q", got.Output)
	}
	if !st.FailTask(task.ID, "the host refused") {
		t.Fatal("the failure was refused")
	}
	got, _ = st.Task(task.ID)
	if got.State != store.TaskFailed || got.Err != "the host refused" {
		t.Fatalf("the failed task: %+v", got)
	}
	if st.FailTask("no-such-task", "x") {
		t.Error("an unknown task failed")
	}
	if _, ok := st.AppendOutput("no-such-task", []byte("x")); ok {
		t.Error("an unknown task took output")
	}
}

// TestTheQueueOfOneHostIsNotTheHistory.  QueuedCount is the backlog, not the
// archive: a host with a hundred finished tasks owes nothing.
func TestTheQueueOfOneHostIsNotTheHistory(t *testing.T) {
	st := openTestStore(t)
	var ids []string
	for i := 0; i < 3; i++ {
		ids = append(ids, st.AddTask(&store.Task{AgentID: "a-1", Kind: "triage"}).ID)
	}
	if n := st.QueuedCount("a-1"); n != 3 {
		t.Fatalf("the queue: %d", n)
	}
	for _, id := range ids {
		if _, err := st.Claim(id, "alice"); err != nil {
			t.Fatalf("claim %s: %v", id, err)
		}
		if _, ok := st.Complete(id, 0, []byte("done"), "", nil); !ok {
			t.Fatalf("complete %s", id)
		}
	}
	if n := st.QueuedCount("a-1"); n != 0 {
		t.Fatalf("the queue after the work: %d", n)
	}
	if n := st.InFlight("a-1"); n != 0 {
		t.Fatalf("the work in flight: %d", n)
	}
	if n := st.QueuedCount("a-2"); n != 0 {
		t.Fatalf("one host's queue is another's: %d", n)
	}
}

// TestARecordIsNotChangedUnderALock.  Two goroutines writing the same record at
// once must not tear it: this is the race the race detector was built for, and
// the store's mutex is the only thing that prevents it.
func TestARecordIsNotChangedUnderALock(t *testing.T) {
	st := openTestStore(t)
	task := st.AddTask(&store.Task{AgentID: "a-1", Kind: "triage"})
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			st.AppendOutput(task.ID, []byte("x"))
			st.SetPriority(task.ID, i%200-100)
			_, _ = st.Task(task.ID)
			_ = st.DeadTasks(0)
		}(i)
	}
	wg.Wait()
	got, ok := st.Task(task.ID)
	if !ok || len(got.Output) != 16 {
		t.Fatalf("the output after sixteen appends: %d bytes", len(got.Output))
	}
}

var _ = time.Now

// agentTags reads the tags of an agent, failing the test if it is gone.
func agentTags(t *testing.T, st *store.Store, id string) []string {
	t.Helper()
	a, ok := st.Agent(id)
	if !ok {
		t.Fatalf("no agent %q", id)
	}
	return a.Tags
}

// newQueuedTask queues a task for a-1 and gives back its id.
func newQueuedTask(t *testing.T, st *store.Store) string {
	t.Helper()
	return st.AddTask(&store.Task{AgentID: "a-1", Kind: "triage"}).ID
}

// TestTheMergeIsByTechniqueAndNotAUnionOfEveryReport proves the four rules of
// the merge, which is the one place where two writers -- the beacon and the
// operator -- meet in the same record.
//
// The report is the truth: it is the only side that knows what is on the
// machine.  The label is the operator's: the beacon does not know it and would
// erase it with every check-in.  A technique the report no longer names is
// gone, or an uninstalled entry lives for ever in the coverage the operator
// reads.  And a report that names one technique twice is one entry.
func TestTheMergeIsByTechniqueAndNotAUnionOfEveryReport(t *testing.T) {
	st := openTestStore(t)
	// The beacon reports two techniques and the record carries the label
	// the operator gave one of them.  The label travels in the record: the
	// store has no separate field for it, which is why a report that
	// overwrote the entry would overwrite the label with it.
	st.SetPersistence("a-1", []store.PersistEntry{
		{Technique: "systemd.user", Name: "the service of the beacon",
			State: "installed", Location: "~/.config/systemd/user/x.service"},
		{Technique: "cron.d", State: "installed", Location: "/etc/cron.d/x"},
	})

	// The next report carries the same two techniques with new facts and no
	// labels at all: the facts are the beacon's, the label stays.
	if !st.SetPersistence("a-1", []store.PersistEntry{
		{Technique: "systemd.user", State: "broken", Location: "~/.config/systemd/user/x.service"},
		{Technique: "cron.d", State: "installed", Location: "/etc/cron.d/x", Detail: "changed"},
	}) {
		t.Fatal("the second report was refused")
	}
	got := st.Persistence("a-1")
	if len(got) != 2 {
		t.Fatalf("the record holds %d entries", len(got))
	}
	if got[0].Name != "the service of the beacon" {
		t.Fatalf("the label of the operator was erased by a report: %+v", got[0])
	}
	if got[0].State != "broken" {
		t.Fatalf("the state of the beacon was overruled by the label: %+v", got[0])
	}

	// A report that no longer names the cron entry means the entry is gone:
	// the merge is by technique within the report and not a union across
	// reports.
	st.SetPersistence("a-1", []store.PersistEntry{
		{Technique: "systemd.user", State: "installed", Location: "~/.config/systemd/user/x.service"},
	})
	got = st.Persistence("a-1")
	if len(got) != 1 || got[0].Technique != "systemd.user" {
		t.Fatalf("an entry the beacon stopped reporting stayed in the record: %+v", got)
	}

	// One technique twice in one report is one entry, and the first one is
	// the one that was reported first.
	st.SetPersistence("a-1", []store.PersistEntry{
		{Technique: "registry.run", State: "installed", Location: "HKCU\\...\\Run"},
		{Technique: "registry.run", State: "broken", Location: "HKCU\\...\\RunElsewhere"},
	})
	got = st.Persistence("a-1")
	if len(got) != 1 {
		t.Fatalf("a report that named one technique twice became %d entries", len(got))
	}
	if got[0].State != "installed" || got[0].Location != "HKCU\\...\\Run" {
		t.Fatalf("the second copy of a technique won: %+v", got[0])
	}

	// An empty report is an empty record and not a refusal: a host with no
	// persistence is a host the operator has to install one on.
	if !st.SetPersistence("a-1", nil) {
		t.Fatal("an empty report was refused")
	}
	if got := st.Persistence("a-1"); len(got) != 0 {
		t.Fatalf("an empty report left %d entries behind", len(got))
	}
}
