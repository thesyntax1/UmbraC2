package onboard

// The playbooks had no test.  A playbook is the welcome of a host: the stages
// the server queues the moment a machine calls home, on every machine that
// calls home, with nobody watching.  A stage queued twice is a task the host
// runs twice; a stage that never queues is the welcome that did not happen.
//
// Two things are therefore the contract: which hosts a pack is for (the tag,
// the prefix, the once, the cooldown) and how many times it fires for one of
// them.  The rest is the shelf on the disk.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// a fixture
// ---------------------------------------------------------------------------

type bench struct {
	r *Registry

	mu     sync.Mutex
	tags   map[string][]string
	queued []string
	failOn string
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{tags: map[string][]string{}}
	b.r = New()
	b.r.SetLookup(func(agentID string) ([]string, bool) {
		b.mu.Lock()
		defer b.mu.Unlock()
		tags, ok := b.tags[agentID]
		return tags, ok
	})
	b.r.SetQueue(func(agentID, kind string, args map[string]any) (string, error) {
		b.mu.Lock()
		defer b.mu.Unlock()
		if b.failOn != "" && kind == b.failOn {
			return "", fmt.Errorf("the queue refused %s", kind)
		}
		b.queued = append(b.queued, agentID+"/"+kind)
		return "t-" + itoa(len(b.queued)), nil
	})
	return b
}

func (b *bench) host(agentID string, tags ...string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tags[agentID] = tags
}

func (b *bench) tasks() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.queued...)
}

func welcome(t *testing.T, b *bench, p Playbook) Playbook {
	t.Helper()
	got, err := b.r.Add(p)
	if err != nil {
		t.Fatalf("add %q: %v", p.Name, err)
	}
	return got
}

func stages(kinds ...string) []Stage {
	out := make([]Stage, 0, len(kinds))
	for _, kind := range kinds {
		out = append(out, Stage{Kind: kind})
	}
	return out
}

// ---------------------------------------------------------------------------
// the shelf
// ---------------------------------------------------------------------------

// TestAPlaybookTheShelfCannotKeep.
func TestAPlaybookTheShelfCannotKeep(t *testing.T) {
	tooMany := make([]Stage, 0, MaxStages+1)
	for i := 0; i <= MaxStages; i++ {
		tooMany = append(tooMany, Stage{Kind: "triage"})
	}
	longArgs := map[string]any{"blob": strings.Repeat("x", MaxArgsLen+16)}
	cases := map[string]Playbook{
		"no name":   {Stages: stages("triage")},
		"long name": {Name: strings.Repeat("n", MaxNameLen+1), Stages: stages("triage")},
		"no stages": {Name: "welcome"},
		"too many":  {Name: "welcome", Stages: tooMany},
		"bad kind":  {Name: "welcome", Stages: stages("not a command")},
		"long args": {Name: "welcome", Stages: []Stage{{Kind: "triage", Args: longArgs}}},
	}
	for name, p := range cases {
		b := newBench(t)
		if _, err := b.r.Add(p); err == nil {
			t.Errorf("%s: the shelf kept it", name)
		}
	}
	// The limits themselves are allowed, and the fields are trimmed.
	b := newBench(t)
	atLimit := make([]Stage, 0, MaxStages)
	for i := 0; i < MaxStages; i++ {
		atLimit = append(atLimit, Stage{Kind: " triage "})
	}
	p := welcome(t, b, Playbook{Name: "  at every limit  ", Stages: atLimit})
	if p.Name != "at every limit" {
		t.Fatalf("the name of the pack: %q", p.Name)
	}
	if len(p.Stages) != MaxStages {
		t.Fatalf("a name at the limit kept %d stages, want %d", len(p.Stages), MaxStages)
	}
	if p.Stages[0].Kind != "triage" {
		t.Fatalf("a stage kind was not trimmed: %q", p.Stages[0].Kind)
	}
}

// TestTheShelfIsBoundedAndNamesAreOne.
func TestTheShelfIsBoundedAndNamesAreOne(t *testing.T) {
	b := newBench(t)
	for i := 0; i < MaxPlaybooks; i++ {
		welcome(t, b, Playbook{Name: "pack " + itoa(i), Stages: stages("triage")})
	}
	if _, err := b.r.Add(Playbook{Name: "one too many", Stages: stages("triage")}); err != ErrTooMany {
		t.Fatalf("the shelf over its bound: %v", err)
	}
	b.r.Remove(b.r.List()[0].ID)
	if _, err := b.r.Add(Playbook{Name: "pack 1", Stages: stages("triage")}); err == nil {
		t.Fatal("two packs share a name")
	}
}

// TestAPackThatRepeatsIsGivenItsCooldown.  The listing has to say what the
// sweep does: a pack that fires on every return and holds itself back for an
// hour must read as an hour, not as zero.
func TestAPackThatRepeatsIsGivenItsCooldown(t *testing.T) {
	b := newBench(t)
	once := welcome(t, b, Playbook{Name: "the first hello", Once: true, Stages: stages("triage")})
	if once.Cooldown != 0 {
		t.Fatalf("a pack that fires once has a cooldown of %d", once.Cooldown)
	}
	repeats := welcome(t, b, Playbook{Name: "every return", Stages: stages("triage")})
	if repeats.Cooldown != 3600 {
		t.Fatalf("a pack that repeats has a cooldown of %d", repeats.Cooldown)
	}
	given := welcome(t, b, Playbook{Name: "a slower one", Cooldown: 60, Stages: stages("triage")})
	if given.Cooldown != 60 {
		t.Fatalf("a cooldown the operator chose was overwritten: %d", given.Cooldown)
	}
}

// ---------------------------------------------------------------------------
// the welcome
// ---------------------------------------------------------------------------

// TestTheStagesQueueInOrder: a welcome is a sequence, and the order is the
// playbook.
func TestTheStagesQueueInOrder(t *testing.T) {
	b := newBench(t)
	welcome(t, b, Playbook{Name: "welcome", Once: true, Stages: stages("whoami", "triage", "find")})
	b.host("a-1")
	b.r.Event("agent.new", "a-1")
	want := []string{"a-1/whoami", "a-1/triage", "a-1/find"}
	got := b.tasks()
	if len(got) != len(want) {
		t.Fatalf("the welcome queued %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("the welcome queued %v, want %v", got, want)
		}
	}
	p := b.r.List()[0]
	if p.Fires != 1 || p.LastAgent != "a-1" || p.LastFire.IsZero() {
		t.Fatalf("the memory of the fire: %+v", p)
	}
}

// TestAOncePackFiresOnTheFirstHelloOnly, and a repeating pack fires on the
// first hello and on the return.
func TestAOncePackFiresOnTheFirstHelloOnly(t *testing.T) {
	b := newBench(t)
	welcome(t, b, Playbook{Name: "the first hello", Once: true, Stages: stages("triage")})
	b.host("a-1")
	b.r.Event("agent.new", "a-1")
	b.r.Event("agent.online", "a-1")
	b.r.Event("agent.new", "a-1")
	if got := len(b.tasks()); got != 1 {
		t.Fatalf("a pack that fires once fired %d times", got)
	}

	b2 := newBench(t)
	welcome(t, b2, Playbook{Name: "every return", Cooldown: 60, Stages: stages("triage")})
	b2.host("a-1")
	// A repeating pack does fire on the first return it sees: the server
	// that starts after the fleet is already up never saw the hello of the
	// hosts it knows, and a welcome that only fires on a hello would then
	// never fire at all.
	b2.r.Event("agent.online", "a-1")
	if got := len(b2.tasks()); got != 1 {
		t.Fatalf("a repeating pack did not fire on the first return: %v", b2.tasks())
	}
	b2.r.Event("agent.online", "a-1") // inside the cooldown
	if got := len(b2.tasks()); got != 1 {
		t.Fatalf("a repeating pack fired inside its cooldown: %v", b2.tasks())
	}
	// The cooldown is over.
	id := b2.r.List()[0].ID
	b2.r.mu.Lock()
	b2.r.fired[id]["a-1"] = fireState{at: b2.r.fired[id]["a-1"].at.Add(-2 * time.Hour)}
	b2.r.mu.Unlock()
	b2.r.Event("agent.online", "a-1")
	if got := len(b2.tasks()); got != 2 {
		t.Fatalf("a repeating pack did not fire after its cooldown: %v", b2.tasks())
	}
}

// TestOnlyAnArrivalFiresAPack: a checkin is not an arrival.
func TestOnlyAnArrivalFiresAPack(t *testing.T) {
	b := newBench(t)
	welcome(t, b, Playbook{Name: "welcome", Cooldown: 1, Stages: stages("triage")})
	b.host("a-1")
	for _, kind := range []string{"task.done", "checkin", "agent.offline", ""} {
		b.r.Event(kind, "a-1")
	}
	b.r.Event("agent.new", "")
	if got := b.tasks(); len(got) != 0 {
		t.Fatalf("a pack fired on %v", got)
	}
}

// TestTheFilterOfAPack: the prefix of the id, a tag, or both.
func TestTheFilterOfAPack(t *testing.T) {
	b := newBench(t)
	welcome(t, b, Playbook{Name: "servers", Prefix: "srv-", Stages: stages("triage")})
	welcome(t, b, Playbook{Name: "database", Tag: "db", Stages: stages("find")})
	welcome(t, b, Playbook{Name: "the db servers", Prefix: "db-", Tag: "db", Stages: stages("whoami")})

	b.host("srv-01")
	b.host("db-07", "db")
	b.host("laptop-3")

	b.r.Event("agent.new", "srv-01")
	b.r.Event("agent.new", "db-07")
	b.r.Event("agent.new", "laptop-3")

	got := b.tasks()
	want := map[string]bool{"srv-01/triage": true, "db-07/find": true, "db-07/whoami": true}
	if len(got) != len(want) {
		t.Fatalf("the welcomes queued %v", got)
	}
	for _, task := range got {
		if !want[task] {
			t.Fatalf("the welcomes queued %v", got)
		}
	}
	// A host the lookup does not know is a host with no tags.
	b.host("db-08")
	b.r.mu.Lock()
	delete(b.tags, "db-08")
	b.r.mu.Unlock()
	b.r.Event("agent.new", "db-08")
	for _, task := range b.tasks() {
		if strings.HasPrefix(task, "db-08/whoami") {
			t.Fatalf("a pack gated on a tag fired for a host with no tags: %v", b.tasks())
		}
	}
}

// TestAFailedStageIsCountedAndTheRestGoOn: one stage of the queue refusing is
// one stage missing, not a welcome abandoned.
func TestAFailedStageIsCountedAndTheRestGoOn(t *testing.T) {
	b := newBench(t)
	welcome(t, b, Playbook{Name: "welcome", Once: true, Stages: stages("whoami", "triage", "find")})
	b.host("a-1")
	b.mu.Lock()
	b.failOn = "triage"
	b.mu.Unlock()
	b.r.Event("agent.new", "a-1")
	if got := b.tasks(); len(got) != 2 {
		t.Fatalf("the welcome queued %v", got)
	}
	if p := b.r.List()[0]; p.Failed != 1 || p.Fires != 1 {
		t.Fatalf("the memory of a failed stage: %+v", p)
	}
}

// TestAPackWithNoQueueIsNotAFire: the server that has no queue yet does not
// tell the ledger that a welcome went out.
func TestAPackWithNoQueueIsNotAFire(t *testing.T) {
	r := New()
	if _, err := r.Add(Playbook{Name: "welcome", Once: true, Stages: stages("triage")}); err != nil {
		t.Fatal(err)
	}
	r.Event("agent.new", "a-1")
	if p := r.List()[0]; p.Fires != 0 {
		t.Fatalf("a welcome that never left was counted: %+v", p)
	}
}

// TestAnArrivalDoesNotHoldTheShelfStill.
//
// `fire` called the lookup under the registry's lock.  The lookup reads the
// hub's store, so every arrival in the fleet held the shelf still for the
// length of one host's store read, and the console drawing the playbooks
// waited behind it.
func TestAnArrivalDoesNotHoldTheShelfStill(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	r := New()
	if _, err := r.Add(Playbook{Name: "welcome", Once: true, Stages: stages("triage")}); err != nil {
		t.Fatal(err)
	}
	r.SetLookup(func(string) ([]string, bool) {
		once.Do(func() { close(entered) })
		<-release
		return nil, true
	})
	r.SetQueue(func(string, string, map[string]any) (string, error) { return "t", nil })
	go r.Event("agent.new", "slow-host")
	<-entered

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.List()
		_ = r.Path()
		_, _ = r.Add(Playbook{Name: "while it reads", Stages: stages("find")})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the shelf is held still by one host's lookup")
	}
	close(release)
}

// TestRunIsTheManualFiring: the filters and the once do not apply, because the
// operator who runs a pack by hand means exactly that.
func TestRunIsTheManualFiring(t *testing.T) {
	b := newBench(t)
	p := welcome(t, b, Playbook{Name: "servers only", Once: true, Prefix: "srv-", Stages: stages("whoami", "triage")})
	b.host("db-07")
	queued, failed, err := b.r.Run(p.ID, "db-07")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if queued != 2 || failed != 0 {
		t.Fatalf("run queued %d and failed %d", queued, failed)
	}
	if got := b.tasks(); len(got) != 2 {
		t.Fatalf("the manual run: %v", got)
	}
	// A pack that does not exist is an error, not a quiet nothing.
	if _, _, err := b.r.Run("w-9999", "a-1"); err != ErrNoSuchPlaybook {
		t.Fatalf("running a pack nobody wrote: %v", err)
	}
	// A failed stage is counted.
	b.mu.Lock()
	b.failOn = "triage"
	b.mu.Unlock()
	queued, failed, err = b.r.Run(p.ID, "db-07")
	if err != nil || queued != 1 || failed != 1 {
		t.Fatalf("a manual run with a failing stage: %d %d %v", queued, failed, err)
	}
}

// ---------------------------------------------------------------------------
// the ledger on the disk
// ---------------------------------------------------------------------------

// TestTheShelfRoundTrips.
func TestTheShelfRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "playbooks.json")
	b := newBench(t)
	b.r.SetPath(path)
	p := welcome(t, b, Playbook{Name: "welcome", Once: true, Tag: "linux",
		Stages: []Stage{{Kind: "triage", Args: map[string]any{"lines": 200}}, {Kind: "find"}}})
	b.host("a-1", "linux")
	b.r.Event("agent.new", "a-1")
	if err := b.r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the shelf is %v; a playbook says what the team does on a host", info.Mode().Perm())
	}

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	got, ok := back.Get(p.ID)
	if !ok {
		t.Fatalf("the pack %s did not come back", p.ID)
	}
	if got.Name != p.Name || !got.Once || got.Tag != "linux" || len(got.Stages) != 2 {
		t.Fatalf("after the restart: %+v", got)
	}
	if lines, ok := got.Stages[0].Args["lines"].(float64); !ok || lines != 200 {
		t.Fatalf("the arguments of a stage: %#v", got.Stages[0].Args)
	}
	if got.Fires != 1 {
		t.Fatalf("the memory of the fire: %+v", got)
	}
	//
	// The memory of the fires is what keeps a once-pack from firing again
	// after a restart: the host that was welcomed yesterday is welcomed
	// once, not every time the server starts.
	counted := newBench(t)
	counted.r = back
	back.SetQueue(func(agentID, kind string, args map[string]any) (string, error) {
		counted.queued = append(counted.queued, agentID+"/"+kind)
		return "t", nil
	})
	back.SetLookup(func(string) ([]string, bool) { return []string{"linux"}, true })
	back.Event("agent.new", "a-1")
	if got := len(counted.queued); got != 0 {
		t.Fatalf("a once-pack fired again after a restart: %v", counted.queued)
	}
}

// TestACounterBehindItsPlaybooksIsNotBelieved.
func TestACounterBehindItsPlaybooksIsNotBelieved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "playbooks.json")
	raw, err := json.Marshal(ledgerFile{
		Version: 1,
		Seq:     2,
		Plays: func() []Playbook {
			out := make([]Playbook, 0, 10)
			for i := 1; i <= 10; i++ {
				out = append(out, Playbook{ID: "w-" + pad4(i), Name: "pack " + itoa(i),
					Stages: stages("triage")})
			}
			return out
		}(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	next, err := r.Add(Playbook{Name: "the new one", Stages: stages("triage")})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, taken := r.Get("w-0010"); !taken {
		t.Fatal("the tenth pack was replaced by the new one")
	}
	if next.ID != "w-0011" {
		t.Fatalf("the new pack is %q, not w-0011", next.ID)
	}
}

// TestALedgerFromANewerBuildIsNotReadOrWrittenOver.
func TestALedgerFromANewerBuildIsNotReadOrWrittenOver(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "newer.json")
	raw, _ := json.Marshal(ledgerFile{Version: 99, Seq: 1, Plays: []Playbook{
		{ID: "w-0001", Name: "a pack this build does not know", Stages: stages("triage")},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err == nil {
		t.Fatal("a shelf from a newer build was read as if it were this one")
	}
	if err := r.Save(); err == nil {
		t.Fatal("the shelf was written over a file from a newer build")
	}
}

// TestAMissingOrBrokenLedgerIsNotFatal.
func TestAMissingOrBrokenLedgerIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "nothing.json"))
	if err := r.Load(); err != nil {
		t.Fatalf("a missing shelf: %v", err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := New()
	r2.SetPath(broken)
	if err := r2.Load(); err == nil {
		t.Fatal("a broken shelf loaded without a word")
	}
	r3 := New()
	if err := r3.Save(); err != nil {
		t.Fatalf("save with no path: %v", err)
	}
}

// TestRemoveForgetsThePackAndItsMemory.
func TestRemoveForgetsThePackAndItsMemory(t *testing.T) {
	b := newBench(t)
	p := welcome(t, b, Playbook{Name: "welcome", Once: true, Stages: stages("triage")})
	b.host("a-1")
	b.r.Event("agent.new", "a-1")
	if err := b.r.Remove(p.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := b.r.Remove(p.ID); err != ErrNoSuchPlaybook {
		t.Fatalf("removing twice: %v", err)
	}
	// The tasks it queued are the past of the queue and stay.
	if got := len(b.tasks()); got != 1 {
		t.Fatalf("removing the pack removed its queued work: %v", b.tasks())
	}
	// A pack written again with the same name is a new pack.
	again := welcome(t, b, Playbook{Name: "welcome", Once: true, Stages: stages("triage")})
	if again.ID == p.ID || again.Fires != 0 {
		t.Fatalf("the new pack inherited the old memory: %+v", again)
	}
}

// TestTheRegistryIsSafeUnderConcurrentArrivals.
func TestTheRegistryIsSafeUnderConcurrentArrivals(t *testing.T) {
	dir := t.TempDir()
	b := newBench(t)
	b.r.SetPath(filepath.Join(dir, "playbooks.json"))
	welcome(t, b, Playbook{Name: "welcome", Once: true, Stages: stages("triage")})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		host := "h-" + itoa(i)
		b.host(host)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				b.r.Event("agent.new", host)
				_ = b.r.List()
				_ = b.r.Save()
			}
		}()
	}
	wg.Wait()
	if got := len(b.tasks()); got != 8 {
		t.Fatalf("eight hosts were welcomed %d times", got)
	}
}

// TestTheFireIsNotCountedTwiceForOneHostInFlight is the same promise as the
// tagrule's: two announcements of one host at once are one welcome.
func TestTheFireIsNotCountedTwiceForOneHostInFlight(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	var calls int64
	r := New()
	if _, err := r.Add(Playbook{Name: "welcome", Once: true, Stages: stages("triage")}); err != nil {
		t.Fatal(err)
	}
	r.SetLookup(func(string) ([]string, bool) { return nil, true })
	r.SetQueue(func(string, string, map[string]any) (string, error) {
		atomic.AddInt64(&calls, 1)
		once.Do(func() { close(entered) })
		<-release
		return "t", nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.Event("agent.new", "a-1") }()
	}
	<-entered
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("one host was welcomed %d times in one arrival", got)
	}
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

func pad4(v int) string {
	s := itoa(v)
	for len(s) < 4 {
		s = "0" + s
	}
	return s
}
