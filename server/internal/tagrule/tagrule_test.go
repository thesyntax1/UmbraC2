package tagrule

// The sorting hat had no test.  It runs on the arrival of every host, it is
// the only thing that gives an agent a label nobody typed, and the operator
// filters the fleet by those labels -- so a rule that fires when it should
// not, or does not fire when it should, is a fleet sorted wrongly and a
// filter that quietly answers with the wrong hosts.
//
// The package states three rules about itself in its own comment, and each one
// is a test here: the hat adds and never removes, it works on arrival, and
// every rule answers once per host.  The rest of the file is about the two
// places where that promise can break: the ledger on the disk, and the lock
// that decides whether an arrival waits for the whole shelf.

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

// fleet is a registry with a lookup and a tag that both answer from memory.
type fleet struct {
	r *Registry

	mu      sync.Mutex
	facts   map[string]map[string]string
	tags    map[string][]string
	tagged  []string
	failing bool
}

func newFleet(t *testing.T, rules ...Rule) *fleet {
	t.Helper()
	f := &fleet{
		facts: map[string]map[string]string{},
		tags:  map[string][]string{},
	}
	f.r = New()
	f.r.SetLookup(func(agentID string) (map[string]string, []string, bool) {
		f.mu.Lock()
		defer f.mu.Unlock()
		facts, ok := f.facts[agentID]
		if !ok {
			return nil, nil, false
		}
		return facts, append([]string(nil), f.tags[agentID]...), true
	})
	f.r.SetTag(func(agentID string, tags []string, mode string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		if f.failing {
			return fmt.Errorf("the tag store is down")
		}
		if mode != "add" {
			t.Errorf("the hat asked for mode %q; it only ever adds", mode)
		}
		f.tags[agentID] = append(f.tags[agentID], tags...)
		f.tagged = append(f.tagged, agentID+"="+strings.Join(tags, ","))
		return nil
	})
	for _, rule := range rules {
		if _, err := f.r.Add(rule); err != nil {
			t.Fatalf("add %q: %v", rule.Name, err)
		}
	}
	return f
}

// host gives an agent its arrival facts and the tags it already wears.
func (f *fleet) host(agentID string, facts map[string]string, tags ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.facts[agentID] = facts
	f.tags[agentID] = tags
}

// worn is what the host wears now.
func (f *fleet) worn(agentID string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tags[agentID]...)
}

// taggings is every tag call the hat made, in order.
func (f *fleet) taggings() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.tagged...)
}

func windowsRule() Rule {
	return Rule{Name: "windows hosts", Field: "os", Contains: "Windows", Tag: "windows"}
}

func dbRule() Rule {
	return Rule{Name: "db hosts", Field: "host", Prefix: "db-", Tag: "database"}
}

// ---------------------------------------------------------------------------
// the three promises
// ---------------------------------------------------------------------------

// TestTheHatAddsAndNeverRemoves.  A tag an operator wrote by hand is not the
// hat's to take away, and a rule that was deleted leaves yesterday's tags
// standing.
func TestTheHatAddsAndNeverRemoves(t *testing.T) {
	f := newFleet(t, windowsRule())
	f.host("a-1", map[string]string{"os": "Windows 11"}, "a-tag-a-human-wrote")
	f.r.Event("agent.new", "a-1")

	worn := f.worn("a-1")
	if len(worn) != 2 || worn[0] != "a-tag-a-human-wrote" || worn[1] != "windows" {
		t.Fatalf("the host wears %v; the hat may only add", worn)
	}
	for _, tagging := range f.taggings() {
		if strings.Contains(tagging, "remove") {
			t.Fatalf("the hat removed a tag: %q", tagging)
		}
	}
	// A deleted rule leaves the tag it hung.
	rules := f.r.List()
	if len(rules) != 1 {
		t.Fatalf("the shelf holds %d rules", len(rules))
	}
	if err := f.r.Remove(rules[0].ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	f.r.Event("agent.new", "a-1")
	if worn := f.worn("a-1"); len(worn) != 2 {
		t.Fatalf("removing the rule took the tag with it: %v", worn)
	}
}

// TestTheHatWorksOnArrival: a host that is already wearing the tag is not
// told twice, and a host that is not known to the lookup is left alone.
func TestTheHatWorksOnArrival(t *testing.T) {
	f := newFleet(t, windowsRule())
	// An agent the lookup does not know: the hat may not invent facts.
	f.r.Event("agent.new", "ghost")
	if got := f.taggings(); len(got) != 0 {
		t.Fatalf("the hat tagged a host it knows nothing about: %v", got)
	}
	f.host("a-1", map[string]string{"os": "Windows"})
	f.r.Event("agent.new", "a-1")
	if got := f.taggings(); len(got) != 1 {
		t.Fatalf("the hat fired %d times on arrival: %v", len(got), got)
	}
	// The same host again, now wearing the tag.
	f.r.Event("agent.online", "a-1")
	if got := f.taggings(); len(got) != 1 {
		t.Fatalf("the hat fired again for a host that already wears the tag: %v", got)
	}
}

// TestEachRuleAnswersOncePerHost: the firing is remembered, so a
// re-registered host does not get relabelled.
func TestEachRuleAnswersOncePerHost(t *testing.T) {
	f := newFleet(t, windowsRule())
	// The fact changes under the rule; the rule still answers once.
	f.host("a-1", map[string]string{"os": "Windows 10"})
	f.r.Event("agent.new", "a-1")
	f.mu.Lock()
	f.facts["a-1"] = map[string]string{"os": "Windows 11"}
	f.mu.Unlock()
	f.r.Event("agent.new", "a-1")
	f.r.Event("agent.online", "a-1")
	if got := f.taggings(); len(got) != 1 {
		t.Fatalf("one rule told one host %d times: %v", len(got), got)
	}
	rule := f.r.List()[0]
	if rule.Fires != 1 || rule.LastAgent != "a-1" || rule.LastFire.IsZero() {
		t.Fatalf("the ledger of the rule is %+v", rule)
	}
	// A different host is a different answer.
	f.host("a-2", map[string]string{"os": "Windows"})
	f.r.Event("agent.new", "a-2")
	if got := f.taggings(); len(got) != 2 {
		t.Fatalf("the rule did not answer the second host: %v", got)
	}
}

// TestOnlyAnArrivalFiresTheHat: a checkin is not an arrival, and the hat does
// not run on every packet.
func TestOnlyAnArrivalFiresTheHat(t *testing.T) {
	f := newFleet(t, windowsRule())
	f.host("a-1", map[string]string{"os": "Windows"})
	for _, kind := range []string{"task.done", "agent.offline", "checkin", ""} {
		f.r.Event(kind, "a-1")
	}
	if got := f.taggings(); len(got) != 0 {
		t.Fatalf("the hat fired on %v", got)
	}
	f.r.Event("agent.new", "")
	if got := f.taggings(); len(got) != 0 {
		t.Fatalf("the hat fired for an empty agent id: %v", got)
	}
}

// TestARuleWithNoWiringDoesNothing: a server that has no tag store must not
// crash the arrival of a host, and must not look like it fired.
func TestARuleWithNoWiringDoesNothing(t *testing.T) {
	r := New()
	if _, err := r.Add(windowsRule()); err != nil {
		t.Fatal(err)
	}
	r.Event("agent.new", "a-1") // no lookup, no tag
	r.SetLookup(func(string) (map[string]string, []string, bool) {
		return map[string]string{"os": "Windows"}, nil, true
	})
	r.Event("agent.new", "a-1") // lookup but no tag
	if rule := r.List()[0]; rule.Fires != 0 {
		t.Fatalf("a rule fired without a tag store: %+v", rule)
	}
}

// ---------------------------------------------------------------------------
// the rules of the shelf
// ---------------------------------------------------------------------------

// TestARuleTheShelfCannotKeep.  Every one of these is a rule that would
// colour the fleet wrongly: no name, no tag, no needle, a field the arrival
// does not bring, a name too long, a duplicate.
func TestARuleTheShelfCannotKeep(t *testing.T) {
	cases := map[string]Rule{
		"no name":     {Field: "os", Contains: "win", Tag: "windows"},
		"no tag":      {Name: "x", Field: "os", Contains: "win"},
		"no needle":   {Name: "x", Field: "os", Tag: "windows"},
		"bad field":   {Name: "x", Field: "password", Contains: "a", Tag: "t"},
		"long name":   {Name: strings.Repeat("n", MaxNameLen+1), Field: "os", Contains: "a", Tag: "t"},
		"long needle": {Name: "x", Field: "os", Contains: strings.Repeat("n", MaxMatchLen+1), Tag: "t"},
		"long tag":    {Name: "x", Field: "os", Contains: "a", Tag: strings.Repeat("t", MaxTagLen+1)},
		"blank name":  {Name: "   ", Field: "os", Contains: "a", Tag: "t"},
	}
	for name, rule := range cases {
		r := New()
		if _, err := r.Add(rule); err == nil {
			t.Errorf("%s: the shelf kept a rule that cannot work", name)
		}
	}
	// The boundary is allowed.
	r := New()
	if _, err := r.Add(Rule{Name: strings.Repeat("n", MaxNameLen), Field: "os",
		Contains: strings.Repeat("n", MaxMatchLen), Tag: strings.Repeat("t", MaxTagLen)}); err != nil {
		t.Fatalf("a rule at every limit was refused: %v", err)
	}
}

// TestTheShelfIsBounded and names are unique without case.
func TestTheShelfIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxRules; i++ {
		if _, err := r.Add(Rule{Name: "rule-" + itoa(i), Field: "os", Contains: "x", Tag: "t"}); err != nil {
			t.Fatalf("rule %d: %v", i, err)
		}
	}
	if _, err := r.Add(Rule{Name: "one-too-many", Field: "os", Contains: "x", Tag: "t"}); err != ErrTooMany {
		t.Fatalf("the shelf over its bound: %v", err)
	}

	// Two rules with the same name are one rule to an operator reading the
	// list, so the shelf refuses the second one, in any case.
	r2 := New()
	if _, err := r2.Add(Rule{Name: "Domain Controllers", Field: "host", Contains: "-dc-", Tag: "dc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Add(Rule{Name: "domain controllers", Field: "host", Contains: "-dc-", Tag: "dc2"}); err != ErrDuplicate {
		t.Fatalf("a duplicate name: %v", err)
	}
}

// TestTheMatchingRule: contains is without case and anywhere, prefix is at the
// start, and a host that already wears the tag is not told twice.
func TestTheMatchingRule(t *testing.T) {
	cases := []struct {
		name  string
		rule  Rule
		facts map[string]string
		want  bool
	}{
		{"contains anywhere", Rule{Field: "host", Contains: "-dc-", Tag: "dc"},
			map[string]string{"host": "SSO-DC-01.corp"}, true},
		{"contains, no case", Rule{Field: "os", Contains: "WINDOWS", Tag: "w"},
			map[string]string{"os": "windows server 2019"}, true},
		{"prefix at the start", Rule{Field: "host", Prefix: "db-", Tag: "db"},
			map[string]string{"host": "db-07"}, true},
		{"prefix is not contains", Rule{Field: "host", Prefix: "db-", Tag: "db"},
			map[string]string{"host": "app-db-07"}, false},
		{"the field is missing", Rule{Field: "user", Contains: "admin", Tag: "a"},
			map[string]string{"os": "linux"}, false},
		{"a rule with no tag fires on nothing", Rule{Field: "os", Contains: "linux"},
			map[string]string{"os": "linux"}, false},
	}
	for _, tc := range cases {
		if got := tc.rule.matches(tc.facts, map[string]bool{}); got != tc.want {
			t.Errorf("%s: matches=%v, want %v", tc.name, got, tc.want)
		}
	}
	// A host that already wears the tag, in any case.
	rule := Rule{Field: "os", Contains: "linux", Tag: "Linux"}
	if rule.matches(map[string]string{"os": "linux"}, map[string]bool{"linux": true}) {
		t.Error("a rule fired for a host that already wears its tag")
	}
}

// TestTwoRulesOneTagHangOnce: an operator who writes two sentences that mean
// the same tag gets one card hung on the host, not two.
func TestTwoRulesOneTagHangOnce(t *testing.T) {
	f := newFleet(t,
		Rule{Name: "by os", Field: "os", Contains: "windows", Tag: "windows"},
		Rule{Name: "by version", Field: "version", Contains: "10", Tag: "WINDOWS"},
	)
	f.host("a-1", map[string]string{"os": "Windows", "version": "10.0.19045"})
	f.r.Event("agent.new", "a-1")
	worn := f.worn("a-1")
	count := 0
	for _, tag := range worn {
		if strings.EqualFold(tag, "windows") {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("two rules hung the same tag %d times: %v", count, worn)
	}
}

// TestAFailedTagIsNotRemembered.  A rule that could not hang its tag has not
// answered: the next arrival asks again.  Remembering a failure would mean a
// host is never labelled because the tag store was down for a moment.
func TestAFailedTagIsNotRemembered(t *testing.T) {
	f := newFleet(t, windowsRule())
	f.host("a-1", map[string]string{"os": "Windows"})
	f.mu.Lock()
	f.failing = true
	f.mu.Unlock()
	f.r.Event("agent.new", "a-1")
	if rule := f.r.List()[0]; rule.Fires != 0 {
		t.Fatalf("a failed tag was counted as a fire: %+v", rule)
	}
	f.mu.Lock()
	f.failing = false
	f.mu.Unlock()
	f.r.Event("agent.new", "a-1")
	if wore := f.worn("a-1"); len(wore) != 1 || wore[0] != "windows" {
		t.Fatalf("the hat did not try again after a failure: %v", wore)
	}
}

// ---------------------------------------------------------------------------
// the ledger
// ---------------------------------------------------------------------------

// TestTheLedgerRoundTrips: the rules, their counters and the memory of the
// fires all come back, and the next rule added does not collide with one that
// is already there.
func TestTheLedgerRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "tagrules.json")
	f := newFleet(t, windowsRule(), dbRule())
	f.r.SetPath(path)
	f.host("a-1", map[string]string{"os": "Windows", "host": "db-01"})
	f.r.Event("agent.new", "a-1")
	if err := f.r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the ledger is %v; it says what the fleet is named after", info.Mode().Perm())
	}
	before := f.r.List()

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	after := back.List()
	if len(after) != len(before) {
		t.Fatalf("the shelf holds %d rules after a restart, was %d", len(after), len(before))
	}
	for i := range before {
		if before[i].ID != after[i].ID || before[i].Name != after[i].Name ||
			before[i].Tag != after[i].Tag || before[i].Field != after[i].Field {
			t.Fatalf("rule %d changed across the restart: %+v -> %+v", i, before[i], after[i])
		}
		if after[i].Fires != 1 {
			t.Errorf("rule %q lost its counter: %+v", after[i].Name, after[i])
		}
	}

	// The next rule added gets an id nothing on the shelf holds: a collision
	// would replace a rule the operator wrote, silently.
	for _, rule := range after {
		if _, err := back.Add(Rule{Name: "after-" + rule.ID, Field: "os",
			Contains: "x", Tag: "t"}); err != nil {
			t.Fatalf("add after the restart: %v", err)
		}
	}
	seen := map[string]bool{}
	for _, rule := range back.List() {
		if seen[rule.ID] {
			t.Fatalf("two rules share the id %q", rule.ID)
		}
		seen[rule.ID] = true
	}
}

// TestTheLedgerRemembersWhoWasAlreadyLabelled.
//
// The memory of the fires is what makes "each rule answers once per host" hold
// across a restart.  Without it a server that starts again relabels the whole
// fleet on the first checkin of every host, which is one tag call and one
// audit line per host for nothing.
func TestTheLedgerRemembersWhoWasAlreadyLabelled(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tagrules.json")
	f := newFleet(t, windowsRule())
	f.r.SetPath(path)
	f.host("a-1", map[string]string{"os": "Windows"})
	f.r.Event("agent.new", "a-1")
	if err := f.r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	// The same host, the same rule, a new server.  The tag it already wears
	// is in the facts, so the rule does not fire again either way -- but a
	// host whose tag store lost the tag must not be relabelled if the rule
	// already answered.
	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	var fired int64
	back.SetLookup(func(string) (map[string]string, []string, bool) {
		return map[string]string{"os": "Windows 11"}, nil, true
	})
	back.SetTag(func(string, []string, string) error {
		atomic.AddInt64(&fired, 1)
		return nil
	})
	back.Event("agent.new", "a-1")
	if got := atomic.LoadInt64(&fired); got != 0 {
		t.Fatalf("the rule answered again after a restart: %d tag calls", got)
	}
}

// TestAnEmptyOrBrokenLedgerIsNotFatal.
func TestAnEmptyOrBrokenLedgerIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "nothing.json"))
	if err := r.Load(); err != nil {
		t.Fatalf("a missing ledger: %v", err)
	}
	path := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := New()
	r2.SetPath(path)
	if err := r2.Load(); err == nil {
		t.Fatal("a broken ledger loaded without a word")
	}
	// And with no path at all, both are a no-op.
	r3 := New()
	if err := r3.Save(); err != nil {
		t.Fatalf("save without a path: %v", err)
	}
	if err := r3.Load(); err != nil {
		t.Fatalf("load without a path: %v", err)
	}
}

// TestRemoveForgetsTheRuleAndItsMemory.
func TestRemoveForgetsTheRuleAndItsMemory(t *testing.T) {
	f := newFleet(t, windowsRule())
	f.host("a-1", map[string]string{"os": "Windows"})
	f.r.Event("agent.new", "a-1")
	rule := f.r.List()[0]
	if err := f.r.Remove(rule.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := f.r.Remove(rule.ID); err != ErrNoSuchRule {
		t.Fatalf("removing twice: %v", err)
	}
	if _, ok := f.r.Get(rule.ID); ok {
		t.Fatal("the rule is still readable after its removal")
	}
	// A rule with the same name can be written again, and it is a new rule.
	if _, err := f.r.Add(windowsRule()); err != nil {
		t.Fatalf("writing the rule again: %v", err)
	}
	if got := f.r.List()[0]; got.Fires != 0 || got.ID == rule.ID {
		t.Fatalf("the new rule inherited the old ledger: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// the arrival does not stop the server
// ---------------------------------------------------------------------------

// TestAnArrivalDoesNotHoldTheShelfStill.
//
// `fire` called the lookup and the tag under the registry's own lock.  The
// lookup is the hub reading its store and the tag is the agents.tag path --
// an audit line, a store write, a hub event -- so every arrival in the fleet
// held the shelf still for as long as one host's bookkeeping took, and the
// console that is drawing the rules waits for it.  One slow store is the whole
// fleet not being sorted, and `Remove` waits behind it.
func TestAnArrivalDoesNotHoldTheShelfStill(t *testing.T) {
	entered := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	r := New()
	if _, err := r.Add(windowsRule()); err != nil {
		t.Fatal(err)
	}
	r.SetLookup(func(string) (map[string]string, []string, bool) {
		once.Do(func() { close(entered) })
		<-release
		return map[string]string{"os": "Windows"}, nil, true
	})
	r.SetTag(func(string, []string, string) error { return nil })
	go r.Event("agent.new", "slow-host")
	<-entered

	// The lookup is in flight.  The shelf has to answer while it is.
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = r.List()
		_ = r.Path()
		_, _ = r.Add(Rule{Name: "while it reads", Field: "os", Contains: "linux", Tag: "linux"})
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("the shelf is held still by one host's lookup")
	}
	close(release)
}

// TestOneHostDoesNotGetTheSameTagTwiceInFlight.
//
// The memory of a fire was written only after the tag call returned, so two
// arrivals of the same host in flight at once both read "this rule has not
// answered this host" and both hung the tag: two audit lines for one label.
// The rule is remembered as in flight before the work starts, and forgotten
// again if the work failed.
func TestOneHostDoesNotGetTheSameTagTwiceInFlight(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	var calls int64
	r := New()
	if _, err := r.Add(windowsRule()); err != nil {
		t.Fatal(err)
	}
	r.SetLookup(func(string) (map[string]string, []string, bool) {
		return map[string]string{"os": "Windows"}, nil, true
	})
	r.SetTag(func(string, []string, string) error {
		atomic.AddInt64(&calls, 1)
		once.Do(func() { close(entered) })
		<-release
		return nil
	})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); r.Event("agent.new", "a-1") }()
	}
	<-entered
	time.Sleep(50 * time.Millisecond) // the other three have read the shelf by now
	close(release)
	wg.Wait()
	if got := atomic.LoadInt64(&calls); got != 1 {
		t.Fatalf("one label was hung %d times for one host", got)
	}
}

// TestTheShelfIsSafeUnderConcurrentArrivals.  `-race` is the assertion.
func TestTheShelfIsSafeUnderConcurrentArrivals(t *testing.T) {
	f := newFleet(t, windowsRule(), dbRule())
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		host := "h-" + itoa(i)
		f.host(host, map[string]string{"os": "Windows", "host": "db-" + itoa(i)})
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				f.r.Event("agent.new", host)
				_ = f.r.List()
				_ = f.r.Save()
			}
		}()
	}
	wg.Wait()
	// Eight hosts, two rules, one tag each: sixteen tag calls and no more.
	if got := len(f.taggings()); got != 16 {
		t.Fatalf("%d tag calls for eight hosts and two rules", got)
	}
}

// TestConcurrentAddsDoNotShareAnId.
func TestConcurrentAddsDoNotShareAnId(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	ids := make(chan string, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if rule, err := r.Add(Rule{Name: "r" + itoa(n), Field: "os", Contains: "x", Tag: "t"}); err == nil {
				ids <- rule.ID
			}
		}(i)
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		if seen[id] {
			t.Fatalf("two rules were given the id %q", id)
		}
		seen[id] = true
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

// keep encoding/json used even as the file changes: the ledger is JSON, and a
// test that re-encodes it is a test that notices a change in the shape.
var _ = json.Marshal
