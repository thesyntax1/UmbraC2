package canary

// The ledger of the tripwires had no test.  A canary exists to answer one
// question -- did somebody else touch this host -- and every way that answer
// comes back wrong is a real intrusion that is not seen, or a quiet file that
// opens a hunt.
//
// The verdicts travel as one short string ("c-0001=intact;c-0002=changed") in
// the metadata of a check, which is the only place the operator's report and
// the server's ledger can be made to agree.  So the parser is the boundary: a
// verdict that is read wrongly writes the wrong state on the canary, and the
// next operator who opens the ledger believes it.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// planting
// ---------------------------------------------------------------------------

func plant(t *testing.T, r *Registry, agent, label string) Canary {
	t.Helper()
	c, err := r.Plant(Canary{AgentID: agent, Label: label, Token: "tok-" + label})
	if err != nil {
		t.Fatalf("plant %q on %s: %v", label, agent, err)
	}
	return c
}

// TestACanaryWithoutAnAddressIsRefused: a canary with no label is a tripwire
// nobody can find in the list, and one with no host is a file on no machine.
func TestACanaryWithoutAnAddressIsRefused(t *testing.T) {
	cases := map[string]Canary{
		"no label":    {AgentID: "a-1"},
		"blank label": {AgentID: "a-1", Label: "   "},
		"no host":     {Label: "web"},
		"long label":  {AgentID: "a-1", Label: strings.Repeat("l", MaxLabelLen+1)},
		"long token":  {AgentID: "a-1", Label: "web", Token: strings.Repeat("t", MaxTokenLen+1)},
		"long note":   {AgentID: "a-1", Label: "web", Note: strings.Repeat("n", MaxNoteLen+1)},
	}
	for name, c := range cases {
		r := New()
		if _, err := r.Plant(c); err == nil {
			t.Errorf("%s: the ledger took a canary that cannot work", name)
		}
	}
	// The limits themselves are allowed.
	r := New()
	if _, err := r.Plant(Canary{AgentID: "a-1", Label: strings.Repeat("l", MaxLabelLen),
		Token: strings.Repeat("t", MaxTokenLen), Note: strings.Repeat("n", MaxNoteLen)}); err != nil {
		t.Fatalf("a canary at every limit: %v", err)
	}
	if _, err := r.Plant(Canary{AgentID: "a-2", Label: "  web  "}); err != nil {
		t.Fatal(err)
	}
	for _, c := range r.List() {
		if c.Label != strings.TrimSpace(c.Label) || c.AgentID != strings.TrimSpace(c.AgentID) {
			t.Fatalf("a canary was planted with spaces: %q %q", c.Label, c.AgentID)
		}
	}
}

// TestAPlantedCanaryIsPlanted: the kind defaults to a file, the state to
// planted, and the time is filled in.  A ledger that says "intact" for a file
// nobody wrote is a lie.
func TestAPlantedCanaryIsPlanted(t *testing.T) {
	r := New()
	c := plant(t, r, "a-1", "web")
	if c.State != StatePlanted {
		t.Fatalf("a new canary is %q", c.State)
	}
	if c.Kind != "file" {
		t.Fatalf("a canary of kind %q", c.Kind)
	}
	if c.PlantedAt.IsZero() {
		t.Fatal("a canary was planted at no time")
	}
	if !c.CheckedAt.IsZero() || c.Note != "" {
		t.Fatalf("a canary that was never looked at: %+v", c)
	}
}

// TestTheLedgerIsBounded.
func TestTheLedgerIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxCanaries; i++ {
		if _, err := r.Plant(Canary{AgentID: "a-1", Label: "c" + itoa(i)}); err != nil {
			t.Fatalf("canary %d: %v", i, err)
		}
	}
	if _, err := r.Plant(Canary{AgentID: "a-1", Label: "one-too-many"}); err == nil {
		t.Fatal("the ledger went over its bound")
	}
}

// TestTheListIsNewestFirst.  The console shows the canaries as they come, and
// the one planted a minute ago is the one the operator is looking for.
func TestTheListIsNewestFirst(t *testing.T) {
	r := New()
	first := plant(t, r, "a-1", "first")
	second := plant(t, r, "a-2", "second")
	list := r.List()
	if len(list) != 2 || list[0].ID != second.ID || list[1].ID != first.ID {
		t.Fatalf("the list is not newest first: %+v", list)
	}
	if got := r.ForHost("a-1"); len(got) != 1 || got[0].ID != first.ID {
		t.Fatalf("the canaries of one host: %+v", got)
	}
	if got := r.ForHost(""); len(got) != 2 {
		t.Fatalf("the canaries of every host: %d", len(got))
	}
	if got := r.ForHost("nobody"); len(got) != 0 {
		t.Fatalf("the canaries of a host nobody planted on: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// the verdicts
// ---------------------------------------------------------------------------

// TestTheVerdictsOfACheck.
func TestTheVerdictsOfACheck(t *testing.T) {
	r := New()
	intact := plant(t, r, "a-1", "intact")
	touched := plant(t, r, "a-1", "touched")
	gone := plant(t, r, "a-1", "gone")
	other := plant(t, r, "a-2", "other")

	states := strings.Join([]string{
		intact.ID + "=intact",
		touched.ID + "=changed:rewritten at 03:12",
		gone.ID + "=missing",
		other.ID + "=changed:not this host",
		"c-9999=changed:not in the ledger",
	}, ";")
	if n := r.RecordCheck("a-1", states); n != 3 {
		t.Fatalf("the check wrote %d verdicts, not 3", n)
	}
	if got, _ := r.Get(intact.ID); got.State != StateIntact || got.Note != "" || got.CheckedAt.IsZero() {
		t.Fatalf("intact: %+v", got)
	}
	// The words of the implant are kept as it wrote them after the state;
	// the state itself is the field beside them.
	if got, _ := r.Get(touched.ID); got.State != StateChanged ||
		got.Note != "the file of the canary was touched" || got.Verdict != "rewritten at 03:12" {
		t.Fatalf("changed: %+v", got)
	}
	// A verdict with no words keeps an empty Verdict: the state is the
	// field, and the text is what the implant chose to add beside it.
	if got, _ := r.Get(gone.ID); got.State != StateMissing ||
		got.Note != "the file of the canary is gone" || got.Verdict != "" {
		t.Fatalf("missing: %+v", got)
	}
	// The canary of another host keeps its state: a check on one host is not
	// a check on the fleet.
	if got, _ := r.Get(other.ID); got.State != StatePlanted {
		t.Fatalf("a check on one host moved a canary of another: %+v", got)
	}
}

// TestACheckWithNoHostWritesEveryVerdict: the implant that answers is the one
// that was asked, and an empty host is "wherever the verdict fits".
func TestACheckWithNoHostWritesEveryVerdict(t *testing.T) {
	r := New()
	c := plant(t, r, "a-1", "web")
	if n := r.RecordCheck("", c.ID+"=changed"); n != 1 {
		t.Fatalf("a check without a host wrote %d verdicts", n)
	}
	if got, _ := r.Get(c.ID); got.State != StateChanged {
		t.Fatalf("the verdict: %+v", got)
	}
}

// TestTheParserOfTheVerdicts.  The string is written by the implant, read by
// the server, and it is the only place the two can disagree.
func TestTheParserOfTheVerdicts(t *testing.T) {
	if got := ParseVerdicts(""); len(got) != 0 {
		t.Fatalf("an empty string: %v", got)
	}
	if got := ParseVerdicts("  ;  ; "); len(got) != 0 {
		t.Fatalf("a string of separators: %v", got)
	}
	// A part without an equal sign, an empty id, an empty state, a state the
	// ledger does not know: none of them is a verdict.
	for _, junk := range []string{"c-0001", "=intact", "c-0001=", "c-0001=happy", "c-0001=intact="} {
		if got := ParseVerdicts(junk); len(got) != 0 {
			t.Errorf("%q: %v", junk, got)
		}
	}
	got := ParseVerdicts(" c-0001 = intact ; c-0002=changed: the file was rewritten; c-0003=missing ")
	if len(got) != 3 {
		t.Fatalf("the verdicts: %v", got)
	}
	if got["c-0001"].State != StateIntact || got["c-0001"].Text != "" {
		t.Fatalf("a verdict with no words: %+v", got["c-0001"])
	}
	if got["c-0002"].Text != "the file was rewritten" {
		t.Fatalf("the words of a verdict: %+v", got["c-0002"])
	}
}

// TestOneCanaryIsWrittenOncePerCheck, even if the string names it twice: the
// last word is the implant's, and there is one canary.
func TestOneCanaryIsWrittenOncePerCheck(t *testing.T) {
	r := New()
	c := plant(t, r, "a-1", "web")
	r.RecordCheck("a-1", c.ID+"=changed;"+c.ID+"=intact")
	if got, _ := r.Get(c.ID); got.State != StateIntact {
		t.Fatalf("a canary written twice in one check: %+v", got)
	}
}

// TestTheVerdictsAreBounded.  The metadata of an answer is a string that comes
// from a host; the ledger only writes about canaries it knows.
func TestTheVerdictsAreBounded(t *testing.T) {
	r := New()
	c := plant(t, r, "a-1", "web")
	var parts []string
	for i := 0; i < 5000; i++ {
		parts = append(parts, "c-"+itoa(i)+"=changed")
	}
	parts = append(parts, c.ID+"=intact")
	if n := r.RecordCheck("a-1", strings.Join(parts, ";")); n != 1 {
		t.Fatalf("a check with 5000 unknown verdicts wrote %d", n)
	}
	if got, _ := r.Get(c.ID); got.State != StateIntact {
		t.Fatalf("the one real verdict was not written: %+v", got)
	}
}

// ---------------------------------------------------------------------------
// the ledger on the disk
// ---------------------------------------------------------------------------

// TestTheLedgerRoundTrips.
func TestTheLedgerRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "canaries.json")
	r := New()
	r.SetPath(path)
	c := plant(t, r, "a-1", "the web server")
	r.RecordCheck("a-1", c.ID+"=intact")
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the ledger is %v; its tokens are the secrets of the tripwires", info.Mode().Perm())
	}

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	got, ok := back.Get(c.ID)
	if !ok {
		t.Fatalf("the canary %s did not come back", c.ID)
	}
	if got.Label != c.Label || got.Token != c.Token || got.AgentID != c.AgentID ||
		got.State != StateIntact || got.CheckedAt.IsZero() {
		t.Fatalf("after the restart: %+v", got)
	}
	// The next canary gets an id nothing holds.
	next := plant(t, back, "a-2", "after")
	if next.ID == c.ID {
		t.Fatalf("the new canary took the id %q", c.ID)
	}
}

// TestACounterBehindItsCanariesIsNotBelieved.
//
// `Load` took the counter from the file.  A ledger whose `seq` is behind its
// canaries -- written by an older build, restored from an older copy, edited --
// hands the next plant an id that is already in the ledger, and the next plant
// replaces a tripwire nobody removed.
func TestACounterBehindItsCanariesIsNotBelieved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canaries.json")
	raw, err := json.Marshal(ledgerFile{
		Version: 1,
		Seq:     2, // wrong: there are ten
		Canaries: func() []Canary {
			out := make([]Canary, 0, 10)
			for i := 1; i <= 10; i++ {
				out = append(out, Canary{ID: "c-" + pad4(i), AgentID: "a-1", Label: "c" + itoa(i)})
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
	next, err := r.Plant(Canary{AgentID: "a-2", Label: "new"})
	if err != nil {
		t.Fatalf("plant: %v", err)
	}
	if _, taken := r.Get("c-0010"); !taken {
		t.Fatal("the tenth canary was replaced by the new one")
	}
	if next.ID != "c-0011" {
		t.Fatalf("the new canary is %q, not c-0011", next.ID)
	}
	if got := len(r.List()); got != 11 {
		t.Fatalf("the ledger holds %d canaries, not 11", got)
	}
}

// TestATakenIDCannotReplaceACanary.  The id is what the operator types and
// what the implant writes; two canaries cannot be one.
func TestATakenIDCannotReplaceACanary(t *testing.T) {
	r := New()
	first := plant(t, r, "a-1", "first")
	if _, err := r.Plant(Canary{ID: first.ID, AgentID: "a-2", Label: "second"}); err == nil {
		t.Fatal("a canary with a taken id was accepted")
	}
	if got, _ := r.Get(first.ID); got.AgentID != "a-1" || got.Label != "first" {
		t.Fatalf("the first canary was replaced: %+v", got)
	}
}

// TestALedgerFromANewerBuildIsNotRead.  The version field is written into every
// ledger and the shape of the file is the shape of this build: reading a newer
// one in part drops the tripwires this build does not know.
func TestALedgerFromANewerBuildIsNotRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "newer.json")
	raw, _ := json.Marshal(ledgerFile{Version: 99, Seq: 1, Canaries: []Canary{
		{ID: "c-0001", AgentID: "a-1", Label: "x"},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err == nil {
		t.Fatal("a ledger from a newer build was read as if it were this one")
	}
	// And the newer file is not written over: the tripwires it holds are the
	// only record of them.
	if err := r.Save(); err == nil {
		t.Fatal("the ledger was written over a file from a newer build")
	}
	content, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(content), `"version": 1`) {
		t.Fatalf("the newer ledger was overwritten: %q %v", content, err)
	}
}

// TestAMissingOrBrokenLedgerIsNotFatal.
func TestAMissingOrBrokenLedgerIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "nothing.json"))
	if err := r.Load(); err != nil {
		t.Fatalf("a missing ledger: %v", err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := New()
	r2.SetPath(broken)
	if err := r2.Load(); err == nil {
		t.Fatal("a broken ledger loaded without a word")
	}
	r3 := New()
	if err := r3.Save(); err != nil {
		t.Fatalf("save with no path: %v", err)
	}
}

// TestAnEntryWithNoIdIsSkipped: a ledger line without an id is a line nobody
// can name, and it does not stop the rest of the ledger from being read.
func TestAnEntryWithNoIdIsSkipped(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "canaries.json")
	raw, _ := json.Marshal(ledgerFile{Version: 1, Seq: 2, Canaries: []Canary{
		{AgentID: "a-1", Label: "nameless"},
		{ID: "c-0002", AgentID: "a-1", Label: "named"},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r.List(); len(got) != 1 || got[0].ID != "c-0002" {
		t.Fatalf("the ledger: %+v", got)
	}
}

// TestRemoveStopsWatchingAndNothingElse.
func TestRemoveStopsWatchingAndNothingElse(t *testing.T) {
	r := New()
	c := plant(t, r, "a-1", "web")
	if err := r.Remove(c.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := r.Remove(c.ID); err != ErrNoSuchCanary {
		t.Fatalf("removing twice: %v", err)
	}
	if got := r.ForHost("a-1"); len(got) != 0 {
		t.Fatalf("a removed canary is still in the list: %+v", got)
	}
	// A verdict about it is ignored, not written back.
	if n := r.RecordCheck("a-1", c.ID+"=changed"); n != 0 {
		t.Fatalf("a check wrote %d verdicts for a removed canary", n)
	}
}

// TestTheRegistryIsSafeUnderConcurrentChecks.  Every beacon that answers a
// check writes into the same ledger, and the console reads it meanwhile.
func TestTheRegistryIsSafeUnderConcurrentChecks(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "canaries.json"))
	var ids []string
	for i := 0; i < 8; i++ {
		ids = append(ids, plant(t, r, "a-1", "c"+itoa(i)).ID)
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				state := []string{StateIntact, StateChanged, StateMissing}[j%3]
				r.RecordCheck("a-1", ids[n]+"="+state)
				_ = r.List()
				_ = r.Save()
			}
		}(i)
	}
	wg.Wait()
	if got := len(r.List()); got != 8 {
		t.Fatalf("the ledger holds %d canaries, not 8", got)
	}
	for _, id := range ids {
		c, _ := r.Get(id)
		if c.State == StatePlanted {
			t.Fatalf("the canary %s was never checked", id)
		}
		if c.CheckedAt.Before(time.Now().Add(-time.Hour)) {
			t.Fatalf("the canary %s was checked in the past", id)
		}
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
