package baseline

// The baseline had no test.  It answers one question -- "is this host the host
// we saw yesterday?" -- and it answers it from three things: the entry, the
// digest of the last look, and the counter of the drifts.  Every way that
// answer can be wrong is a hunt that misses, or an operator who is told a file
// was touched when it was not.
//
// The states are the contract, and the transitions are the interesting part:
// unknown -> present, present -> changed, present -> missing, missing ->
// appeared.  The file on the host is never written: the baseline only reads.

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
// a fixture
// ---------------------------------------------------------------------------

func watch(t *testing.T, r *Registry, agent, path string) Entry {
	t.Helper()
	entry, err := r.Add(Entry{AgentID: agent, Path: path, Label: "test", AddedBy: "op1"})
	if err != nil {
		t.Fatalf("watch %s on %s: %v", path, agent, err)
	}
	return entry
}

// look records one snapshot and returns the drifts it reported.
func look(r *Registry, agent, path string, size int64, digest string, exists bool) []Drift {
	return r.Record(agent, []Snapshot{{
		Path: path, Size: size, SHA256: digest, Exists: exists,
		ModTime: time.Now().Unix(),
	}})
}

func stateOf(t *testing.T, r *Registry, id string) Entry {
	t.Helper()
	entry, ok := r.Get(id)
	if !ok {
		t.Fatalf("the entry %s is gone", id)
	}
	return entry
}

// ---------------------------------------------------------------------------
// the states
// ---------------------------------------------------------------------------

// TestAPathNobodyLookedAtIsUnknown.  The package says it: what is not known is
// said.  An operator who thinks a file is untouched when nobody ever looked is
// an operator who is wrong.
func TestAPathNobodyLookedAtIsUnknown(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/etc/ssh/sshd_config")
	if entry.State != StateUnknown {
		t.Fatalf("a new path is %q, not unknown", entry.State)
	}
	if entry.Digest != "" {
		t.Fatal("a path nobody looked at has a digest")
	}
	if entry.Changes != 0 {
		t.Fatalf("a path nobody looked at has %d changes", entry.Changes)
	}
}

// TestTheFirstLookIsNotADrift.  Nothing was seen before, so nothing moved: the
// first look makes the file present and must not raise a hunt for the whole
// baseline at once.
func TestTheFirstLookIsNotADrift(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/etc/passwd")
	if drifts := look(r, "a-1", "/etc/passwd", 2048, "aa", true); len(drifts) != 0 {
		t.Fatalf("the first look reported %d drifts", len(drifts))
	}
	got := stateOf(t, r, entry.ID)
	if got.State != StatePresent || got.Digest != "aa" || got.Size != 2048 {
		t.Fatalf("after the first look: %+v", got)
	}
	if got.Changes != 0 {
		t.Fatalf("the first look counted as %d changes", got.Changes)
	}
	if got.Seen.IsZero() {
		t.Fatal("the look was not recorded as seen")
	}
}

// TestTheTransitions: present -> changed -> present -> missing -> appeared.
// Each one is a different sentence to the operator, and the counter of the
// changes follows the drifts, not the looks.
func TestTheTransitions(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/etc/sudoers")

	look(r, "a-1", "/etc/sudoers", 100, "aa", true)
	if got := stateOf(t, r, entry.ID); got.State != StatePresent {
		t.Fatalf("present: %q", got.State)
	}

	drifts := look(r, "a-1", "/etc/sudoers", 120, "bb", true)
	if len(drifts) != 1 || drifts[0].State != StateChanged {
		t.Fatalf("changed: %+v", drifts)
	}
	if drifts[0].Before != "aa" || drifts[0].After != "bb" {
		t.Fatalf("the drift does not say what it was and what it is: %+v", drifts[0])
	}
	got := stateOf(t, r, entry.ID)
	if got.Changes != 1 || got.Changed.IsZero() {
		t.Fatalf("after a change: %+v", got)
	}

	// The same content twice is one change, not two.
	if drifts := look(r, "a-1", "/etc/sudoers", 120, "bb", true); len(drifts) != 0 {
		t.Fatalf("an unchanged file reported %d drifts", len(drifts))
	}
	if got := stateOf(t, r, entry.ID); got.State != StatePresent || got.Changes != 1 {
		t.Fatalf("an unchanged file: %+v", got)
	}

	// Gone.
	drifts = look(r, "a-1", "/etc/sudoers", 0, "", false)
	if len(drifts) != 1 || drifts[0].State != StateMissing {
		t.Fatalf("missing: %+v", drifts)
	}
	got = stateOf(t, r, entry.ID)
	if got.State != StateMissing || got.Digest != "" || got.Size != 0 {
		t.Fatalf("a missing file keeps a digest: %+v", got)
	}

	// Still gone: one missing, not a drift every minute.
	if drifts := look(r, "a-1", "/etc/sudoers", 0, "", false); len(drifts) != 0 {
		t.Fatalf("a file that is still gone drifted again: %+v", drifts)
	}

	// Back.
	drifts = look(r, "a-1", "/etc/sudoers", 140, "cc", true)
	if len(drifts) != 1 || drifts[0].State != StateAppeared {
		t.Fatalf("appeared: %+v", drifts)
	}
	got = stateOf(t, r, entry.ID)
	if got.State != StateAppeared || got.Digest != "cc" {
		t.Fatalf("a file that came back: %+v", got)
	}
	// And the next look with the same content is present again, not appeared.
	if drifts := look(r, "a-1", "/etc/sudoers", 140, "cc", true); len(drifts) != 0 {
		t.Fatalf("the look after an appearance: %+v", drifts)
	}
	_ = r.Record("a-1", nil)
	if got := stateOf(t, r, entry.ID); got.State != StatePresent && got.State != StateAppeared {
		t.Fatalf("no snapshots changed the state to %q", got.State)
	}
}

// TestAFileThatComesBackDifferentIsStillAnAppearance, and the drift says what
// it is now.  The operator is told one thing: the file that went came back.
func TestAFileThatComesBackDifferentIsStillAnAppearance(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/usr/local/bin/agent")
	look(r, "a-1", "/usr/local/bin/agent", 10, "aa", true)
	look(r, "a-1", "/usr/local/bin/agent", 0, "", false)
	drifts := look(r, "a-1", "/usr/local/bin/agent", 20, "zz", true)
	if len(drifts) != 1 || drifts[0].State != StateAppeared || drifts[0].After != "zz" {
		t.Fatalf("back with other content: %+v", drifts)
	}
	if got := stateOf(t, r, entry.ID); got.Changes != 0 {
		t.Fatalf("an appearance counted as %d changes", got.Changes)
	}
}

// TestAFindingAboutAPathNobodyWatchesIsIgnored: the look may have run against
// a baseline that was replaced, and it must not invent an entry.
func TestAFindingAboutAPathNobodyWatchesIsIgnored(t *testing.T) {
	r := New()
	watch(t, r, "a-1", "/etc/passwd")
	if drifts := look(r, "a-1", "/etc/shadow", 10, "aa", true); len(drifts) != 0 {
		t.Fatalf("an unwatched path drifted: %+v", drifts)
	}
	if drifts := look(r, "a-2", "/etc/passwd", 10, "aa", true); len(drifts) != 0 {
		t.Fatalf("a path that is watched on another host drifted here: %+v", drifts)
	}
	if got := len(r.List("", "")); got != 1 {
		t.Fatalf("a finding created an entry: %d entries", got)
	}
}

// TestOneLookIsBounded: the metadata of one answer cannot be a megabyte of
// paths, and dropping the rest is better than refusing the look.
func TestOneLookIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxSnapshots+10; i++ {
		watch(t, r, "a-1", "/etc/f-"+itoa(i))
	}
	snaps := make([]Snapshot, 0, MaxSnapshots+10)
	for i := 0; i < MaxSnapshots+10; i++ {
		snaps = append(snaps, Snapshot{Path: "/etc/f-" + itoa(i), Size: 1, SHA256: "aa", Exists: true})
	}
	r.Record("a-1", snaps)
	seen := 0
	for _, entry := range r.List("a-1", "") {
		if !entry.Seen.IsZero() {
			seen++
		}
	}
	if seen != MaxSnapshots {
		t.Fatalf("one look recorded %d paths, the bound is %d", seen, MaxSnapshots)
	}
}

// ---------------------------------------------------------------------------
// the registry
// ---------------------------------------------------------------------------

// TestTheWatchesTheRegistryCannotKeep.
func TestTheWatchesTheRegistryCannotKeep(t *testing.T) {
	cases := map[string]Entry{
		"no path":    {AgentID: "a-1"},
		"no host":    {Path: "/etc/passwd"},
		"long path":  {AgentID: "a-1", Path: "/" + strings.Repeat("p", MaxPathLen)},
		"long note":  {AgentID: "a-1", Path: "/x", Note: strings.Repeat("n", MaxNoteLen+1)},
		"long label": {AgentID: "a-1", Path: "/x", Label: strings.Repeat("l", MaxLabelLen+1)},
		"blank path": {AgentID: "a-1", Path: "   "},
	}
	for name, entry := range cases {
		r := New()
		if _, err := r.Add(entry); err == nil {
			t.Errorf("%s: the registry kept it", name)
		}
	}
}

// TestTheSamePathIsWatchedOncePerHost, and the same path on two hosts is two
// watches.
func TestTheSamePathIsWatchedOncePerHost(t *testing.T) {
	r := New()
	watch(t, r, "a-1", "/etc/passwd")
	if _, err := r.Add(Entry{AgentID: "a-1", Path: "/etc/passwd"}); err != ErrDuplicate {
		t.Fatalf("the same path twice on one host: %v", err)
	}
	// The whitespace of a path is not part of the path.
	if _, err := r.Add(Entry{AgentID: "a-1", Path: "  /etc/passwd  "}); err != ErrDuplicate {
		t.Fatalf("the same path with spaces: %v", err)
	}
	watch(t, r, "a-2", "/etc/passwd")
}

// TestTheBaselineIsBounded.
func TestTheBaselineIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxEntries; i++ {
		if _, err := r.Add(Entry{AgentID: "a-1", Path: "/p/" + itoa(i)}); err != nil {
			t.Fatalf("entry %d: %v", i, err)
		}
	}
	if _, err := r.Add(Entry{AgentID: "a-1", Path: "/one-too-many"}); err == nil {
		t.Fatal("the baseline went over its bound")
	}
}

// TestTheListFiltersAndSorts: the console reads the list as it comes, and an
// operator who asks for the paths that moved gets the paths that moved.
func TestTheListFiltersAndSorts(t *testing.T) {
	r := New()
	b := watch(t, r, "a-2", "/etc/ssh/sshd_config")
	a := watch(t, r, "a-1", "/etc/passwd")
	look(r, "a-2", "/etc/ssh/sshd_config", 1, "aa", true)
	look(r, "a-2", "/etc/ssh/sshd_config", 2, "bb", true)

	all := r.List("", "")
	if len(all) != 2 || all[0].ID != a.ID || all[1].ID != b.ID {
		t.Fatalf("the list is not sorted by host then path: %+v", all)
	}
	if got := r.List("a-1", ""); len(got) != 1 || got[0].Path != "/etc/passwd" {
		t.Fatalf("the list of one host: %+v", got)
	}
	if got := r.List("", StateChanged); len(got) != 1 || got[0].ID != b.ID {
		t.Fatalf("the list of the changed paths: %+v", got)
	}
	if got := r.Paths("a-1"); len(got) != 1 || got[0] != "/etc/passwd" {
		t.Fatalf("the paths of a host: %v", got)
	}
}

// TestRemoveTakesTheWatchAndNotTheFile.
func TestRemoveTakesTheWatchAndNotTheFile(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/etc/passwd")
	if err := r.Remove(entry.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := r.Remove(entry.ID); err != ErrNoSuchEntry {
		t.Fatalf("removing twice: %v", err)
	}
	// The path can be watched again, and it starts from nothing.
	back := watch(t, r, "a-1", "/etc/passwd")
	if back.ID == entry.ID || back.State != StateUnknown || back.Changes != 0 {
		t.Fatalf("the watch came back with its memory: %+v", back)
	}
}

// TestTheFileOnTheHostIsNeverTouched.  The registry hashes nothing itself and
// writes nothing; it is handed snapshots.  A test that watches a real file and
// finds it unchanged is the only way to say that from the outside.
func TestTheFileOnTheHostIsNeverTouched(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "watched.conf")
	if err := os.WriteFile(path, []byte("Port 22\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	r := New()
	watch(t, r, "a-1", path)
	look(r, "a-1", path, 8, "aa", true)
	look(r, "a-1", path, 8, "aa", false)
	r.Remove(r.List("", "")[0].ID)
	after, err := os.Stat(path)
	if err != nil {
		t.Fatalf("the watched file is gone: %v", err)
	}
	if before.Mode() != after.Mode() || before.Size() != after.Size() {
		t.Fatal("the baseline changed the file it watches")
	}
	content, err := os.ReadFile(path)
	if err != nil || string(content) != "Port 22\n" {
		t.Fatalf("the watched file was rewritten: %q %v", content, err)
	}
}

// ---------------------------------------------------------------------------
// the file
// ---------------------------------------------------------------------------

// TestTheBaselineRoundTrips writes the baseline, reads it back, and the watch
// continues where it was: the digest, the counter and the history.
func TestTheBaselineRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "baseline.json")
	r := New()
	r.SetPath(path)
	entry := watch(t, r, "a-1", "/etc/passwd")
	look(r, "a-1", "/etc/passwd", 10, "aa", true)
	look(r, "a-1", "/etc/passwd", 20, "bb", true)
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the baseline is %v; it says what the team watches", info.Mode().Perm())
	}

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	// The state is what the last look found: the second look found the file
	// touched, so the watch is `changed` until a look finds it untouched.
	got := stateOf(t, back, entry.ID)
	if got.State != StateChanged || got.Digest != "bb" || got.Changes != 1 {
		t.Fatalf("after the restart: %+v", got)
	}
	if back.Seq() != r.Seq() {
		t.Fatalf("the counter is %d after the restart, was %d", back.Seq(), r.Seq())
	}
	// The next watch gets an id nothing holds.
	next := watch(t, back, "a-2", "/etc/passwd")
	if next.ID == entry.ID {
		t.Fatalf("the new watch reused the id %q", entry.ID)
	}
}

// TestANewWatchAfterARestartDoesNotOverwriteAnOldOne.
//
// `Add` takes the id of the entry it is handed and writes it into the shelf.
// The operator path never sets one, but the package is a library and the field
// is exported: an entry with the id of a watch already in the baseline replaced
// that watch -- a path stops being watched, silently, and the operator who
// asked to watch a second path is told the first one's id back.
func TestANewWatchAfterARestartDoesNotOverwriteAnOldOne(t *testing.T) {
	r := New()
	first := watch(t, r, "a-1", "/etc/passwd")
	if _, err := r.Add(Entry{ID: first.ID, AgentID: "a-2", Path: "/etc/shadow"}); err == nil {
		t.Fatal("an entry with a taken id was accepted")
	}
	if got := stateOf(t, r, first.ID); got.AgentID != "a-1" || got.Path != "/etc/passwd" {
		t.Fatalf("the first watch was overwritten: %+v", got)
	}
}

// TestACounterThatWouldCollideIsNotTrusted.
//
// A baseline file whose `seq` is behind its entries is a file that was written
// by an older build, or edited, or restored from a copy of an older state.  The
// next watch takes an id that is already on the shelf and replaces it.  The
// counter is the shelf's to compute: it is raised to the highest id the file
// holds when the file is read.
func TestACounterThatWouldCollideIsNotTrusted(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "baseline.json")
	raw, err := json.MarshalIndent(registryFile{
		Version: 1,
		Seq:     2, // wrong: there are ten watches
		Entries: func() []Entry {
			out := make([]Entry, 0, 10)
			for i := 1; i <= 10; i++ {
				out = append(out, Entry{ID: "b-" + pad4(i), AgentID: "a-1",
					Path: "/p/" + itoa(i), State: StateUnknown})
			}
			return out
		}(),
	}, "", "  ")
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
	next, err := r.Add(Entry{AgentID: "a-2", Path: "/new"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, taken := r.Get("b-0010"); !taken {
		t.Fatal("the tenth watch was overwritten by the new one")
	}
	if next.ID != "b-0011" {
		t.Fatalf("the new watch is %q, not b-0011", next.ID)
	}
	if got := len(r.List("", "")); got != 11 {
		t.Fatalf("the shelf holds %d watches, not 11", got)
	}
	// Take one out and add another: a counter that only ever rises means an
	// id is never reused for a different path.
	b := r.List("", "")[0]
	if err := r.Remove(b.ID); err != nil {
		t.Fatal(err)
	}
	after, err := r.Add(Entry{AgentID: "a-3", Path: "/after"})
	if err != nil {
		t.Fatal(err)
	}
	if after.ID == b.ID {
		t.Fatalf("the id of a removed watch was reused: %q", after.ID)
	}
}

// TestAMissingOrBrokenBaselineIsNotFatal.
func TestAMissingOrBrokenBaselineIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "nothing.json"))
	if err := r.Load(); err != nil {
		t.Fatalf("a missing baseline: %v", err)
	}
	broken := filepath.Join(dir, "broken.json")
	if err := os.WriteFile(broken, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := New()
	r2.SetPath(broken)
	if err := r2.Load(); err == nil {
		t.Fatal("a broken baseline loaded without a word")
	}
	r3 := New()
	if err := r3.Save(); err != nil {
		t.Fatalf("save with no path: %v", err)
	}
}

// TestABaselineFromTheFutureIsNotReadAsEmptiness.  The version field is there
// so a file written by a newer build is refused rather than read in part: a
// watch that is silently dropped is a path nobody watches any more.
func TestABaselineFromTheFutureIsNotRead(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "newer.json")
	raw, _ := json.Marshal(registryFile{Version: 99, Seq: 1, Entries: []Entry{
		{ID: "b-0001", AgentID: "a-1", Path: "/x", State: StateUnknown},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err == nil {
		t.Fatal("a baseline from a newer build was read as if it were this one")
	}
}

// ---------------------------------------------------------------------------
// the report of the look
// ---------------------------------------------------------------------------

// TestParseSnapshots: the findings travel as one short JSON string in the
// metadata of an answer, and a line that does not fit is dropped rather than
// stopping the baseline from being written.
func TestParseSnapshots(t *testing.T) {
	if got := ParseSnapshots(""); got != nil {
		t.Fatalf("an empty report: %v", got)
	}
	if got := ParseSnapshots("null"); got != nil {
		t.Fatalf("null: %v", got)
	}
	if got := ParseSnapshots("not json"); got != nil {
		t.Fatalf("garbage: %v", got)
	}
	raw := `[{"path":"/etc/passwd","size":10,"mtime":1700000000,"sha256":"aa","exists":true},` +
		`{"path":"  ","size":1,"exists":true},` +
		`{"path":"/etc/shadow","size":2,"sha256":"bb","exists":false}]`
	got := ParseSnapshots(raw)
	if len(got) != 2 || got[0].Path != "/etc/passwd" || got[1].Path != "/etc/shadow" {
		t.Fatalf("the report: %+v", got)
	}
	if got[0].SHA256 != "aa" || got[1].Exists {
		t.Fatalf("the fields of the report: %+v", got)
	}
	// The report goes through the baseline: what the operator reads and what
	// the server keeps cannot disagree.
	r := New()
	watch(t, r, "a-1", "/etc/passwd")
	r.Record("a-1", ParseSnapshots(raw))
	if entry := r.List("a-1", "")[0]; entry.Digest != "aa" || entry.Size != 10 {
		t.Fatalf("the report did not reach the ledger: %+v", entry)
	}
}

// TestTheModelUnixTimeOfTheLookIsKept.
func TestTheModelUnixTimeOfTheLookIsKept(t *testing.T) {
	r := New()
	entry := watch(t, r, "a-1", "/etc/passwd")
	r.Record("a-1", []Snapshot{{Path: "/etc/passwd", Size: 1, SHA256: "aa", Exists: true, ModTime: 1700000000}})
	got := stateOf(t, r, entry.ID)
	if got.ModTime.Unix() != 1700000000 {
		t.Fatalf("the time of the file is %v", got.ModTime)
	}
	// A look that does not carry one does not erase the last one.
	r.Record("a-1", []Snapshot{{Path: "/etc/passwd", Size: 1, SHA256: "aa", Exists: true}})
	if got := stateOf(t, r, entry.ID); got.ModTime.Unix() != 1700000000 {
		t.Fatalf("a look without a time erased it: %v", got.ModTime)
	}
}

// TestTheRegistryIsSafeUnderConcurrentLooks.  The answers of the fleet arrive
// on their own goroutines and every one of them records.
func TestTheRegistryIsSafeUnderConcurrentLooks(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "baseline.json"))
	for i := 0; i < 8; i++ {
		watch(t, r, "a-1", "/p/"+itoa(i))
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			path := "/p/" + itoa(n)
			for j := 0; j < 20; j++ {
				look(r, "a-1", path, int64(j), "d"+itoa(j), j%3 != 2)
				_ = r.List("", "")
				_ = r.Save()
			}
		}(i)
	}
	wg.Wait()
	if got := len(r.List("", "")); got != 8 {
		t.Fatalf("the shelf holds %d watches after 160 looks", got)
	}
}

// TestConcurrentWatchesDoNotShareAnId.
func TestConcurrentWatchesDoNotShareAnId(t *testing.T) {
	r := New()
	var wg sync.WaitGroup
	ids := make(chan string, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			if entry, err := r.Add(Entry{AgentID: "a-1", Path: "/p/" + itoa(n)}); err == nil {
				ids <- entry.ID
			}
		}(i)
	}
	wg.Wait()
	close(ids)
	seen := map[string]bool{}
	for id := range ids {
		if seen[id] {
			t.Fatalf("two watches were given the id %q", id)
		}
		seen[id] = true
	}
	if got := len(r.List("", "")); got != len(seen) {
		t.Fatalf("the shelf holds %d watches, %d were created", got, len(seen))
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
