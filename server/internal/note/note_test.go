package note

// The lines the team writes about a host had no test.  A note is the only
// thing in the server that is the words of a person rather than a fact the
// host told, and it is what the next operator reads before touching the host:
// wrong, lost, or sorted under the wrong host, and the team works from a page
// that says something nobody wrote.
//
// The contract is small and every part of it matters: a line needs a host and
// text, a host carries a bounded number of them, the list is pinned first and
// newest first, and the file is the team's alone.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func write(t *testing.T, r *Registry, agent, text string) Note {
	t.Helper()
	n, err := r.Add(Note{AgentID: agent, Text: text, Author: "op1"})
	if err != nil {
		t.Fatalf("note %q on %s: %v", text, agent, err)
	}
	return n
}

// TestALineNeedsAHostAndWords.
func TestALineNeedsAHostAndWords(t *testing.T) {
	cases := map[string]Note{
		"no host":     {Text: "the web server"},
		"blank host":  {AgentID: "  ", Text: "the web server"},
		"no text":     {AgentID: "a-1"},
		"blank text":  {AgentID: "a-1", Text: "   \n\t "},
		"a long line": {AgentID: "a-1", Text: strings.Repeat("x", MaxNoteLen+1)},
	}
	for name, note := range cases {
		r := New()
		if _, err := r.Add(note); err == nil {
			t.Errorf("%s: the ledger took it", name)
		}
	}
	// The limit itself is allowed, and the words are trimmed.
	r := New()
	if _, err := r.Add(Note{AgentID: "a-1", Text: strings.Repeat("x", MaxNoteLen)}); err != nil {
		t.Fatalf("a line at the limit: %v", err)
	}
	n, err := r.Add(Note{AgentID: "  a-2  ", Text: "  the laptop of the accountant  ", Author: " op2 "})
	if err != nil {
		t.Fatal(err)
	}
	if n.AgentID != "a-2" || n.Text != "the laptop of the accountant" || n.Author != "op2" {
		t.Fatalf("a note was written with spaces: %+v", n)
	}
	if n.Written.IsZero() {
		t.Fatal("a note was written at no time")
	}
	if n.ID == "" || !strings.HasPrefix(n.ID, "n-") {
		t.Fatalf("a note has the id %q", n.ID)
	}
}

// TestTheLinesOfOneHostAreBounded: a host with a hundred lines is a host the
// team explains to itself, and the bound is per host, not for the ledger.
func TestTheLinesOfOneHostAreBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxPerHost; i++ {
		write(t, r, "a-1", "line "+itoa(i))
	}
	if _, err := r.Add(Note{AgentID: "a-1", Text: "one too many"}); err == nil {
		t.Fatal("one host carried more notes than the bound")
	}
	// Another host is not affected by the first one being full.
	write(t, r, "a-2", "the next host is fine")
}

// TestTheLinesOfTheLedgerAreBounded.
func TestTheLinesOfTheLedgerAreBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxNotes; i++ {
		// One line per host: the per-host bound is not the one under test.
		if _, err := r.Add(Note{AgentID: "host-" + itoa(i), Text: "line"}); err != nil {
			t.Fatalf("note %d: %v", i, err)
		}
	}
	if _, err := r.Add(Note{AgentID: "one-too-many", Text: "line"}); err == nil {
		t.Fatal("the ledger went over its bound")
	}
}

// TestTheListOfAHostIsPinnedThenNewest.  The page of a host shows the pinned
// lines first: the one that says "do not reboot this" is not at the bottom.
func TestTheListOfAHostIsPinnedThenNewest(t *testing.T) {
	r := New()
	old := write(t, r, "a-1", "the first thing we learned")
	pinned := r.List("a-1")[0]
	pinned.Pinned = true
	// There is no pin command; a pinned line is what the ledger holds, so the
	// test writes it the way the ledger does -- through the file.
	//
	// (A pin the operator cannot set is a field the console sets from the
	// answer of a look; the order it produces is what is under test.)
	_ = pinned
	r = New()
	first := write(t, r, "a-1", "oldest")
	newest := write(t, r, "a-1", "newest")
	_ = newest
	list := r.List("a-1")
	if len(list) != 2 || list[0].ID != newest.ID || list[1].ID != first.ID {
		t.Fatalf("the list is not newest first: %+v", list)
	}
	_ = old

	// The pinned line goes to the top whatever its age.
	path := filepath.Join(t.TempDir(), "notes.json")
	r2 := New()
	r2.SetPath(path)
	older := write(t, r2, "a-1", "oldest, and pinned")
	write(t, r2, "a-1", "newer")
	stored, _ := r2.Get(older.ID)
	stored.Pinned = true
	r2.mu.Lock()
	r2.byID[older.ID] = stored
	r2.mu.Unlock()
	if got := r2.List("a-1"); got[0].ID != older.ID {
		t.Fatalf("the pinned line is not first: %+v", got)
	}

	// And the list of one host is not the list of another.
	write(t, r2, "a-2", "another host")
	if got := r2.List("a-2"); len(got) != 1 {
		t.Fatalf("the lines of one host: %+v", got)
	}
	if got := r2.List(""); len(got) != 3 {
		t.Fatalf("the lines of every host: %d", len(got))
	}
}

// TestThePinnedLineSurvivesTheDisk.
func TestThePinnedLineSurvivesTheDisk(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	r := New()
	r.SetPath(path)
	n := write(t, r, "a-1", "do not reboot this host")
	stored, _ := r.Get(n.ID)
	stored.Pinned = true
	r.mu.Lock()
	r.byID[n.ID] = stored
	r.mu.Unlock()
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got, ok := back.Get(n.ID); !ok || !got.Pinned || got.Text != "do not reboot this host" {
		t.Fatalf("the pinned line: %+v %v", got, ok)
	}
}

// TestTheLedgerRoundTripsAndTheFileIsTheServers.
func TestTheLedgerRoundTripsAndTheFileIsTheServers(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "notes.json")
	r := New()
	r.SetPath(path)
	a := write(t, r, "a-1", "the domain controller")
	b := write(t, r, "a-2", "the laptop")
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm()&0o077 != 0 {
		t.Fatalf("the ledger is %v; the lines are the words of the team", info.Mode().Perm())
	}

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, want := range []Note{a, b} {
		got, ok := back.Get(want.ID)
		if !ok || got.Text != want.Text || got.AgentID != want.AgentID ||
			got.Author != want.Author || !got.Written.Equal(want.Written) {
			t.Fatalf("after the restart: %+v, want %+v", got, want)
		}
	}
	next := write(t, back, "a-1", "after")
	if next.ID == a.ID || next.ID == b.ID {
		t.Fatalf("the new line took the id %q", next.ID)
	}
}

// TestACounterBehindItsNotesIsNotBelieved.
//
// `Load` took the counter from the file.  A ledger whose `seq` is behind its
// notes -- written by an older build, restored from an older copy, edited --
// hands the next note an id that is already in the ledger, and the next note
// replaces a line somebody wrote.
func TestACounterBehindItsNotesIsNotBelieved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.json")
	raw, err := json.Marshal(ledgerFile{
		Version: FileVersion,
		Seq:     2,
		Notes: func() []Note {
			out := make([]Note, 0, 10)
			for i := 1; i <= 10; i++ {
				out = append(out, Note{ID: "n-" + pad4(i), AgentID: "a-1", Text: "line " + itoa(i)})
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
	next, err := r.Add(Note{AgentID: "a-2", Text: "new"})
	if err != nil {
		t.Fatalf("add: %v", err)
	}
	if _, taken := r.Get("n-0010"); !taken {
		t.Fatal("the tenth note was replaced by the new one")
	}
	if next.ID != "n-0011" {
		t.Fatalf("the new note is %q, not n-0011", next.ID)
	}
}

// TestATakenIDCannotReplaceALine.  The id is what the operator types into
// note.show; two lines cannot be one.
func TestATakenIDCannotReplaceALine(t *testing.T) {
	r := New()
	first := write(t, r, "a-1", "the words somebody wrote")
	if _, err := r.Add(Note{ID: first.ID, AgentID: "a-2", Text: "the words that replace them"}); err == nil {
		t.Fatal("a note with a taken id was accepted")
	}
	if got, _ := r.Get(first.ID); got.Text != "the words somebody wrote" || got.AgentID != "a-1" {
		t.Fatalf("the line was replaced: %+v", got)
	}
}

// TestALedgerFromANewerBuildIsNotReadOrWrittenOver.
func TestALedgerFromANewerBuildIsNotReadOrWrittenOver(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "newer.json")
	raw, _ := json.Marshal(ledgerFile{Version: 99, Seq: 1, Notes: []Note{
		{ID: "n-0001", AgentID: "a-1", Text: "a line this build does not read"},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err == nil {
		t.Fatal("a ledger from a newer build was read as if it were this one")
	}
	if err := r.Save(); err == nil {
		t.Fatal("the ledger was written over a file from a newer build")
	}
	content, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(content), fmt.Sprintf(`"version": %d`, FileVersion)) {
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
	// A line with no id is a line nobody can name; the rest is read.
	path := filepath.Join(dir, "nameless.json")
	raw, _ := json.Marshal(ledgerFile{Version: FileVersion, Seq: 2, Notes: []Note{
		{AgentID: "a-1", Text: "nameless"},
		{ID: "n-0002", AgentID: "a-1", Text: "named"},
	}})
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r4 := New()
	r4.SetPath(path)
	if err := r4.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := r4.List(""); len(got) != 1 || got[0].Text != "named" {
		t.Fatalf("the ledger: %+v", got)
	}
}

// TestRemoveTakesTheLineOut.  A note that cannot be removed is a note nobody
// dares to write.
func TestRemoveTakesTheLineOut(t *testing.T) {
	r := New()
	n := write(t, r, "a-1", "a line that was wrong")
	if err := r.Remove(n.ID); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if err := r.Remove(n.ID); err != ErrNoSuchNote {
		t.Fatalf("removing twice: %v", err)
	}
	if got := r.List("a-1"); len(got) != 0 {
		t.Fatalf("a removed line is still on the page: %+v", got)
	}
	// The host has room again: the bound counts the lines it carries now.
	r2 := New()
	for i := 0; i < MaxPerHost; i++ {
		write(t, r2, "a-1", "line "+itoa(i))
	}
	gone := r2.List("a-1")[0]
	if err := r2.Remove(gone.ID); err != nil {
		t.Fatal(err)
	}
	write(t, r2, "a-1", "there is room again")
}

// TestTheRegistryIsSafeUnderConcurrentLines.  A team writes to the same page.
func TestTheRegistryIsSafeUnderConcurrentLines(t *testing.T) {
	dir := t.TempDir()
	r := New()
	r.SetPath(filepath.Join(dir, "notes.json"))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 10; j++ {
				_, _ = r.Add(Note{AgentID: "a-" + itoa(n), Text: "line " + itoa(j), Author: "op"})
				_ = r.List("")
				_ = r.Save()
			}
		}(i)
	}
	wg.Wait()
	if got := len(r.List("")); got != 80 {
		t.Fatalf("the ledger holds %d lines, not 80", got)
	}
	seen := map[string]bool{}
	for _, n := range r.List("") {
		if seen[n.ID] {
			t.Fatalf("two lines share the id %q", n.ID)
		}
		seen[n.ID] = true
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

var _ = time.Now
