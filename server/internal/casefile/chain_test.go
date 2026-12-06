package casefile_test

// The chain of custody, from the side of the numbers it returns.
//
// The tests beside this one prove that a chain holds after an edit, a removal
// and a close.  What they do not prove is what the chain *says*: which event
// broke it, whether the head is the hash of the last event, what one event on
// its own hashes to, and the two helpers the console uses to put a hash into a
// case -- `Touch` for an action that is not an artefact, and `HashBytes` for
// the bytes the operator has in their hand.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/casefile"
)

// sha256Of is the hash the test expects, computed here and not by the package
// under test.
func sha256Of(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// aCase opens a case with one artefact and one touch, so the chain has four
// events and not one.
func aCase(t *testing.T) (*casefile.Registry, *casefile.Case) {
	t.Helper()
	r := casefile.New()
	c, err := r.Open("the incident of the ticket", "the notes of the operator", "alice")
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := r.Add(c.ID, "screenshot", "/var/lib/umbra/web-01.png",
		"aa11", "web-01", "t-1", "alice", "the screen of the host", 4096); err != nil {
		t.Fatalf("add: %v", err)
	}
	if err := r.Touch(c.ID, "copied", "/var/lib/umbra/web-01.png", "bob", "copied to the evidence drive"); err != nil {
		t.Fatalf("touch: %v", err)
	}
	got, ok := r.Get(c.ID)
	if !ok {
		t.Fatal("the case is gone")
	}
	return r, got
}

// TestTheChainSaysWhereItBreaks proves the numbers the console shows.
//
// `Verify` returns the number of the first event that does not fit and the
// reason; `Chain` returns the head and every sequence number that does not
// fit.  An edit in the middle of a chain breaks that event and every event
// after it -- that is what a hash chain is -- and the first number is the one
// the operator has to look at.
func TestTheChainSaysWhereItBreaks(t *testing.T) {
	_, c := aCase(t)
	if len(c.Events) < 3 {
		t.Fatalf("the fixture has %d events, which is too few", len(c.Events))
	}
	head, broken := casefile.Chain(c.Events)
	if len(broken) != 0 {
		t.Fatalf("a fresh chain reports %v as broken", broken)
	}
	if head != c.Events[len(c.Events)-1].Hash {
		t.Fatalf("the head %s is not the hash of the last event %s", head, c.Events[len(c.Events)-1].Hash)
	}

	// An edit to the second event: it no longer hashes to its own hash,
	// and the third event no longer links to it.
	edited := append([]casefile.Event(nil), c.Events...)
	edited[1].Note = "a note that was added later"
	_, after := casefile.Chain(edited)
	if len(after) == 0 {
		t.Fatal("an edited event did not break the chain")
	}
	if after[0] != edited[1].Seq {
		t.Fatalf("the chain breaks first at %d, the edit is at %d", after[0], edited[1].Seq)
	}
	// The numbers are distinct: the list is what a console prints as "the
	// chain breaks here", and one event is one place in the story.
	seen := map[int]bool{}
	for _, seq := range after {
		if seen[seq] {
			t.Fatalf("the chain reports the event %d twice: %v", seq, after)
		}
		seen[seq] = true
	}
	// Every event after the edit is broken as well, and none before it.
	for _, seq := range after {
		if seq < edited[1].Seq {
			t.Fatalf("an event before the edit is reported as broken: %v", after)
		}
	}

	// Verify agrees with the first number and gives the reason.
	brokenCase := &casefile.Case{ID: c.ID, Events: edited}
	ok, at, reason := casefile.Verify(brokenCase)
	if ok {
		t.Fatal("Verify accepted an edited chain")
	}
	if at != after[0] {
		t.Fatalf("Verify stops at %d, Chain breaks first at %d", at, after[0])
	}
	if reason == "" {
		t.Fatal("Verify gave no reason")
	}
}

// TestARemovedEventIsADifferentBreak proves the other way a chain is edited.
//
// A removed event leaves a gap: the event after it points at a hash that is no
// longer in the chain.  It is worth its own test because the fix for it is not
// the fix for an edit -- an edit is caught by the hash of the event, a removal
// by the link of the next one -- and a chain that only checked one of them
// would let the other through.
func TestARemovedEventIsADifferentBreak(t *testing.T) {
	_, c := aCase(t)
	shortened := append([]casefile.Event(nil), c.Events[:1]...)
	shortened = append(shortened, c.Events[2:]...)
	_, broken := casefile.Chain(shortened)
	if len(broken) == 0 {
		t.Fatal("a removed event did not break the chain")
	}
	// The break is reported at the event that no longer links, which is
	// the one that was third and is now second.
	if broken[0] != c.Events[2].Seq {
		t.Fatalf("the chain breaks at %d, the gap is before %d", broken[0], c.Events[2].Seq)
	}
	if ok, at, _ := casefile.Verify(&casefile.Case{Events: shortened}); ok || at != c.Events[2].Seq {
		t.Fatalf("Verify says ok=%v at %d", ok, at)
	}
	// A chain with the first event gone is broken at the second event,
	// whose Prev is a hash that is not the empty string.
	withoutFirst := append([]casefile.Event(nil), c.Events[1:]...)
	if _, broken := casefile.Chain(withoutFirst); len(broken) == 0 || broken[0] != c.Events[1].Seq {
		t.Fatalf("a chain without its first event reports %v", broken)
	}
}

// TestAnEmptyChainHasNoHeadAndNoBreak proves the degenerate case a case that
// was never opened would produce.
//
// The head of no events is the empty string and not the hash of the empty
// string: a console compares the head to the empty string to mean "there is
// nothing to verify", and a hash of nothing is a value that looks verified.
func TestAnEmptyChainHasNoHeadAndNoBreak(t *testing.T) {
	head, broken := casefile.Chain(nil)
	if head != "" {
		t.Fatalf("an empty chain has the head %q", head)
	}
	if len(broken) != 0 {
		t.Fatalf("an empty chain reports %v as broken", broken)
	}
	if ok, at, reason := casefile.Verify(&casefile.Case{}); !ok || at != 0 || reason != "" {
		t.Fatalf("an empty case verifies as ok=%v at %d: %q", ok, at, reason)
	}
}

// TestOneEventIsHashedOverItsOwnBytes proves the first event of every chain.
//
// The first event has no previous hash, so its hash is the hash of an empty
// prefix, a separator and its canonical bytes.  It is the only event where the
// previous hash is "", and a chain that started from anything else -- the case
// id, the clock -- would not be reproducible by a third party who has the file.
func TestOneEventIsHashedOverItsOwnBytes(t *testing.T) {
	at := time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	event := casefile.Event{
		Seq: 1, At: at, Actor: "alice", Action: "opened",
		Note: "the case of the incident", Prev: "",
	}
	// The canonical bytes are the fields joined by a bar, with the time in
	// RFC 3339 with nanoseconds, and nothing else: the note is in them, the
	// artefact is empty and stays empty.
	canonical := "1|" + at.Format(time.RFC3339Nano) + "|alice|opened||the case of the incident|"
	sum := sha256Of([]byte("|" + canonical))
	event.Hash = sum
	if _, broken := casefile.Chain([]casefile.Event{event}); len(broken) != 0 {
		t.Fatalf("an event hashed over its own bytes is reported as broken: %v", broken)
	}
	// A single byte of the note changes the hash: the chain covers the
	// text and not only the names of the fields.
	event.Note = "the case of another incident"
	if _, broken := casefile.Chain([]casefile.Event{event}); len(broken) == 0 {
		t.Fatal("a changed note did not change the hash")
	}
}

// TestTouchWritesTheStoryOfTheEvidence proves the action that is not an
// artefact.
//
// "I looked at it", "I copied it off the host": the chain is the story of what
// happened to the evidence, and a story that could only be written by adding a
// new artefact would make the operator add a file for every glance.
func TestTouchWritesTheStoryOfTheEvidence(t *testing.T) {
	r, c := aCase(t)
	before := len(c.Events)
	if err := r.Touch(c.ID, "verified", "aa11", "alice", "the hash matches the note"); err != nil {
		t.Fatalf("touch: %v", err)
	}
	got, _ := r.Get(c.ID)
	if len(got.Events) != before+1 {
		t.Fatalf("the chain holds %d events after a touch, want %d", len(got.Events), before+1)
	}
	last := got.Events[len(got.Events)-1]
	if last.Action != "verified" || last.Actor != "alice" || last.Artefact != "aa11" {
		t.Fatalf("the touched event is %+v", last)
	}
	if last.Note != "the hash matches the note" {
		t.Fatalf("the note of the touch is %q", last.Note)
	}
	if ok, at, reason := casefile.Verify(got); !ok {
		t.Fatalf("the chain broke at %d after a touch: %s", at, reason)
	}
	// A touch on a case that is not there and on a closed case are two
	// different refusals, and neither writes anything.
	if err := r.Touch("c-nope", "verified", "", "alice", ""); err == nil {
		t.Fatal("a touch of a case that does not exist was accepted")
	}
	closed := got.ID
	if err := r.Close(closed, "alice", "done"); err != nil {
		t.Fatalf("close: %v", err)
	}
	if err := r.Touch(closed, "verified", "", "alice", ""); err == nil {
		t.Fatal("a touch of a closed case was accepted")
	}
}

// TestHashBytesIsTheHashOfTheBytes proves the helper the console and the case
// share.
//
// The operator has a file in their hand and the case has a hash.  If the two
// used different helpers -- one a hash of the bytes, the other a hash of the
// base64, one with a prefix -- the verification would fail on evidence that is
// intact, which is the worst kind of false accusation.
func TestHashBytesIsTheHashOfTheBytes(t *testing.T) {
	body := []byte("the evidence as it was copied")
	got := casefile.HashBytes(body)
	if got != sha256Of(body) {
		t.Fatalf("HashBytes gives %q", got)
	}
	if len(got) != 64 {
		t.Fatalf("the hash is %d characters, want 64 of hex", len(got))
	}
	if _, err := hex.DecodeString(got); err != nil {
		t.Fatalf("the hash is not hex: %v", err)
	}
	// Empty bytes have a hash too: the empty file is a file, and "no hash"
	// is the empty string and not the hash of nothing.
	if empty := casefile.HashBytes(nil); empty == "" || empty == got {
		t.Fatalf("the hash of nothing is %q", empty)
	}
	if !strings.EqualFold(casefile.HashBytes([]byte("A")), casefile.HashBytes([]byte("a"))[:0]+casefile.HashBytes([]byte("A"))) {
		t.Fatal("the hash of the same bytes changed")
	}
}

// TestTheRegistryRemembersWhereItLives proves Path, which is the answer to
// "which file do I hand over".
//
// A registry that was loaded from a path and forgot it would make `casefile
// export` write the bundle somewhere the operator does not expect, and the
// answer is one field.
func TestTheRegistryRemembersWhereItLives(t *testing.T) {
	r := casefile.New()
	if got := r.Path(); got != "" {
		t.Fatalf("a registry that was never loaded lives at %q", got)
	}
	dir := t.TempDir()
	path := dir + "/cases.json"
	r.SetPath(path)
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	if got := r.Path(); got != path {
		t.Fatalf("the registry lives at %q, want %q", got, path)
	}
	// A registry loaded from the file knows the file as well.
	again := casefile.New()
	again.SetPath(path)
	if err := again.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := again.Path(); got != path {
		t.Fatalf("a loaded registry lives at %q, want %q", got, path)
	}
}
