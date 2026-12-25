package artifact

// The retention policy: what the store forgets, and when.  Zero on an axis
// means unlimited, so a store nobody configured behaves as it always did;
// the bounds are evictions of the oldest, never of the newest.

import (
	"testing"
	"time"
)

func namesOf(entries []Entry) []string {
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		names = append(names, e.Name)
	}
	return names
}

// backdate moves one entry's Updated into the past, under the lock the
// store itself would hold.  The test cannot wait ninety days.
func backdate(t *testing.T, s *Store, name string, age time.Duration) {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[name]
	if !ok {
		t.Fatalf("no entry %q to backdate", name)
	}
	e.Updated = time.Now().UTC().Add(-age)
	s.entries[name] = e
}

func TestTheSizeCapEvictsTheOldestFirst(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := s.Put("old.txt", []byte("0123456789ABCDEF")); err != nil {
		t.Fatalf("put old: %v", err)
	}
	if _, err := s.Put("new.txt", []byte("FEDCBA9876543210")); err != nil {
		t.Fatalf("put new: %v", err)
	}
	backdate(t, s, "old.txt", time.Hour)

	s.SetRetention(RetentionPolicy{MaxTotalBytes: 20})
	gone := s.Sweep()
	if len(gone) != 1 || gone[0] != "old.txt" {
		t.Fatalf("swept: %v", gone)
	}
	if got := namesOf(s.List()); len(got) != 1 || got[0] != "new.txt" {
		t.Fatalf("after the sweep: %v", got)
	}

	// The policy rides in the index: a reopened store keeps the bound.
	again, err := Open(dir)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if again.Retention().MaxTotalBytes != 20 {
		t.Fatalf("the policy did not survive a reopen: %+v", again.Retention())
	}

	// And lifting the bound lifts the forgetting with it.
	again.SetRetention(RetentionPolicy{})
	if gone := again.Sweep(); len(gone) != 0 {
		t.Fatalf("an unlimited policy swept: %v", gone)
	}
	if got := namesOf(again.List()); len(got) != 1 {
		t.Fatalf("after the lift: %v", got)
	}
}

func TestTheAgeBoundEvictsWhatIsStale(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if _, err := s.Put("stale.txt", []byte("x")); err != nil {
		t.Fatalf("put stale: %v", err)
	}
	if _, err := s.Put("fresh.txt", []byte("y")); err != nil {
		t.Fatalf("put fresh: %v", err)
	}
	backdate(t, s, "stale.txt", 90*24*time.Hour)

	s.SetRetention(RetentionPolicy{MaxAgeDays: 30})
	gone := s.Sweep()
	if len(gone) != 1 || gone[0] != "stale.txt" {
		t.Fatalf("swept: %v", gone)
	}
	if got := namesOf(s.List()); len(got) != 1 || got[0] != "fresh.txt" {
		t.Fatalf("after the sweep: %v", got)
	}
}
