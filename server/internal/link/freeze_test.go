package link_test

// The freeze: "stop everyone, I need to look at this."
//
// It is the lock of an engagement, and it is the one place in the server where a
// refusal is the feature.  The rules that matter are not the ones about time --
// they are the ones about *which* commands are refused: reading is never
// refused, or an incident cannot be understood; the command that lifts the lock
// is never refused, or the lock is final; and a lock with no end is not swept
// away by a clock, because the person who set it meant it.

import (
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/link"
	"github.com/thesyntax1/UmbraC2/server/internal/rbac"
)

// aServer is a link server with no socket behind it: the freeze is a state of the
// server, and reading it needs neither a store nor a listener.
func aServer(t *testing.T) *link.Server {
	t.Helper()
	return link.New(config.Default(), nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
}

// TestNothingIsRefusedWithoutAFreeze is the control: the lock is a state, and a
// server that was never locked refuses nothing.
func TestNothingIsRefusedWithoutAFreeze(t *testing.T) {
	s := aServer(t)
	for _, cmd := range []string{"shell", "agent.kill", "wipe.run", "engagement.freeze",
		"agents.list", "dossier.get"} {
		if why := s.FrozenRefusal(cmd); why != "" {
			t.Errorf("%q was refused on an unfrozen server: %s", cmd, why)
		}
	}
	if _, frozen, _ := s.FreezeState(); frozen {
		t.Fatal("a server that was never frozen says it is frozen")
	}
}

// TestAFreezeStopsTheHands.
func TestAFreezeStopsTheHands(t *testing.T) {
	s := aServer(t)
	moment := s.Freeze("alice", "  the accountant is asking questions  ", time.Time{})
	if moment.By != "alice" {
		t.Errorf("the hand that set the lock: %q", moment.By)
	}
	if moment.Note != "the accountant is asking questions" {
		t.Errorf("the note was not trimmed: %q", moment.Note)
	}
	if moment.Since.IsZero() {
		t.Error("the moment has no time")
	}
	for _, cmd := range []string{"shell", "agent.kill", "wipe.run", "task.submit"} {
		why := s.FrozenRefusal(cmd)
		if why == "" {
			t.Errorf("%q was not refused under a freeze", cmd)
			continue
		}
		if !strings.Contains(why, "alice") {
			t.Errorf("the refusal does not name the hand that froze it: %s", why)
		}
		if !strings.Contains(why, cmd) {
			t.Errorf("the refusal does not name the command: %s", why)
		}
		if !strings.Contains(why, "lifted by hand") {
			t.Errorf("a freeze with no end says when it ends: %s", why)
		}
	}
}

// TestReadingIsNeverRefused.  The engagement under a freeze is exactly the
// engagement a viewer has to be able to look at: a lock that also blinds the team
// is a lock nobody can act on.
func TestReadingIsNeverRefused(t *testing.T) {
	s := aServer(t)
	s.Freeze("alice", "an incident", time.Time{})
	// Every command whose minimum role is the viewer's is a reading, and the
	// rule is what rbac says it is, not what a list in this file says: a
	// command this test forgets is not a command the server refuses.
	readings := 0
	for _, cmd := range []string{"agents.list", "agents.info", "dossier.get",
		"dossier.list", "task.list", "task.get", "audit.tail", "events.list",
		"engagement.state", "server.stats", "whoami"} {
		if rbac.MinRole(cmd) != rbac.Viewer {
			t.Fatalf("%q is not a reading in the role table", cmd)
		}
		readings++
		if why := s.FrozenRefusal(cmd); why != "" {
			t.Errorf("a reading was refused under a freeze: %q -- %s", cmd, why)
		}
	}
	if readings == 0 {
		t.Fatal("no reading was tested")
	}
}

// TestTheLockItselfIsNotRefused.  A freeze that refused its own command could not
// be extended, and one that refused the thaw would be final.  This is the rule
// the whole feature stands on.
func TestTheLockItselfIsNotRefused(t *testing.T) {
	s := aServer(t)
	s.Freeze("alice", "an incident", time.Time{})
	if why := s.FrozenRefusal("engagement.freeze"); why != "" {
		t.Fatalf("the freeze refused its own command: %s", why)
	}
}

// TestTheRefusalsAreCounted.  The count is the record of how loud the engagement
// was while it was held: a team waiting politely and a team fighting the lock are
// two different incidents, and the operator who holds the lock should see which.
func TestTheRefusalsAreCounted(t *testing.T) {
	s := aServer(t)
	s.Freeze("alice", "an incident", time.Time{})
	if _, _, n := s.FreezeState(); n != 0 {
		t.Fatalf("a fresh freeze has %d refusals", n)
	}
	s.FrozenRefusal("shell")
	s.FrozenRefusal("wipe.run")
	// A reading is not a refusal, and it is not counted as one.
	s.FrozenRefusal("agents.list")
	if _, frozen, n := s.FreezeState(); !frozen || n != 2 {
		t.Fatalf("the refusals: %d, frozen: %v", n, frozen)
	}
	if got := s.LastRefused(); got != "wipe.run" {
		t.Errorf("the last refusal: %q", got)
	}
	// And the count starts again with the next freeze: it is the record of one
	// lock, not a lifetime total.
	s.Thaw("bob")
	s.Freeze("alice", "another incident", time.Time{})
	if _, _, n := s.FreezeState(); n != 0 {
		t.Fatalf("the count carried over to the next freeze: %d", n)
	}
	if got := s.LastRefused(); got != "" {
		t.Errorf("the last refusal carried over: %q", got)
	}
}

// TestThawingNamesBothHands.  The record of a lock names who set it and who
// lifted it: an incident review asks both questions.
func TestThawingNamesBothHands(t *testing.T) {
	s := aServer(t)
	moment := s.Freeze("alice", "an incident", time.Time{})
	got, ok := s.Thaw("bob")
	if !ok {
		t.Fatal("a freeze could not be lifted")
	}
	if !got.Since.Equal(moment.Since) || got.By != "alice" {
		t.Fatalf("the moment that was lifted: %+v", got)
	}
	if who := s.ThawedBy(); who != "bob" {
		t.Fatalf("the hand that lifted the lock: %q", who)
	}
	if _, frozen, _ := s.FreezeState(); frozen {
		t.Fatal("the server is still frozen after the thaw")
	}
	// Lifting a lock that is not there is not an error, and it says so.
	if _, ok := s.Thaw("carol"); ok {
		t.Fatal("a thaw of nothing reported a freeze")
	}
}

// TestAFreezeWithAnEndSaysWhen, and the sweep lifts it when the moment passes.
func TestAFreezeWithAnEndSaysWhen(t *testing.T) {
	s := aServer(t)
	until := time.Now().UTC().Add(10 * time.Minute).Truncate(time.Second)
	s.Freeze("alice", "a break", until)
	why := s.FrozenRefusal("shell")
	if !strings.Contains(why, until.Format(time.RFC3339)) {
		t.Fatalf("the refusal does not say when the lock ends: %s", why)
	}
	// Before the moment, the sweep leaves it alone.
	if _, swept := s.SweepFreeze(until.Add(-time.Second)); swept {
		t.Fatal("a freeze was swept before its moment")
	}
	if _, frozen, _ := s.FreezeState(); !frozen {
		t.Fatal("the freeze was lifted before its moment")
	}
	// At the moment, it is lifted.
	got, swept := s.SweepFreeze(until)
	if !swept {
		t.Fatal("a freeze was not swept at its moment")
	}
	if got.By != "alice" {
		t.Fatalf("the moment that ran out: %+v", got)
	}
	if _, frozen, _ := s.FreezeState(); frozen {
		t.Fatal("the server is still frozen after the sweep")
	}
}

// TestAFreezeWithNoEndIsNotSwept.  A lock set by hand stands until a hand lifts
// it, because the person who set it meant it.  A clock that thaws it after a day
// would be the server deciding an incident is over.
func TestAFreezeWithNoEndIsNotSwept(t *testing.T) {
	s := aServer(t)
	s.Freeze("alice", "until further notice", time.Time{})
	for _, now := range []time.Time{
		time.Now().UTC().Add(24 * time.Hour),
		time.Now().UTC().Add(365 * 24 * time.Hour),
		{},
	} {
		if _, swept := s.SweepFreeze(now); swept {
			t.Fatalf("a freeze with no end was swept at %v", now)
		}
	}
	if _, frozen, _ := s.FreezeState(); !frozen {
		t.Fatal("the freeze with no end is gone")
	}
}

// TestSweepingNothingIsNothing, and a server that was never frozen survives it.
func TestSweepingNothingIsNothing(t *testing.T) {
	s := aServer(t)
	if _, swept := s.SweepFreeze(time.Now().UTC()); swept {
		t.Fatal("an unfrozen server swept a freeze")
	}
}

// TestAnExpiredFreezeThatWasNotSweptStillRefuses.
//
// The sweep runs on a timer, and between two sweeps a freeze whose moment has
// passed is still in the state.  It must keep refusing: the moment has passed but
// nobody has lifted it, and a lock that stopped working a few seconds before it
// stopped existing is a window in which the hands are free -- which is exactly
// what the lock exists to prevent.  This is a decision, and it is pinned here.
func TestAnExpiredFreezeThatWasNotSweptStillRefuses(t *testing.T) {
	s := aServer(t)
	until := time.Now().UTC().Add(-time.Minute)
	s.Freeze("alice", "a break that is over", until)
	if why := s.FrozenRefusal("shell"); why == "" {
		t.Fatal("a freeze whose moment passed but was not swept let the hands through")
	}
}

// TestAWeakFreezeIsOverwrittenByAStrongOne.  A freeze with an end that is replaced
// by one without takes the longer of the two rules: the new lock is the one in
// force, and the count starts again.
func TestAWeakFreezeIsOverwrittenByAStrongOne(t *testing.T) {
	s := aServer(t)
	s.Freeze("alice", "a break", time.Now().UTC().Add(time.Minute))
	s.FrozenRefusal("shell")
	until := time.Now().UTC().Add(24 * time.Hour)
	s.Freeze("bob", "the whole day", until)
	moment, frozen, n := s.FreezeState()
	if !frozen || moment.By != "bob" || !moment.Until.Equal(until) {
		t.Fatalf("the freeze in force: %+v", moment)
	}
	if n != 0 {
		t.Fatalf("the refusals of the old lock survived: %d", n)
	}
	// And the sweep of the first lock's moment does not lift this one.
	if _, swept := s.SweepFreeze(time.Now().UTC().Add(2 * time.Minute)); swept {
		t.Fatal("the sweep of the old moment lifted the new lock")
	}
}

// TestTheFreezeIsSafeUnderContention.  The lock is read on every command and set
// by one: two goroutines that both believe they hold it is a lock that is not one.
// The race detector is the assertion; the counts are what has to add up.
func TestTheFreezeIsSafeUnderContention(t *testing.T) {
	s := aServer(t)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 200; i++ {
			s.Freeze("alice", "churn", time.Time{})
			s.Thaw("bob")
		}
	}()
	for i := 0; i < 200; i++ {
		s.FrozenRefusal("shell")
		_, _, _ = s.FreezeState()
		_ = s.ThawedBy()
		_ = s.LastRefused()
	}
	<-done
}
