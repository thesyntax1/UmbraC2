package dwell_test

import (
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
)

// at is a fixed moment, so a test never reads the wall clock.
func at(hours int) time.Time {
	return time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC).Add(time.Duration(hours) * time.Hour)
}

func TestTheDwellIsTheSpanBetweenTheFirstAndLastMoment(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "shell")
	r.Record("h1", at(6), "ls")
	r.Record("h1", at(30), "persist")

	host, ok := r.Detail("h1")
	if !ok {
		t.Fatal("the host was not found")
	}
	if host.DwellMS != 30*3600*1000 {
		t.Fatalf("dwell = %d ms, want 30h", host.DwellMS)
	}
	if host.Moments != 3 {
		t.Fatalf("moments = %d", host.Moments)
	}
}

// A single moment is not a span.  The first version of this library would
// have returned 0, which reads as "it was here for no time at all" -- the
// opposite of the honest answer, which is that nothing was measured.
func TestOneMomentIsUnknownAndSaysSoInsteadOfZero(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "shell")
	host, _ := r.Detail("h1")
	if host.DwellMS == 0 {
		t.Fatal("a single moment was reported as a zero-length dwell")
	}
	if host.DwellMS != -1 {
		t.Fatalf("dwell = %d, want the unknown marker -1", host.DwellMS)
	}
	if host.Reason == "" {
		t.Fatal("an unknown dwell carries no reason")
	}
}

func TestTheStagesAreTheOrderAnIntrusionMovesIn(t *testing.T) {
	r := dwell.New()
	// recorded out of order on purpose: the report sorts by the intrusion,
	// not by the order the events arrived
	r.Record("h1", at(0), "persist")
	r.Record("h1", at(1), "shell")
	r.Record("h1", at(2), "ls")
	host, _ := r.Detail("h1")
	want := []string{dwell.StageAccess, dwell.StageCollect, dwell.StagePersist}
	if len(host.Stages) != len(want) {
		t.Fatalf("stages = %v", host.Stages)
	}
	for i := range want {
		if host.Stages[i] != want[i] {
			t.Fatalf("stages = %v, want %v", host.Stages, want)
		}
	}
	if host.Deepest != dwell.StagePersist {
		t.Fatalf("deepest = %q", host.Deepest)
	}
}

// An event nobody classified must not be absorbed into a coverage claim: it
// is counted, named, and reported as unclassified.
func TestAnUnclassifiedKindIsNamedAndCountedNowhere(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "shell")
	r.Record("h1", at(1), "something.nobody.mapped")
	report := r.Report()
	if len(report.Unclassified) != 1 || report.Unclassified[0] != "something.nobody.mapped" {
		t.Fatalf("unclassified = %v", report.Unclassified)
	}
	if dwell.Stage("something.nobody.mapped") != dwell.StageUnknown {
		t.Fatal("an unmapped kind got a stage")
	}
}

func TestTheLongestDwellComesFirst(t *testing.T) {
	r := dwell.New()
	r.Record("short", at(0), "shell")
	r.Record("short", at(1), "ls")
	r.Record("long", at(0), "shell")
	r.Record("long", at(48), "persist")
	report := r.Report()
	if len(report.Hosts) != 2 || report.Hosts[0].AgentID != "long" {
		t.Fatalf("order = %v", report.Hosts)
	}
	if report.LongestMS != 48*3600*1000 {
		t.Fatalf("longest = %d", report.LongestMS)
	}
}

// A check-in is a host breathing.  Counting it would make every dwell the age
// of the engagement instead of the age of the activity, which is the number
// an operator actually asks for.
func TestACheckinIsNotAMoment(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "agent.heartbeat", AgentID: "h1", At: at(0)})
	if _, ok := r.Detail("h1"); ok {
		t.Fatal("a heartbeat created a dwell")
	}
}

// A registration is a moment: the way in is when the engagement began.
func TestARegistrationBeginsTheDwell(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "agent.new", AgentID: "h1", At: at(0)})
	host, ok := r.Detail("h1")
	if !ok || host.Moments != 1 {
		t.Fatalf("a registration did not begin the dwell: %+v", host)
	}
}

// A beacon whose transport drops emits a fresh registration on the next
// cycle, and the hub cannot tell that from a host arriving for the first
// time.  The registry can: it already has the host.  Each reconnect counted
// as a moment would fill the timeline with "shell" and bury the work.
func TestRepeatedRegistrationsAreOneEntry(t *testing.T) {
	r := dwell.New()
	for hour := 0; hour < 6; hour++ {
		r.Dispatch(hub.Event{Kind: "agent.new", AgentID: "h1", At: at(hour)})
	}
	host, _ := r.Detail("h1")
	if host.Moments != 1 {
		t.Fatalf("moments = %d, want 1: every reconnect opened a new engagement", host.Moments)
	}
	if host.Kinds[0].Count != 1 {
		t.Fatalf("kinds = %+v", host.Kinds)
	}
}

// A task is one moment, counted when it is queued; its result is the end of
// that same work and not a second thing that happened.  Counting both would
// make a dwell measure the round trip instead of the engagement.
func TestATaskIsOneMomentAndItsResultIsNotASecond(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "task.queued", AgentID: "h1", At: at(0), TaskID: "t1",
		Data: map[string]any{"kind": "shell"}})
	r.Dispatch(hub.Event{Kind: "task.result", AgentID: "h1", At: at(1), TaskID: "t1",
		Data: map[string]any{"kind": "shell", "code": int64(0)}})
	host, _ := r.Detail("h1")
	if host.Moments != 1 {
		t.Fatalf("moments = %d, want 1: the result of a task was counted as a second moment", host.Moments)
	}
}

// A reconnection is the same host coming back.  If it opened a new dwell the
// engagement would restart at every transport hiccup, and a long intrusion
// over an unreliable link would always look short.
func TestAReconnectionDoesNotRestartTheDwell(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "agent.new", AgentID: "h1", At: at(0)})
	r.Dispatch(hub.Event{Kind: "task.queued", AgentID: "h1", At: at(1), TaskID: "t1",
		Data: map[string]any{"kind": "shell"}})
	r.Dispatch(hub.Event{Kind: "agent.online", AgentID: "h1", At: at(2)})
	r.Dispatch(hub.Event{Kind: "agent.new", AgentID: "h1", At: at(2)})
	host, _ := r.Detail("h1")
	// two: the registration and the task.  The reconnect is the same host
	// coming back, not a third thing that happened.
	if host.Moments != 2 {
		t.Fatalf("moments = %d, want 2: the reconnection was counted as a new moment", host.Moments)
	}
	// the span is the span of the work: the reconnect is not a moment, so
	// it neither begins nor ends the timeline
	if want := int64(1 * 3600 * 1000); host.DwellMS != want {
		t.Fatalf("dwell = %d, want %d: a reconnect that is not a moment still moved the span", host.DwellMS, want)
	}
}

// A reconnect is the first moment only when the server has forgotten the
// host -- a restart loses the in-memory timeline, and the reconnect is then
// the earliest thing the new process knows.
func TestAReconnectAfterARestartBeginsTheTimeline(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "agent.online", AgentID: "h1", At: at(0)})
	host, ok := r.Detail("h1")
	if !ok || host.Moments != 1 {
		t.Fatalf("a reconnect to a server that knows nothing of the host was dropped: %+v", host)
	}
}

// A queued task with no kind is a gap in the caller, not a stage of an
// intrusion.  It is counted, and it is named, so the report can say so.
func TestATaskWithoutAKindIsCountedAsUnknown(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "task.queued", AgentID: "h1", At: at(0), TaskID: "t1",
		Data: map[string]any{}})
	host, ok := r.Detail("h1")
	if !ok || host.Moments != 1 {
		t.Fatalf("a queued task with no kind was dropped: %+v", host)
	}
	if host.Kinds[0].Kind != "unknown" {
		t.Fatalf("kind = %q, want unknown", host.Kinds[0].Kind)
	}
}

// The timeline carries the task each moment belongs to, because "which task
// was it" is the next click after "when was it".
func TestTheTimelineNamesTheTask(t *testing.T) {
	r := dwell.New()
	r.Dispatch(hub.Event{Kind: "task.queued", AgentID: "h1", At: at(0), TaskID: "t-abc",
		Data: map[string]any{"kind": "shell"}})
	host, _ := r.Detail("h1")
	if len(host.Timeline) != 1 {
		t.Fatalf("timeline = %v", host.Timeline)
	}
	if host.Timeline[0].Task != "t-abc" {
		t.Fatalf("timeline task = %q, want t-abc", host.Timeline[0].Task)
	}
}

// `unknown` sorts last, but it is not deep: letting it win would report the
// fleet as having reached a stage the map cannot prove.
func TestUnknownIsNeverTheDeepestStage(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "ls")
	r.Record("h1", at(1), "something-nobody-mapped")
	report := r.Report()
	if report.Deepest != dwell.StageCollect {
		t.Fatalf("deepest = %q, want collect: an unmapped kind claimed a stage", report.Deepest)
	}
	if len(report.Unclassified) != 1 || report.Unclassified[0] != "something-nobody-mapped" {
		t.Fatalf("unclassified = %v", report.Unclassified)
	}
}

func TestTheReportSaysNothingWasMeasuredWhenNothingHappened(t *testing.T) {
	report := dwell.New().Report()
	if report.LongestMS != -1 {
		t.Fatalf("an empty fleet reported a dwell of %d", report.LongestMS)
	}
	if report.Note == "" {
		t.Fatal("an empty report has no sentence")
	}
}

func TestTheBoundDropsTheOldestMomentNotTheNewest(t *testing.T) {
	r := dwell.New()
	for i := 0; i < dwell.MaxMoments+10; i++ {
		r.Record("h1", at(i), "ls")
	}
	host, _ := r.Detail("h1")
	if host.Moments != dwell.MaxMoments {
		t.Fatalf("moments = %d, want %d", host.Moments, dwell.MaxMoments)
	}
	// the newest moment is still the last one recorded
	if want := at(dwell.MaxMoments + 9); !host.Last.Equal(want) {
		t.Fatalf("last = %v, want %v: the bound dropped the newest moment", host.Last, want)
	}
}

func TestTheKindsAreCountedMostFrequentFirst(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "ls")
	r.Record("h1", at(1), "ls")
	r.Record("h1", at(2), "shell")
	host, _ := r.Detail("h1")
	if host.Kinds[0].Kind != "ls" || host.Kinds[0].Count != 2 {
		t.Fatalf("kinds = %+v", host.Kinds)
	}
	if host.Kinds[0].Stage != dwell.StageCollect {
		t.Fatalf("a kind count lost its stage: %+v", host.Kinds[0])
	}
}

func TestTheHumanDurationReadsInDaysWhenTheDwellIsLong(t *testing.T) {
	r := dwell.New()
	r.Record("h1", at(0), "shell")
	r.Record("h1", at(24*6+5), "persist") // six days and five hours
	report := r.Report()
	if got := report.Note; !contains(got, "6d05h") {
		t.Fatalf("note = %q, want a dwell written in days", got)
	}
}

func contains(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return false
}
