package dossier

// The file of a host had no test.
//
// A dossier is the page an operator reads at the end of an engagement -- "what
// do we know about this machine, and what did we do to it" -- and it is made
// only of counts and sentences.  So every way it can be wrong is a wrong
// sentence: work counted under the wrong heading, a broken thing that is not
// named, a gap that is not said, a page that says "0 failed" for a host whose
// tasks all failed because none of them is in a state the count knows.
//
// The package does not read the store: the caller hands it the records.  That
// is what makes it testable here, and it is also the contract -- the dossier is
// a rendering of records, not a second source of truth.

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/approval"
	"github.com/thesyntax1/UmbraC2/server/internal/canary"
	"github.com/thesyntax1/UmbraC2/server/internal/health"
)

func baseHost() Host {
	now := time.Now().UTC()
	return Host{
		ID:        "a-1",
		Host:      "db-01",
		OS:        "linux",
		Arch:      "amd64",
		User:      "root",
		Version:   "0.1.0",
		Transport: "http",
		State:     "online",
		FirstSeen: now.Add(-48 * time.Hour),
		LastSeen:  now.Add(-time.Minute),
		Checkins:  12,
		Health:    health.Report{Score: 80, Grade: "good"},
		Tasks: []Task{
			{ID: "t-1", Kind: "triage", State: "done", Created: now.Add(-3 * time.Hour)},
			{ID: "t-2", Kind: "triage", State: "failed", Created: now.Add(-2 * time.Hour)},
			{ID: "t-3", Kind: "find", State: "queued", Created: now.Add(-time.Hour)},
		},
	}
}

// TestTheWorkIsCounted, by the state it is in.
func TestTheWorkIsCounted(t *testing.T) {
	d := Build(baseHost())
	if d.Done != 1 || d.Failed != 1 || d.Pending != 1 {
		t.Fatalf("the counts: %d done, %d failed, %d waiting", d.Done, d.Failed, d.Pending)
	}
	if d.Kinds["triage"] != 2 || d.Kinds["find"] != 1 {
		t.Fatalf("the kinds: %v", d.Kinds)
	}
	if len(d.Tasks) != 3 {
		t.Fatalf("the tasks of the page: %d", len(d.Tasks))
	}
}

// TestTheNewestTaskIsFirst: the task that ran last is the one the operator was
// waiting for.
func TestTheNewestTaskIsFirst(t *testing.T) {
	d := Build(baseHost())
	for i := 1; i < len(d.Tasks); i++ {
		if d.Tasks[i-1].Created.Before(d.Tasks[i].Created) {
			t.Fatalf("the tasks are not newest first: %v", []string{
				d.Tasks[0].ID, d.Tasks[1].ID, d.Tasks[2].ID})
		}
	}
	if d.Tasks[0].ID != "t-3" {
		t.Fatalf("the newest task is %q", d.Tasks[0].ID)
	}
}

// TestTwoTasksAtTheSameMomentHaveAnOrder.
//
// The store hands the tasks of one host in a map, so two tasks created in the
// same millisecond arrive in either order -- and a page that changes between two
// readings of the same host is a page an operator cannot cite.  The tie is
// broken by the id, which is the only other thing that is unique.
func TestTwoTasksAtTheSameMomentHaveAnOrder(t *testing.T) {
	h := baseHost()
	when := time.Now().UTC()
	h.Tasks = []Task{
		{ID: "t-a", Kind: "find", State: "done", Created: when},
		{ID: "t-b", Kind: "find", State: "done", Created: when},
	}
	first := Build(h)
	for i := 0; i < 20; i++ {
		again := Build(h)
		for j := range first.Tasks {
			if first.Tasks[j].ID != again.Tasks[j].ID {
				t.Fatalf("two readings of one host disagree: %v vs %v",
					first.Tasks[j].ID, again.Tasks[j].ID)
			}
		}
	}
}

// TestTheStatesTheCountDoesNotKnowAreNotDone.
//
// The count has three buckets and the store has more states than that: a task
// that is `delivered`, `claimed`, `expired` or `cancelled` is not done and not
// failed, and counting it as "waiting" is the honest reading -- it has not
// answered.  What must never happen is a task that is counted in no bucket at
// all, because then the three numbers on the page do not add up to the work the
// host was given.
func TestTheStatesTheCountDoesNotKnowAreNotDone(t *testing.T) {
	h := baseHost()
	h.Tasks = []Task{
		{ID: "t-1", Kind: "triage", State: "delivered"},
		{ID: "t-2", Kind: "triage", State: "claimed"},
		{ID: "t-3", Kind: "triage", State: "expired"},
		{ID: "t-4", Kind: "triage", State: "cancelled"},
		{ID: "t-5", Kind: "triage", State: "dead"},
		{ID: "t-6", Kind: "triage", State: ""},
	}
	d := Build(h)
	total := d.Done + d.Failed + d.Pending + d.Stopped
	if total != len(h.Tasks) {
		t.Fatalf("the walk shows %d of %d tasks: %d done, %d failed, %d waiting, %d stopped",
			total, len(h.Tasks), d.Done, d.Failed, d.Pending, d.Stopped)
	}
	if d.Done != 0 || d.Failed != 0 {
		t.Fatalf("a task that has not answered was counted as answered: %+v", d)
	}
	// The ones the store ended without an answer are not waiting for
	// one: an operator who reads "3 waiting" plans for three answers
	// that are never coming.
	if d.Stopped != 3 {
		t.Fatalf("the tasks that stopped: %d, want 3 (cancelled, expired, dead)", d.Stopped)
	}
	if d.Pending != 3 {
		t.Fatalf("the tasks that still wait: %d, want 3 (delivered, claimed, empty)", d.Pending)
	}
}

// TestABrokenThingIsNamed: a broken persistence entry, a touched canary, a
// request nobody decided.
func TestABrokenThingIsNamed(t *testing.T) {
	h := baseHost()
	h.Persist = []Persist{
		{Technique: "cron", State: "installed", Location: "/etc/cron.d/x"},
		{Technique: "service", State: "broken", Location: "/etc/systemd/system/y.service"},
	}
	h.Canaries = []canary.Canary{
		{ID: "c-1", Label: "the web server", State: canary.StateIntact},
		{ID: "c-2", Label: "the payroll", State: canary.StateChanged},
		{ID: "c-3", Label: "the backups", State: canary.StateMissing},
	}
	h.Approvals = []approval.Request{
		{ID: "r-1", Kind: "forensics.wipe", State: approval.StatePending},
		{ID: "r-2", Kind: "triage", State: approval.StateApproved},
	}
	d := Build(h)
	if d.PersistBroken != 1 {
		t.Fatalf("the broken entries: %d", d.PersistBroken)
	}
	joined := strings.Join(d.Summary, "\n")
	for _, want := range []string{"1 persistence entries are broken",
		`the canary "the payroll" was touched`,
		`the canary "the backups" is gone`,
		`the request "forensics.wipe" waits for a decision`} {
		if !strings.Contains(joined, want) {
			t.Errorf("the page does not say %q:\n%s", want, joined)
		}
	}
	// The intact canary and the approved request are not news.
	if strings.Contains(joined, "the web server") {
		t.Errorf("the page reports an intact canary as a problem:\n%s", joined)
	}
	if strings.Count(joined, "waits for a decision") != 1 {
		t.Errorf("the page reports a decided request as pending:\n%s", joined)
	}
}

// TestWhatIsMissingIsSaid.  A host that never checked in has no posture and no
// persistence, and the page says so rather than showing empty tables.
func TestWhatIsMissingIsSaid(t *testing.T) {
	d := Build(Host{ID: "a-9"})
	joined := strings.Join(d.Gaps, "\n")
	for _, want := range []string{"never answered", "version of the implant is unknown",
		"account the implant runs as is unknown", "never ran a task"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the gaps do not say %q:\n%s", want, joined)
		}
	}
	// The posture is not part of the identity: a host has one only after
	// an evasion task reported it, and the page says that too.
	for _, want := range []string{"posture of the host is unknown",
		"has never impersonated an account"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the gaps do not say %q:\n%s", want, joined)
		}
	}
	// And a host the server knows in full has no gaps to report, so the
	// page does not warn about a host that is fine.
	h := baseHost()
	h.Posture = "production server"
	h.Impersonation = "svc-backup"
	full := Build(h)
	if len(full.Gaps) != 0 {
		t.Fatalf("a complete host has gaps: %v", full.Gaps)
	}
}

// TestTheSummaryAlwaysSaysWhoTheHostIs, even when the server knows almost
// nothing: the first line is the host, and a page whose first line is empty is
// a page the operator cannot tell from another.
func TestTheSummaryAlwaysSaysWhoTheHostIs(t *testing.T) {
	d := Build(Host{ID: "a-9"})
	if len(d.Summary) == 0 {
		t.Fatal("a host with no facts has no summary at all")
	}
	first := d.Summary[0]
	if !strings.Contains(first, "a-9") {
		t.Fatalf("the first line does not name the host: %q", first)
	}
	if !strings.Contains(first, "unknown") {
		t.Fatalf("an unknown state is not said: %q", first)
	}
	// The name of the machine, when there is one, is used instead of the id.
	named := Build(baseHost())
	if !strings.HasPrefix(named.Summary[0], "db-01") {
		t.Fatalf("the summary uses the id instead of the name: %q", named.Summary[0])
	}
}

// TestTheKindsLineIsOrderedByHowMuchWork: the line is read at a glance, so the
// kind that was run most is the one the eye lands on.  Equal counts are ordered
// by name, so two readings of one host print the same line.
func TestTheKindsLineIsOrderedByHowMuchWork(t *testing.T) {
	got := kindsLine(map[string]int{"find": 1, "triage": 5, "whoami": 1})
	if got != "triage 5, find 1, whoami 1" {
		t.Fatalf("the kinds line: %q", got)
	}
	if kindsLine(nil) != "none" {
		t.Fatalf("an empty histogram: %q", kindsLine(nil))
	}
	// Two readings agree.
	for i := 0; i < 20; i++ {
		if again := kindsLine(map[string]int{"find": 1, "triage": 5, "whoami": 1}); again != got {
			t.Fatalf("the line is not stable: %q vs %q", got, again)
		}
	}
}

// TestThePageOfAHost: the lines the console prints, in the order it prints
// them, and no section for a thing that is not there.
func TestThePageOfAHost(t *testing.T) {
	h := baseHost()
	h.Posture = "production server"
	h.Impersonation = "svc-backup"
	d := Build(h)
	page := d.Line()
	for _, want := range []string{
		"db-01  linux, amd64  online  score 80 (good)",
		"the host answered 12 times",
		"the work: 1 done, 1 failed, 1 waiting",
		"the kinds of the work: triage 2, find 1",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not print %q:\n%s", want, page)
		}
	}
	// A thing that is not there is not a heading with nothing under it.
	for _, unwanted := range []string{"the persistence:", "the canaries:", "the notes:",
		"the watched paths:", "the work that stopped:", "what is not known:"} {
		if strings.Contains(page, unwanted) {
			t.Errorf("the page prints an empty section %q:\n%s", unwanted, page)
		}
	}
}

// TestThePageShowsTheSectionsThatExist.
func TestThePageShowsTheSectionsThatExist(t *testing.T) {
	h := baseHost()
	h.Tags = []string{"db", "linux"}
	h.Persist = []Persist{{Technique: "cron", State: "installed", Location: "/etc/cron.d/x"}}
	h.Canaries = []canary.Canary{{ID: "c-1", Label: "the web server", State: canary.StateIntact}}
	h.Notes = []string{"the accountant's laptop, not the server"}
	d := Build(h)
	page := d.Line()
	for _, want := range []string{
		"tags: db, linux",
		"the persistence:",
		"cron               installed  /etc/cron.d/x",
		"the canaries:",
		"c-1        intact     the web server",
		"the notes:",
		"the accountant's laptop, not the server",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not print %q:\n%s", want, page)
		}
	}
}

// TestTheHostsRecordsAreNotThePages.
//
// Build copies what it is handed, and the page it returns is a value: an
// operator who edits the page -- or a console that does -- must not be editing
// the server's records through it.  A shared slice is the quiet way a report
// changes the thing it reports on.
func TestTheHostsRecordsAreNotThePages(t *testing.T) {
	h := baseHost()
	h.Tags = []string{"db"}
	h.Notes = []string{"a note"}
	d := Build(h)

	// Change the page.
	d.Tags[0] = "changed"
	d.Notes[0] = "changed"

	// The host it was built from is untouched.
	if h.Tags[0] != "db" {
		t.Fatalf("the page shares the tags of the host: %v", h.Tags)
	}
	if h.Notes[0] != "a note" {
		t.Fatalf("the page shares the notes of the host: %v", h.Notes)
	}
}

// TestBuildDoesNotReorderTheHostsTasks.  Build sorts its own copy; the caller's
// slice is the caller's, and a store that hands over its live slice must not be
// sorted underneath it.
func TestBuildDoesNotReorderTheHostsTasks(t *testing.T) {
	h := baseHost()
	before := make([]string, len(h.Tasks))
	for i, task := range h.Tasks {
		before[i] = task.ID
	}
	_ = Build(h)
	for i, task := range h.Tasks {
		if task.ID != before[i] {
			t.Fatalf("Build reordered the caller's tasks: %v -> %v", before,
				[]string{h.Tasks[0].ID, h.Tasks[1].ID, h.Tasks[2].ID})
		}
	}
}

// TestTheHistogramIsTheShelfAndNotTheRecords.  The map of kinds is built by the
// dossier and handed back; a caller that edits it edits its own copy.
func TestTheHistogramIsTheShelfAndNotTheRecords(t *testing.T) {
	h := baseHost()
	d := Build(h)
	d.Kinds["triage"] = 99
	again := Build(h)
	if again.Kinds["triage"] != 2 {
		t.Fatalf("two dossiers share a histogram: %v", again.Kinds)
	}
}

// TestTheGradeAndTheScoreAreTheHealths, not the dossier's own opinion.
func TestTheGradeAndTheScoreAreTheHealths(t *testing.T) {
	h := baseHost()
	h.Health = health.Report{Score: 12, Grade: "critical",
		Parts: []health.Part{{Name: "checkin", Weight: 30, Value: 0, Note: "the host is silent"}}}
	d := Build(h)
	if d.Score != 12 || d.Grade != "critical" {
		t.Fatalf("the dossier invented a score: %d %q", d.Score, d.Grade)
	}
	if len(d.Parts) != 1 || d.Parts[0].Name != "checkin" {
		t.Fatalf("the parts of the score: %+v", d.Parts)
	}
	if !strings.Contains(d.Summary[0], "12 (critical)") {
		t.Fatalf("the summary does not carry the health: %q", d.Summary[0])
	}
}

// TestTheWatchersAndTheApprovalsAreCarried, one per line, and a watch that
// drifted is a thing the page says.
func TestTheWatchersAreCarried(t *testing.T) {
	h := baseHost()
	h.Watches = []Watch{
		{ID: "b-1", Path: "/etc/passwd", State: "present"},
		{ID: "b-2", Path: "/etc/sudoers", State: "changed", Changes: 2},
	}
	d := Build(h)
	if len(d.Watches) != 2 || d.Watches[1].Changes != 2 {
		t.Fatalf("the watches: %+v", d.Watches)
	}
}

// TestTheWorkThatStoppedIsOnThePage: a task that was cancelled or gave up is
// named, with the reason, in a section of its own -- not left in the list of
// the work as if the host might still answer it.
func TestTheWorkThatStoppedIsOnThePage(t *testing.T) {
	h := baseHost()
	h.Tasks = []Task{
		{ID: "t-1", Kind: "triage", State: "done", Created: time.Now().Add(-3 * time.Hour)},
		{ID: "t-2", Kind: "wipe.survey", State: "failed", Err: "the host did not answer",
			Created: time.Now().Add(-2 * time.Hour)},
		{ID: "t-3", Kind: "forensics.wipe", State: "cancelled", Created: time.Now().Add(-time.Hour)},
		{ID: "t-4", Kind: "hunt.scan", State: "dead", Err: "three attempts failed",
			Created: time.Now().Add(-30 * time.Minute)},
	}
	d := Build(h)
	page := d.Line()
	if !strings.Contains(page, "the work that stopped:") {
		t.Fatalf("the page does not name the work that stopped:\n%s", page)
	}
	for _, want := range []string{"t-3        cancelled  forensics.wipe",
		"t-4        dead       hunt.scan", "three attempts failed"} {
		if !strings.Contains(page, want) {
			t.Errorf("the stopped section does not say %q:\n%s", want, page)
		}
	}
	// A task that is done, or that failed and answered, is not in the
	// section: "failed" is an answer and the summary already carries it.
	stopped := page[strings.Index(page, "the work that stopped:"):]
	if strings.Contains(stopped, "t-1") || strings.Contains(stopped, "t-2") {
		t.Errorf("the stopped section carries a task that answered:\n%s", stopped)
	}
	// And it is not repeated in the summary as work that is waiting.
	if strings.Contains(strings.Join(d.Summary, "\n"), "4 waiting") {
		t.Errorf("the summary counts the stopped work as waiting: %v", d.Summary)
	}
	if !strings.Contains(strings.Join(d.Summary, "\n"), "0 waiting, 2 stopped") {
		t.Errorf("the summary does not split the open work: %v", d.Summary)
	}
}

// TestAHostThatStoppedNothingSaysNothingAboutStopping: the common page stays
// short.
func TestAHostThatStoppedNothingSaysNothingAboutStopping(t *testing.T) {
	d := Build(baseHost())
	if strings.Contains(d.Line(), "the work that stopped:") {
		t.Fatalf("the page has a stopped section with nothing in it:\n%s", d.Line())
	}
	for _, line := range d.Summary {
		if strings.Contains(line, "stopped") {
			t.Fatalf("the summary counts stopped work that is not there: %q", line)
		}
	}
}

// TestTheWatchedPathsAreOnThePage: a watched path that moved is work the
// operator has to do, and it was on the wire and in the dossier but on no page.
func TestTheWatchedPathsAreOnThePage(t *testing.T) {
	h := baseHost()
	h.Watches = []Watch{
		{ID: "b-0007", Path: "/etc/passwd", State: "changed", Changes: 2, Label: "the login file"},
		{ID: "b-0008", Path: "/etc/sudoers", State: "present"},
	}
	page := Build(h).Line()
	if !strings.Contains(page, "the watched paths:") {
		t.Fatalf("the page does not print the watched paths:\n%s", page)
	}
	for _, want := range []string{"b-0007     changed    /etc/passwd  the login file",
		"b-0008     present    /etc/sudoers"} {
		if !strings.Contains(page, want) {
			t.Errorf("the page does not print %q:\n%s", want, page)
		}
	}
	// The order the caller gave is the order the page shows: the
	// baseline sorts its own list, and the page does not re-sort it.
	first := strings.Index(page, "b-0007")
	second := strings.Index(page, "b-0008")
	if first < 0 || second < 0 || first > second {
		t.Errorf("the watched paths are not in the order they were handed over:\n%s", page)
	}
}

// TestAHostWhoseMachineIsUnknownIsNotBracketed.  The empty join of the os and
// the arch is "(, )", a bracket with a comma in it that reads as a fact.
func TestAHostWhoseMachineIsUnknownIsNotBracketed(t *testing.T) {
	page := Build(Host{ID: "a-9"}).Line()
	if strings.Contains(page, "(, )") {
		t.Fatalf("the page prints an empty pair of brackets:\n%s", page)
	}
	if !strings.Contains(page, "what it runs is unknown") {
		t.Fatalf("the page does not say that it does not know:\n%s", page)
	}
	if !strings.Contains(page, "is unknown, score") {
		t.Fatalf("an empty state is printed as empty:\n%s", page)
	}
	// A host that reported only one of the two says the one it has.
	half := Build(Host{ID: "a-8", OS: "linux"})
	if !strings.Contains(half.Line(), "a-8  linux  ") {
		t.Fatalf("the page drops the os it has:\n%s", half.Line())
	}
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

var _ = fmt.Sprintf
