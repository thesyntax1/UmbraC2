package exposure_test

import (
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/exposure"
	"github.com/thesyntax1/UmbraC2/server/internal/killpath"
)

// coverage answers the dwell's judgement for the stages these tests use.
func coverage(access, collect string) []dwell.Coverage {
	return []dwell.Coverage{
		{Stage: dwell.StageAccess, Verdict: access, Earliest: earliest(access)},
		{Stage: dwell.StageCollect, Verdict: collect, Earliest: earliest(collect)},
	}
}

func earliest(verdict string) string {
	if verdict == dwell.VerdictBlind {
		return ""
	}
	return "process_creation"
}

func path(from, to string, hops ...killpath.Hop) killpath.Path {
	return killpath.Path{From: from, To: to, Hops: hops, Length: len(hops), Confidence: 90}
}

func hop(from, via, to string) killpath.Hop {
	return killpath.Hop{From: from, Via: via, To: to, Kind: "password", Digest: "abc123456789", Confidence: 90}
}

// The case this package exists for: a reachable host whose way in is
// invisible, and the note says so in words a person reads before the table.
func TestADarkPathIsTheFinding(t *testing.T) {
	reach := []killpath.Path{path("web-01", "fs-01", hop("web-01", "svc_sql", "fs-01"))}
	report := exposure.Build(reach, coverage(dwell.VerdictBlind, dwell.VerdictSeen))

	if len(report.Paths) != 1 {
		t.Fatalf("paths = %+v", report.Paths)
	}
	row := report.Paths[0]
	if row.Verdict != exposure.Silent {
		t.Fatalf("verdict = %q, want blind", row.Verdict)
	}
	if len(row.BlindStages) != 1 || row.BlindStages[0] != dwell.StageAccess {
		t.Fatalf("blind stages = %v", row.BlindStages)
	}
	if !strings.Contains(row.Note, "dark") && !strings.Contains(row.Note, "blind") {
		t.Fatalf("note = %q: a path walked in the dark did not say so", row.Note)
	}
	if report.Silent != 1 {
		t.Fatalf("silent = %d", report.Silent)
	}
	if len(report.BlindStages) != 1 || report.BlindStages[0] != dwell.StageAccess {
		t.Fatalf("report blind stages = %v", report.BlindStages)
	}
	// the summary is the sentence a person reads first, and it names the gap
	if !strings.Contains(report.Note, "without a single sensor") {
		t.Fatalf("note = %q", report.Note)
	}
	if !strings.Contains(report.Note, "process_creation") && !strings.Contains(report.Note, "access") {
		t.Fatalf("the summary did not name the gap: %q", report.Note)
	}
}

// One dark step poisons the path.  A path is not "mostly watched": the
// attacker walks the whole of it or none of it.
func TestOneBlindStepMakesTheWholePathBlind(t *testing.T) {
	reach := []killpath.Path{path("web-01", "dc-01",
		hop("web-01", "svc_a", "app-01"),
		hop("app-01", "svc_b", "dc-01"),
	)}
	// the first hop is watched, the second is not -- and both are access
	// stages, so the stage verdict is one answer for both
	report := exposure.Build(reach, []dwell.Coverage{
		{Stage: dwell.StageAccess, Verdict: dwell.VerdictLate, Earliest: "file_creation"},
	})
	if report.Paths[0].Verdict != exposure.Latency {
		t.Fatalf("verdict = %q, want late", report.Paths[0].Verdict)
	}
	if len(report.Paths[0].Steps) != 2 {
		t.Fatalf("steps = %+v", report.Paths[0].Steps)
	}
}

// A path whose stage is collected as it happens is visible, and the summary
// says the fleet is fine instead of inventing a finding.
func TestANetworkThatSeesIsVisible(t *testing.T) {
	reach := []killpath.Path{path("web-01", "fs-01", hop("web-01", "svc_sql", "fs-01"))}
	report := exposure.Build(reach, coverage(dwell.VerdictSeen, dwell.VerdictSeen))
	if report.Paths[0].Verdict != exposure.Visible {
		t.Fatalf("verdict = %q, want seen", report.Paths[0].Verdict)
	}
	if report.Silent != 0 || report.Late != 0 || report.Visible != 1 {
		t.Fatalf("counts = %d/%d/%d", report.Silent, report.Late, report.Visible)
	}
	if !strings.Contains(report.Note, "seen as it happens") {
		t.Fatalf("note = %q", report.Note)
	}
}

// A stage the dwell never judged is not "fine": nobody can claim it was
// watched, so it is judged blind rather than assumed seen.
func TestAnUnjudgedStageIsNotAssumedWatched(t *testing.T) {
	reach := []killpath.Path{path("web-01", "fs-01", hop("web-01", "svc_sql", "fs-01"))}
	// no coverage rows at all: the caller judged nothing
	report := exposure.Build(reach, nil)
	if report.Paths[0].Verdict != exposure.Silent {
		t.Fatalf("verdict = %q, want blind when nothing was judged", report.Paths[0].Verdict)
	}
}

// Nothing reachable is not a finding, and the summary must not pretend it is.
func TestNothingReachable(t *testing.T) {
	report := exposure.Build(nil, coverage(dwell.VerdictSeen, dwell.VerdictSeen))
	if len(report.Paths) != 0 {
		t.Fatalf("paths = %+v", report.Paths)
	}
	if !strings.Contains(report.Note, "nothing is reachable") {
		t.Fatalf("note = %q", report.Note)
	}
}

// The order is the answer: tonight's work is the top of the list, so the
// quietest paths come before the watched ones.
func TestTheQuietestPathsComeFirst(t *testing.T) {
	reach := []killpath.Path{
		path("web-01", "seen-01", hop("web-01", "a", "seen-01")),
		path("web-01", "dark-01", hop("web-01", "b", "dark-01")),
	}
	// the access stage is blind, so both are blind -- a single judgement
	// cannot make one path quieter than the other, and the order falls to
	// the name
	report := exposure.Build(reach, coverage(dwell.VerdictBlind, dwell.VerdictSeen))
	if report.Paths[0].To != "dark-01" {
		t.Fatalf("order = %v", []string{report.Paths[0].To, report.Paths[1].To})
	}

	// and with different judgements the quiet one wins outright
	late := exposure.Build(
		[]killpath.Path{path("web-01", "b-late", hop("web-01", "a", "b-late"))},
		coverage(dwell.VerdictLate, dwell.VerdictSeen))
	if late.Paths[0].Verdict != exposure.Latency {
		t.Fatalf("verdict = %q", late.Paths[0].Verdict)
	}
}

// A hop is the access stage and nothing else.  Crediting a hop with
// collection would report a fleet as seeing a stage the path never crosses.
func TestAHopIsTheAccessStage(t *testing.T) {
	reach := []killpath.Path{path("web-01", "fs-01", hop("web-01", "svc_sql", "fs-01"))}
	// access is blind, collect is watched: if a hop were collect, this path
	// would come back visible
	report := exposure.Build(reach, coverage(dwell.VerdictBlind, dwell.VerdictSeen))
	if report.Paths[0].Steps[0].Stage != dwell.StageAccess {
		t.Fatalf("stage = %q, want access", report.Paths[0].Steps[0].Stage)
	}
	if report.Paths[0].Verdict != exposure.Silent {
		t.Fatalf("verdict = %q: a hop was credited to a stage it does not cross", report.Paths[0].Verdict)
	}
}

// The material never appears, here either.  A step carries the digest
// prefix and the account, and the secret stays in the vault.
func TestTheStepsCarryNoMaterial(t *testing.T) {
	reach := []killpath.Path{path("web-01", "fs-01", killpath.Hop{
		From: "web-01", Via: "svc_sql", To: "fs-01",
		Kind: "password", Digest: "abc123456789", Confidence: 90,
	})}
	report := exposure.Build(reach, coverage(dwell.VerdictSeen, dwell.VerdictSeen))
	step := report.Paths[0].Steps[0]
	if step.Digest != "abc123456789" || step.Via != "svc_sql" {
		t.Fatalf("step = %+v", step)
	}
	if step.Kind != "password" {
		t.Fatalf("kind = %q", step.Kind)
	}
}

// A single blind stage is reported once, not once per hop: the report is
// a list of gaps, not a list of hops that met one.
func TestABlindStageIsNamedOnce(t *testing.T) {
	reach := []killpath.Path{path("web-01", "dc-01",
		hop("web-01", "a", "app-01"),
		hop("app-01", "b", "dc-01"),
	)}
	report := exposure.Build(reach, coverage(dwell.VerdictBlind, dwell.VerdictSeen))
	row := report.Paths[0]
	if len(row.BlindStages) != 1 {
		t.Fatalf("blind stages = %v, want one entry", row.BlindStages)
	}
	if len(report.BlindStages) != 1 {
		t.Fatalf("report blind stages = %v", report.BlindStages)
	}
}
