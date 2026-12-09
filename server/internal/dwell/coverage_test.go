package dwell_test

import (
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
)

// has builds the predicate a coverage judgement takes: a fleet with exactly
// these sensors live.
func has(sensors ...string) func(string) bool {
	set := map[string]bool{}
	for _, sensor := range sensors {
		set[sensor] = true
	}
	return func(sensor string) bool { return set[sensor] }
}

// A stage whose first sensor is live is seen as it happens.  That difference
// -- the act, not its effect -- is the whole reason the sensor lists are
// ordered.
func TestTheFirstSensorBeingLiveIsSeenAndTheRestAreLate(t *testing.T) {
	// access needs process_creation first; a fleet with only network_connection
	// sees the callback but not the process that made it
	row := dwell.Judge(dwell.StageAccess, 2, has("network_connection"))
	if row.Verdict != dwell.VerdictLate {
		t.Fatalf("verdict = %q, want late: %+v", row.Verdict, row)
	}
	if row.Earliest != "network_connection" {
		t.Fatalf("earliest = %q", row.Earliest)
	}

	full := dwell.Judge(dwell.StageAccess, 2, has("network_connection", "process_creation"))
	if full.Verdict != dwell.VerdictSeen {
		t.Fatalf("verdict = %q, want seen", full.Verdict)
	}
	if full.Earliest != "process_creation" {
		t.Fatalf("earliest = %q, want the first sensor of the stage", full.Earliest)
	}
}

func TestAStageNoSensorSeesIsBlind(t *testing.T) {
	row := dwell.Judge(dwell.StagePersist, 2, has("file_creation", "boot_record"))
	// persist needs file_creation, registry_set_value, service_install,
	// scheduled_task and boot_record; two of five is not blind -- it is late,
	// because file_creation is the first one
	if row.Verdict != dwell.VerdictSeen {
		t.Fatalf("verdict = %q, want seen when the first sensor is live: %+v", row.Verdict, row)
	}

	blind := dwell.Judge(dwell.StagePersist, 2, has())
	if blind.Verdict != dwell.VerdictBlind {
		t.Fatalf("verdict = %q, want blind", blind.Verdict)
	}
	if len(blind.Missing) != len(blind.Needed) {
		t.Fatalf("a blind stage does not name what is missing: %+v", blind)
	}
}

// A stage the map forgot has no sensors.  It is blind -- not "fine" -- and
// the row says so with an empty list rather than a green tick.
func TestAStageWithNoSensorsIsBlindAndNotFine(t *testing.T) {
	row := dwell.Judge("a.stage.nobody.defined", 4, has("anything"))
	if row.Verdict != dwell.VerdictBlind {
		t.Fatalf("verdict = %q, want blind", row.Verdict)
	}
	if len(row.Needed) != 0 {
		t.Fatalf("a forgotten stage invented sensors: %v", row.Needed)
	}
}

func TestEveryStageOfTheIntrusionHasSensors(t *testing.T) {
	for _, stage := range []string{
		dwell.StageAccess, dwell.StageExecute, dwell.StageCollect,
		dwell.StageMove, dwell.StagePersist, dwell.StageImpact,
	} {
		if len(dwell.Sensors[stage]) == 0 {
			t.Errorf("%s has no sensor: the coverage table would call it blind by accident", stage)
		}
	}
}

func TestTheCoverageRowsFollowTheAttackNotTheAlphabet(t *testing.T) {
	rows := dwell.CoverageOf(2, has())
	if len(rows) != 6 {
		t.Fatalf("rows = %d, want one per stage", len(rows))
	}
	want := []string{
		dwell.StageAccess, dwell.StageExecute, dwell.StageCollect,
		dwell.StageMove, dwell.StagePersist, dwell.StageImpact,
	}
	for i, stage := range want {
		if rows[i].Stage != stage {
			t.Fatalf("row %d = %q, want %q", i, rows[i].Stage, stage)
		}
	}
}

func TestTheSummaryNamesTheBlindStages(t *testing.T) {
	rows := dwell.CoverageOf(2, has())
	said := dwell.Summary(rows)
	if !contains(said, "blind") {
		t.Fatalf("summary = %q says nothing about blindness", said)
	}
	if !contains(said, "access") {
		t.Fatalf("summary = %q does not name the stages", said)
	}
}

func TestAFleetWithEverySensorSeesEveryStage(t *testing.T) {
	rows := dwell.CoverageOf(2, has(dwell.SensorsNeeded()...))
	for _, row := range rows {
		if row.Verdict == dwell.VerdictBlind {
			t.Errorf("%s is blind on a fleet that collects every sensor", row.Stage)
		}
	}
}

func TestTheSensorsNeededIsEverySensorAndNoDuplicates(t *testing.T) {
	needed := dwell.SensorsNeeded()
	seen := map[string]bool{}
	for _, sensor := range needed {
		if seen[sensor] {
			t.Fatalf("%q is listed twice", sensor)
		}
		seen[sensor] = true
	}
	// every sensor a stage names is in the list
	for _, list := range dwell.Sensors {
		for _, sensor := range list {
			if !seen[sensor] {
				t.Fatalf("%q is needed by a stage and missing from the list", sensor)
			}
		}
	}
	if len(needed) < 10 {
		t.Fatalf("only %d sensors: the list is too small to be a collection plan", len(needed))
	}
}
