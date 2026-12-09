package dwell

import (
	"sort"
	"strings"
)

// The other half of a dwell: what could have seen it.
//
// A dwell alone is a number an operator cannot act on. "It was here for six
// days" is only a finding because of what comes after it: six days of what,
// and who was supposed to be watching. So every stage has the sensors the
// defence pack can deploy against it, and the report says which of those the
// fleet actually has -- the same distinction `attack.coverage` makes between
// a rule that exists and a rule that can fire here.
//
// The sensor names are the *sources* of the pack, not made-up products: they
// are what `defense/telemetry/telemetry-map.md` writes in its `source` column
// and what `defense/tools/coverage.py` derives its verdicts from.

// Sensors is the sensor set a stage needs, by stage.
//
// The list is ordered by how early a sensor sees the stage: the first one is
// the one that fires before the stage completes, the rest are the ones that
// only tell you it happened.  A defender reading this asks "did I have the
// first one", and an attacker reads it the other way round.
var Sensors = map[string][]string{
	StageAccess: {
		"process_creation",   // the beacon starting is a process
		"network_connection", // the callback is a connection
		"file_creation",      // the dropped binary is a file
		"dns_query",          // a beacon by name is a query
	},
	StageExecute: {
		"process_creation", // everything that runs is a process
		"image_load",       // an injected module is a load
		"script_block",     // a script is a block, when logging is on
	},
	StageCollect: {
		"file_access",       // a read of a file
		"process_access",    // a read of another process's memory
		"clipboard_access",  // the clipboard is read
		"keystroke",         // keys are read
		"screen_capture",    // the screen is read
		"registry_access",   // a credential store is a registry read
		"credential_access", // LSASS and its family
	},
	StageMove: {
		"network_connection", // a pivot is a connection
		"named_pipe",         // a pipe pivot is a pipe
		"remote_thread",      // an injected thread in another process
		"ldap_query",         // a directory read is a query
		"authentication",     // a lateral logon is an auth event
	},
	StagePersist: {
		"file_creation",      // a dropped entry is a file
		"registry_set_value", // a run key is a value
		"service_install",    // a service is an install
		"scheduled_task",     // a task is a task
		"boot_record",        // a bootkit is a record
	},
	StageImpact: {
		"file_delete",       // a wipe is a delete, or a thousand of them
		"process_terminate", // a killed process is a terminate
		"event_log_clear",   // an anti-forensic step is a clear
		"volume_access",     // a wipe is a write to a volume
	},
}

// SensorState is what a fleet has, per sensor.
type SensorState struct {
	Sensor string `json:"sensor"`
	// Live is how many hosts carry a rule that reads this sensor.
	Live int `json:"live"`
	// Hosts is the fleet size the count is out of.
	Hosts int `json:"hosts"`
	// Deployable is whether the pack has any rule for it at all.
	Deployable bool `json:"deployable"`
}

// Coverage is what the fleet could have seen, stage by stage.
type Coverage struct {
	// Stage is the stage this row is about.
	Stage string `json:"stage"`
	// Needed is the sensors the stage needs.
	Needed []string `json:"needed"`
	// Live is the ones at least one host carries.
	Live []string `json:"live"`
	// Missing is the ones no host carries.
	Missing []string `json:"missing"`
	// Earliest is the first sensor in `Needed` that is live: the one that
	// would have fired soonest.  Empty when nothing on this fleet sees the
	// stage at all, which is the finding.
	Earliest string `json:"earliest,omitempty"`
	// Verdict is one word: `seen`, `late` or `blind`.
	Verdict string `json:"verdict"`
}

// The verdicts.
//
// `seen` is the stage whose *first* sensor is live somewhere on the fleet: the
// stage would have been caught as it happened.  `late` is the stage that is
// visible only to a later sensor -- the pack sees the effect and not the act,
// which is a real difference in a response and not a rounding.  `blind` is a
// stage nothing on this fleet reads.  There is no fourth word: a stage with no
// sensors *needed* is a stage the map forgot, and it is reported as blind with
// an empty list rather than as "fine".
const (
	VerdictSeen  = "seen"
	VerdictLate  = "late"
	VerdictBlind = "blind"
)

// Judge turns a sensor set into a coverage row.
func Judge(stage string, hosts int, has func(sensor string) bool) Coverage {
	needed := append([]string(nil), Sensors[stage]...)
	row := Coverage{Stage: stage, Needed: needed}
	for _, sensor := range needed {
		if has(sensor) {
			row.Live = append(row.Live, sensor)
		} else {
			row.Missing = append(row.Missing, sensor)
		}
	}
	switch {
	case len(needed) == 0:
		row.Verdict = VerdictBlind
	case len(row.Live) == 0:
		row.Verdict = VerdictBlind
	case len(row.Live) > 0 && row.Live[0] == needed[0]:
		// the first sensor of the stage is live: the act itself is seen
		row.Earliest = needed[0]
		row.Verdict = VerdictSeen
	default:
		row.Earliest = row.Live[0]
		row.Verdict = VerdictLate
	}
	_ = hosts
	return row
}

// CoverageOf judges every stage against a sensor set.
//
// The rows come back in the order an intrusion moves, so a defender reading
// top to bottom reads the attack, and the first `blind` row is where the
// chain would have vanished.
func CoverageOf(hosts int, has func(sensor string) bool) []Coverage {
	out := make([]Coverage, 0, len(stageOrder))
	for _, stage := range stageOrder {
		if stage == StageUnknown {
			continue
		}
		out = append(out, Judge(stage, hosts, has))
	}
	return out
}

// Summary is the sentence a coverage report is read as.
func Summary(rows []Coverage) string {
	if len(rows) == 0 {
		return "there is no stage to judge"
	}
	seen, late, blind := 0, 0, 0
	var blindStages []string
	for _, row := range rows {
		switch row.Verdict {
		case VerdictSeen:
			seen++
		case VerdictLate:
			late++
		case VerdictBlind:
			blind++
			blindStages = append(blindStages, row.Stage)
		}
	}
	var b strings.Builder
	b.WriteString(itoa(len(rows)))
	b.WriteString(" stage(s): ")
	b.WriteString(itoa(seen))
	b.WriteString(" seen as they happen, ")
	b.WriteString(itoa(late))
	b.WriteString(" seen only afterwards, ")
	b.WriteString(itoa(blind))
	b.WriteString(" blind")
	if len(blindStages) > 0 {
		b.WriteString(" (")
		b.WriteString(strings.Join(blindStages, ", "))
		b.WriteString(")")
	}
	b.WriteString(".")
	return b.String()
}

// SensorsNeeded is every sensor any stage needs, sorted -- the list a
// detection engineer works from when the question is "what do I collect".
func SensorsNeeded() []string {
	seen := map[string]bool{}
	for _, list := range Sensors {
		for _, sensor := range list {
			seen[sensor] = true
		}
	}
	out := make([]string, 0, len(seen))
	for sensor := range seen {
		out = append(out, sensor)
	}
	sort.Strings(out)
	return out
}
