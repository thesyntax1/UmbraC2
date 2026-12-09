package link_test

import (
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
)

// exposureServer builds a server with one owned host and a vault that names
// a host two hops away.
func exposureServer(t *testing.T) *client {
	t.Helper()
	srv, _, _, opAddr := newTestServer(t)
	// the three features are wired in main.go; this test wires the one the
	// others read from, so a server without a dwell says so rather than
	// reporting an empty engagement as a measured one
	srv.SetDwell(dwell.New())
	srv.Hub.Store().UpsertAgent(&store.Agent{ID: "web-01", Host: "web-01.corp.local", OS: "linux/amd64"})
	srv.Hub.Store().AddCredential(&store.Credential{
		AgentID: "web-01", Account: "svc_a", Target: "app-01",
		Kind: "password", Digest: "aaaabbbbccccdddd", Confidence: 90, Source: "lsass",
	})
	srv.Hub.Store().AddCredential(&store.Credential{
		AgentID: "app-01", Account: "svc_b", Target: "dc-01",
		Kind: "hash", Digest: "1111222233334444", Confidence: 85, Source: "lsass",
	})
	return dial(t, opAddr, opToken, crypt.RoleOperator, "op1")
}

// The join, over the wire: two hops, and with nothing collected both of
// them are dark, so the summary names the gap instead of the reach alone.
func TestExposureJoinsReachAndCoverage(t *testing.T) {
	op := exposureServer(t)

	dark := ask(t, op, 1, "exposure.paths", upk.Map{})
	if got := asInt(t, dark["count"]); got != 2 {
		t.Fatalf("count = %v, want app-01 and dc-01: %v", dark["count"], dark["paths"])
	}
	// nothing collected: every path is blind, and the summary says so
	if got := asInt(t, dark["silent"]); got != 2 {
		t.Fatalf("silent = %v, want 2", dark["silent"])
	}
	if got := asInt(t, dark["visible"]); got != 0 {
		t.Fatalf("visible = %v, want 0", dark["visible"])
	}
	note, _ := dark["note"].(string)
	if !contains(note, "without a single sensor") {
		t.Fatalf("the summary did not name the gap: %q", note)
	}
	if !contains(note, "access") {
		t.Fatalf("the summary did not name the stage that is missing: %q", note)
	}
	// the quietest first, and they are all quiet, so the shortest leads
	rows, _ := dark["paths"].([]any)
	first, _ := rows[0].(map[string]any)
	if got := asInt(t, first["length"]); got != 1 {
		t.Fatalf("first path is %v hops, want the shortest", first["length"])
	}

	// process_creation is access's first sensor, so every hop is watched
	lit := ask(t, op, 2, "exposure.paths", upk.Map{"sensors": []any{"process_creation"}})
	if got := asInt(t, lit["visible"]); got != 2 {
		t.Fatalf("visible = %v, want 2 with the first sensor live: %v", lit["visible"], lit["note"])
	}
	if got := asInt(t, lit["silent"]); got != 0 {
		t.Fatalf("silent = %v, want 0", lit["silent"])
	}
	litNote, _ := lit["note"].(string)
	if !contains(litNote, "seen as it happens") {
		t.Fatalf("the summary invented a finding: %q", litNote)
	}

	// a later sensor of the same stage: the path shows up afterwards
	late := ask(t, op, 3, "exposure.paths", upk.Map{"sensors": []any{"file_creation"}})
	if got := asInt(t, late["late"]); got != 2 {
		t.Fatalf("late = %v, want 2: %v", late["late"], late["note"])
	}
}

// A hop is the access stage and nothing else.  A fleet that collects the
// collect stage and not the access stage would report every path as watched
// if a hop were credited deeper -- and the path never crosses collect.
func TestExposureDoesNotCreditAHopToADeeperStage(t *testing.T) {
	op := exposureServer(t)
	data := ask(t, op, 4, "exposure.paths", upk.Map{
		"sensors": []any{"file_access", "process_access", "credential_access"},
	})
	if got := asInt(t, data["silent"]); got != 2 {
		t.Fatalf("silent = %v: a hop was credited to the collect stage", data["silent"])
	}
	rows, _ := data["paths"].([]any)
	row, _ := rows[0].(map[string]any)
	steps, _ := row["steps"].([]any)
	step, _ := steps[0].(map[string]any)
	if got, _ := step["stage"].(string); got != "access" {
		t.Fatalf("step stage = %q, want access", got)
	}
	if got, _ := step["verdict"].(string); got != "blind" {
		t.Fatalf("step verdict = %q, want blind", got)
	}
}

// The three calls live on one server and do not contradict each other: the
// dwell counts the moments, the path finds the reach, and the exposure
// joins them with the dwell's own verdicts.
func TestAllThreeFeaturesOnOneServer(t *testing.T) {
	op := exposureServer(t)

	fleet := ask(t, op, 10, "dwell.fleet", upk.Map{})
	if got := asInt(t, fleet["count"]); got != 0 {
		t.Fatalf("no host has acted yet, but the fleet has %v", fleet["count"])
	}

	path := ask(t, op, 11, "creds.path", upk.Map{"goal": "dc-01"})
	if reachable, _ := path["reachable"].(bool); !reachable {
		t.Fatalf("dc-01 is two hops away and was reported unreachable")
	}
	p, _ := path["path"].(map[string]any)
	if got := asInt(t, p["length"]); got != 2 {
		t.Fatalf("length = %v, want 2", p["length"])
	}

	// and the join's own verdict is the dwell's, not a third opinion
	blindCoverage := ask(t, op, 12, "dwell.coverage", upk.Map{})
	rows, _ := blindCoverage["stages"].([]any)
	accessRow, _ := rows[0].(map[string]any)
	if got, _ := accessRow["stage"].(string); got != "access" {
		t.Fatalf("the coverage starts at %q", got)
	}
	coverageVerdict, _ := accessRow["verdict"].(string)

	exposureAnswer := ask(t, op, 13, "exposure.paths", upk.Map{})
	paths, _ := exposureAnswer["paths"].([]any)
	first, _ := paths[0].(map[string]any)
	steps, _ := first["steps"].([]any)
	step, _ := steps[0].(map[string]any)
	if got, _ := step["verdict"].(string); got != coverageVerdict {
		t.Fatalf("exposure says %q, the coverage says %q: the join has its own opinion",
			got, coverageVerdict)
	}
}
