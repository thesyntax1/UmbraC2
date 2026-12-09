package link_test

import (
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// dwellServer builds the server the way main.go does -- a registry beside
// the rhythm -- and records a short engagement through it.
//
// Recording through the registry rather than through a beacon is the point
// of this file: these tests cover the three RPCs and the shape they put on
// the wire, which is where the compile errors lived.  The tap itself is
// covered in the dwell package.
func dwellServer(t *testing.T) (*client, *dwell.Registry) {
	t.Helper()
	srv, _, _, opAddr := newTestServer(t)
	registry := dwell.New()
	srv.SetDwell(registry)

	base := time.Date(2026, 3, 9, 8, 0, 0, 0, time.UTC)
	registry.Record("host-1", base, "shell")
	registry.Record("host-1", base.Add(2*time.Minute), "shell")
	registry.Record("host-1", base.Add(30*time.Minute), "whoami")
	registry.Record("host-1", base.Add(90*time.Minute), "download")
	// a host that acted once: no duration, and the answer must say so
	registry.Record("host-2", base.Add(time.Hour), "shell")

	return dial(t, opAddr, opToken, crypt.RoleOperator, "op1"), registry
}

// ask sends one command and fails the test if the server refused it.
func ask(t *testing.T, op *client, rid uint64, cmd string, args upk.Map) map[string]any {
	t.Helper()
	op.send(t, wire.MsgOpRequest, upk.Map{"rid": rid, "cmd": cmd, "args": args})
	resp := op.recvResponse(t, rid)
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("%s failed: %v", cmd, resp["err"])
	}
	data, _ := resp["data"].(map[string]any)
	return data
}

func TestDwellFleetRPC(t *testing.T) {
	op, _ := dwellServer(t)
	data := ask(t, op, 1, "dwell.fleet", upk.Map{})

	if got := asInt(t, data["count"]); got != 2 {
		t.Fatalf("count: got %v, want 2", data["count"])
	}
	// host-1 ran from 08:00 to 09:30: ninety minutes, and it is the longest
	if got := asInt(t, data["longest_ms"]); got != 90*60*1000 {
		t.Fatalf("longest_ms: got %v (%T), want 5400000", data["longest_ms"], data["longest_ms"])
	}
	// the deepest stage of host-1: download is collect, deeper than shell
	if got, _ := data["deepest"].(string); got != "collect" {
		t.Fatalf("deepest: got %q, want collect", got)
	}
	if note, _ := data["note"].(string); note == "" {
		t.Fatal("the report carried no note")
	}

	rows, _ := data["hosts"].([]any)
	if len(rows) != 2 {
		t.Fatalf("hosts: got %d rows, want 2", len(rows))
	}
	first, _ := rows[0].(map[string]any)
	if got, _ := first["agent_id"].(string); got != "host-1" {
		t.Fatalf("the longest dwell should come first, got %q", got)
	}
	if got := asInt(t, first["dwell_ms"]); got != 90*60*1000 {
		t.Fatalf("host-1 dwell_ms: got %v", first["dwell_ms"])
	}
	stages, _ := first["stages"].([]any)
	if len(stages) == 0 {
		t.Fatal("host-1 passed through no stage")
	}
}

func TestDwellHostRPC(t *testing.T) {
	op, _ := dwellServer(t)
	data := ask(t, op, 2, "dwell.host", upk.Map{"agent": "host-1"})

	timeline, _ := data["timeline"].([]any)
	if len(timeline) != 4 {
		t.Fatalf("timeline: got %d moments, want 4", len(timeline))
	}
	// the order is the story, so the first moment must be the first moment
	first, _ := timeline[0].(map[string]any)
	if got, _ := first["kind"].(string); got != "shell" {
		t.Fatalf("first moment: got %q, want shell", got)
	}
	if got, _ := first["stage"].(string); got != "access" {
		t.Fatalf("first moment stage: got %q, want access", got)
	}
	if ts, _ := first["at"].(string); ts == "" {
		t.Fatal("a moment carried no timestamp")
	}
	kinds, _ := data["kinds"].([]any)
	if len(kinds) == 0 {
		t.Fatal("dwell.host carried no kinds")
	}
}

// A host that acted once has no span, and the answer says -1 with a reason
// rather than 0 with a shrug.
func TestDwellHostSingleMomentIsNotZero(t *testing.T) {
	op, _ := dwellServer(t)
	data := ask(t, op, 3, "dwell.host", upk.Map{"agent": "host-2"})
	if got := asInt(t, data["dwell_ms"]); got != -1 {
		t.Fatalf("dwell_ms: got %v, want -1", data["dwell_ms"])
	}
	if reason, _ := data["reason"].(string); reason == "" {
		t.Fatal("an unmeasurable dwell carried no reason")
	}
}

func TestDwellHostUnknownAgent(t *testing.T) {
	op, _ := dwellServer(t)
	op.send(t, wire.MsgOpRequest, upk.Map{
		"rid": uint64(4), "cmd": "dwell.host", "args": upk.Map{"agent": "nobody"},
	})
	resp := op.recvResponse(t, 4)
	if ok, _ := resp["ok"].(bool); ok {
		t.Fatal("a host that never acted was reported as having a dwell")
	}
}

// Coverage is judged on the server from the sensors the caller names.  The
// three verdicts must each be reachable, and the caller's list must be what
// decides them.
func TestDwellCoverageRPC(t *testing.T) {
	op, _ := dwellServer(t)

	// nothing collected: every stage is blind, and saying so is the answer
	blind := ask(t, op, 5, "dwell.coverage", upk.Map{})
	for _, row := range asRows(t, blind["stages"]) {
		if got, _ := row["verdict"].(string); got != "blind" {
			t.Fatalf("with no sensors, %v came back %q, want blind", row["stage"], got)
		}
	}

	// the earliest sensor of access is process_creation: that stage is seen
	seen := ask(t, op, 6, "dwell.coverage", upk.Map{
		"sensors": []any{"process_creation"},
	})
	verdicts := map[string]string{}
	for _, row := range asRows(t, seen["stages"]) {
		stage, _ := row["stage"].(string)
		verdict, _ := row["verdict"].(string)
		verdicts[stage] = verdict
	}
	if verdicts["access"] != "seen" {
		t.Fatalf("access with process_creation: got %q, want seen", verdicts["access"])
	}
	if verdicts["impact"] != "blind" {
		t.Fatalf("impact without its sensors: got %q, want blind", verdicts["impact"])
	}

	// file_delete is impact's earliest sensor, so impact is seen outright
	impact := ask(t, op, 7, "dwell.coverage", upk.Map{
		"sensors": []any{"file_delete"},
	})
	for _, row := range asRows(t, impact["stages"]) {
		if stage, _ := row["stage"].(string); stage == "impact" {
			if got, _ := row["verdict"].(string); got != "seen" {
				t.Fatalf("impact with file_delete: got %q, want seen", got)
			}
		}
	}

	// hosts is the fleet size the report divides by, not the sensor count
	if got := asInt(t, seen["hosts"]); got != 2 {
		t.Fatalf("hosts: got %v, want 2", seen["hosts"])
	}
}

// asInt reads a number off the wire whatever width it was packed at.
//
// The codec carries an integer as int64 when the caller built it from one
// and as float64 when the struct field was an int, and a test that guesses
// which is which is testing the guess, not the server.
func asInt(t *testing.T, raw any) int64 {
	t.Helper()
	switch n := raw.(type) {
	case int64:
		return n
	case int:
		return int64(n)
	case uint64:
		return int64(n)
	case float64:
		if n != float64(int64(n)) {
			t.Fatalf("a count arrived fractional: %v", n)
		}
		return int64(n)
	}
	t.Fatalf("not a number: %v (%T)", raw, raw)
	return 0
}

// asRows turns the wire's list into rows, failing loudly on a shape change.
func asRows(t *testing.T, raw any) []map[string]any {
	t.Helper()
	list, _ := raw.([]any)
	if len(list) == 0 {
		t.Fatal("the answer carried no rows")
	}
	out := make([]map[string]any, 0, len(list))
	for _, entry := range list {
		row, _ := entry.(map[string]any)
		if row == nil {
			t.Fatalf("a row was %T, not a map", entry)
		}
		out = append(out, row)
	}
	return out
}
