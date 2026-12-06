package approval

// The counter of the ledger, and the version of its file.
//
// Every registry in the server keeps a counter beside a file and writes it into
// the file.  Believing that counter on the way back in is a fault the baseline,
// the canary, the notes and the playbooks each had: a file whose `seq` is
// behind its entries hands the next entry an id that is already there, and the
// next entry replaces one nobody removed -- silently, because the id is what
// the operator types and nothing tells them it changed hands.
//
// The `version` field is written on every save and was read by nothing, so a
// file from a newer build was read in part and the next save wrote it back
// without the entries this build does not understand.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

// TestACounterBehindItsEntriesIsNotBelieved.
func TestACounterBehindItsEntriesIsNotBelieved(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.json")
	file := queueFile{Version: FileVersion, Seq: 2}
	for i := 1; i <= 10; i++ {
		file.Requests = append(file.Requests, Request{ID: "a-" + pad(i), Kind: "triage", RequestedBy: "op1"})
	}
	raw, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	_, err = r.Request(Request{Kind: "triage", RequestedBy: "op1"})
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if !existsIn(r.List(""), "a-0010", func(x Request) string { return x.ID }) {
		t.Fatal("the tenth entry was replaced by the new one")
	}
	if r.List("")[0].ID != "a-0011" {
		t.Fatalf("the new entry is %q, not a-0011", r.List("")[0].ID)
	}
}

// TestAFileFromANewerBuildIsRefusedAndNotWrittenOver.
func TestAFileFromANewerBuildIsRefusedAndNotWrittenOver(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ledger.json")
	raw, err := json.Marshal(queueFile{Version: 99, Seq: 1,
		Requests: []Request{{ID: "a-0001", Kind: "triage", RequestedBy: "op1"}}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err == nil {
		t.Fatal("a ledger from a newer build was read as if it were this one")
	}
	if err := r.Save(); err == nil {
		t.Fatal("the ledger was written over a file from a newer build")
	}
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var back map[string]any
	if err := json.Unmarshal(content, &back); err != nil || back["version"].(float64) != 99 {
		t.Fatalf("the newer file was changed: %v", err)
	}
}

// ---- the shape of the package ----

func existsIn[T any](items []T, want string, id func(T) string) bool {
	for _, item := range items {
		if id(item) == want {
			return true
		}
	}
	return false
}

func pad(v int) string  { return fmt.Sprintf("%04d", v) }
func itoa(v int) string { return fmt.Sprintf("%d", v) }
