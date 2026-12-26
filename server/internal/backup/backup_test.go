package backup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The data set a deployment cannot rebuild, in a temp directory, the
// way the server leaves it: a state snapshot with its generations, a
// ledger with its head, and one extra file.
func writeDataSet(t *testing.T, dir string) (dataFile, auditFile string) {
	t.Helper()
	dataFile = filepath.Join(dir, "state.json")
	auditFile = filepath.Join(dir, "audit.jsonl")
	put := func(path, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	put(dataFile, `{"agents":{}}`)
	put(dataFile+".bak", `{"agents":{"old":{}}}`)
	put(auditFile, "{\"ts\":\"now\"}\n")
	put(auditFile+".head", "abc123")
	put(filepath.Join(dir, "otp.json"), `{"operator1":"sealed"}`)
	art := filepath.Join(dir, "artifacts", "ab", "cd")
	if err := os.MkdirAll(art, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(art, "blob"), []byte("upload"), 0o640); err != nil {
		t.Fatal(err)
	}
	return dataFile, auditFile
}

func TestWriteAndRestoreRoundTrip(t *testing.T) {
	root := t.TempDir()
	dataFile, auditFile := writeDataSet(t, filepath.Join(root, "data"))
	dir := filepath.Join(root, "backup")

	m, err := Write(dir, dataFile, auditFile)
	if err != nil {
		t.Fatal(err)
	}
	if m.KeysIncluded {
		t.Fatal("the manifest claims the keys are in the backup")
	}
	if len(m.Files) != 6 {
		t.Fatalf("backup holds %d files, want 6 (state, .bak, ledger, head, otp, artifact)", len(m.Files))
	}

	// Damage the live set, then restore over it.
	if err := os.WriteFile(dataFile, []byte("corrupt"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(filepath.Dir(dataFile), "artifacts", "ab", "cd", "blob")); err != nil {
		t.Fatal(err)
	}
	if _, err := Restore(dir); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(dataFile)
	if err != nil || string(body) != `{"agents":{}}` {
		t.Fatalf("state after restore: %q, err=%v", body, err)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(dataFile), "artifacts", "ab", "cd", "blob")); err != nil {
		t.Fatalf("the artifact did not come back: %v", err)
	}
	// The corrupt file was set aside, not destroyed.
	if _, err := os.Stat(dataFile + ".pre-restore"); err != nil {
		t.Fatalf("the pre-restore copy is missing: %v", err)
	}
}

func TestARestoreRefusesABackupWhoseBytesChanged(t *testing.T) {
	root := t.TempDir()
	dataFile, auditFile := writeDataSet(t, filepath.Join(root, "data"))
	dir := filepath.Join(root, "backup")
	if _, err := Write(dir, dataFile, auditFile); err != nil {
		t.Fatal(err)
	}
	// Tamper with one backed-up file.
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte("tampered"), 0o640); err != nil {
		t.Fatal(err)
	}
	_, err := Restore(dir)
	if err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Fatalf("restore of a changed backup: err=%v", err)
	}
	// And nothing was installed over the live set.
	body, _ := os.ReadFile(dataFile)
	if string(body) != `{"agents":{}}` {
		t.Fatalf("the live state changed under a refused restore: %q", body)
	}
}
