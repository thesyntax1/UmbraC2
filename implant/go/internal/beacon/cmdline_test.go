package beacon

// The translation of a POSIX line into a cmd.exe line, tested on every host.
//
// The translation lives in the Windows build, where it is used, but the rules
// it follows are a table and a table can be checked without a Windows box: the
// file is compiled everywhere, the tag on the Windows file is what selects the
// implementation, and the table below is the specification.
//
// The reason it matters: the commands inside the implant were written for a
// POSIX shell -- `2>/dev/null` on nearly every one of them -- and handed to
// cmd.exe unchanged they are not a command with errors discarded, they are a
// command that writes its errors to a path the host reads as a directory named
// "dev", which does not exist.  A Windows beacon that ran them unchanged would
// fail every sense it has with an error about a directory.

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestTheTableOfTheTranslation pins the rules.
//
// It is skipped on a Windows build because the function it names is that
// build's, and on Windows the same rules are asserted by
// senses_windows_test.go where the interpreter is really there.
func TestTheTableOfTheTranslation(t *testing.T) {
	if windowsTranslation == nil {
		t.Skip("the translation belongs to the Windows build")
	}
	cases := []struct{ in, want string }{
		{"whoami 2>/dev/null", "whoami 2>NUL"},
		{"ipconfig >/dev/null", "ipconfig >NUL"},
		{"tasklist 2>&1", "tasklist 2>&1"},
		{`type 'C:\Windows\win.ini'`, `type "C:\Windows\win.ini"`},
	}
	for _, c := range cases {
		if got := windowsTranslation(c.in); got != c.want {
			t.Errorf("%q -> %q, want %q", c.in, got, c.want)
		}
	}
}

// TestTheShellOfThisBuild: on the host the test runs on, the shell that runs a
// line is the one the build selected -- "/bin/sh" by path on a POSIX host, so a
// PATH on the target cannot choose another one.
func TestTheShellOfThisBuild(t *testing.T) {
	cmd := shellCommand(context.Background(), "echo hi")
	if len(cmd.Args) < 3 || cmd.Args[1] != "-c" {
		t.Fatalf("the shell command is %v", cmd.Args)
	}
	if shellName != "/bin/sh" {
		t.Fatalf("the shell is reported as %q", shellName)
	}
	// And it really runs: the line goes to the shell and comes back.
	out, err := runSenses("echo umbra-posix-shell")
	if err != nil {
		t.Fatalf("the shell did not run: %v", err)
	}
	if strings.TrimSpace(out) != "umbra-posix-shell" {
		t.Fatalf("the shell printed %q", out)
	}
}

// TestTheDeletionLineOfThisBuild removes a real file.
//
// The line `wipe.self` leaves behind is the last thing the implant does on the
// host, and it is a line of shell: if it is wrong, the binary stays where it is
// and the engagement leaves its own footprint behind.  The path is quoted for
// the shell of this build, so a path with a space, a quote or a semicolon in it
// is still one path.
func TestTheDeletionLineOfThisBuild(t *testing.T) {
	dir := t.TempDir()
	// A path that would be a command in an unquoted line.
	path := filepath.Join(dir, "a file;touch owned")
	if err := os.WriteFile(path, []byte("the binary"), 0o700); err != nil {
		t.Fatal(err)
	}
	line := deletionLine(path)
	// The line waits two seconds before it removes, so the test does too.
	if err := shellCommand(context.Background(), line).Start(); err != nil {
		t.Fatalf("the deletion line did not start: %v", err)
	}
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatalf("the file survived the deletion line: %q", line)
	}
}
