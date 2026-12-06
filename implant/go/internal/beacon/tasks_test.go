package beacon

// The shell task, which had no test.
//
// It is the task an operator runs more than any other -- a line, the output, the
// exit code -- and it is the one that was broken on an entire platform without
// a test noticing: the caller wrote "/bin/sh" into the command, so the Windows
// beacon refused the task with "needs a POSIX shell", and that refusal was a
// line of code rather than a limitation of the host.  The shell is the host's
// now (shell_unix.go, shell_windows.go), and the refusal is gone.
//
// What the task owes the operator:
//
//   - the output, both streams, and the exit code of the line;
//   - a bounded run: the timeout of the task, and the 120 seconds of the
//     default, because a beacon that hangs on one command is a beacon that
//     stops checking in;
//   - an answer that is cut at a bound and says it was cut, not one that grows
//     until the frame cannot carry it;
//   - and no shell at all when the operator wrote no line.

import (
	"bytes"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// TestTheShellTaskRunsALineAndBringsBackItsOutput.
func TestTheShellTaskRunsALineAndBringsBackItsOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the shell line below is the POSIX one; senses_windows_test.go runs the Windows one")
	}
	b := &Beacon{}
	out := b.taskShell(map[string]any{"cmd": "echo umbra-shell-task"})
	if out.Code != 0 {
		t.Fatalf("the task answered %d: %s", out.Code, out.Err)
	}
	if strings.TrimSpace(string(out.Out)) != "umbra-shell-task" {
		t.Fatalf("the task printed %q", out.Out)
	}
}

// TestTheShellTaskKeepsBothStreams: an operator who runs a line wants stderr,
// and the exit code of a command that failed is the command's, not one.
func TestTheShellTaskKeepsBothStreams(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX line")
	}
	b := &Beacon{}
	out := b.taskShell(map[string]any{"cmd": "echo to-stdout; echo to-stderr >&2"})
	if out.Code != 0 {
		t.Fatalf("the task answered %d", out.Code)
	}
	if !strings.Contains(string(out.Out), "to-stdout") || !strings.Contains(string(out.Out), "to-stderr") {
		t.Fatalf("the task lost a stream: %q", out.Out)
	}

	out = b.taskShell(map[string]any{"cmd": "exit 7"})
	if out.Code != 7 {
		t.Fatalf("a failing line answered %d, want 7 (err %q)", out.Code, out.Err)
	}
}

// TestTheShellTaskStopsAtItsTimeout.  The server puts the bound in the
// arguments; the implant has to honour it, because the command is on a host it
// cannot reach and a command that never returns holds the beacon.
func TestTheShellTaskStopsAtItsTimeout(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX line")
	}
	b := &Beacon{}
	start := time.Now()
	out := b.taskShell(map[string]any{"cmd": "sleep 30", "timeout": uint64(1)})
	elapsed := time.Since(start)
	if elapsed > 10*time.Second {
		t.Fatalf("a one-second line ran for %v", elapsed)
	}
	if out.Code == 0 {
		t.Fatalf("a line that was killed answered 0")
	}
}

// TestTheShellTaskWithNoLineIsNotAShell: the task is the operator's, and an
// empty command is an error with a code, not a shell that runs nothing and
// answers zero.
func TestTheShellTaskWithNoLineIsNotAShell(t *testing.T) {
	b := &Beacon{}
	out := b.taskShell(map[string]any{})
	if out.Code != 2 || !strings.Contains(out.Err, "cmd") {
		t.Fatalf("an empty task answered %d: %q", out.Code, out.Err)
	}
}

// TestTheShellTaskCutsItsOutputAtTheBound.  The output of a command is one
// frame; a frame that carries a gigabyte is a frame the server drops, so the
// implant cuts it and says that it did.
func TestTheShellTaskCutsItsOutputAtTheBound(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX line")
	}
	b := &Beacon{}
	// One byte past the bound the task cuts at.
	out := b.taskShell(map[string]any{"cmd": "head -c 700000 /dev/zero | tr '\\0' 'a'"})
	if out.Code != 0 {
		t.Fatalf("the task answered %d: %s", out.Code, out.Err)
	}
	if cut, _ := out.Extra["truncated"].(bool); !cut {
		t.Fatalf("700 KB of output came back without saying it was cut (extra %v)", out.Extra)
	}
	if len(out.Out) != maxTaskOutput {
		t.Fatalf("the answer is %d bytes, the bound is %d", len(out.Out), maxTaskOutput)
	}
}

// TestTheShellTaskIsNotRefusedOnWindows used to be the whole test.
//
// The task asked the host whether it was Windows and refused itself, because
// the shell was "/bin/sh" written into the caller.  The shell is chosen by the
// build now, so the right thing for this test to say is: a Windows build must
// not refuse a line it can run, and the refusal string is not allowed to come
// back.
func TestTheShellTaskIsNotRefusedOnWindows(t *testing.T) {
	raw, err := os.ReadFile("tasks.go")
	if err != nil {
		t.Fatalf("read tasks.go: %v", err)
	}
	source := string(raw)
	if strings.Contains(source, "needs a POSIX shell") {
		t.Fatal("the shell task still refuses itself on Windows")
	}
	// And the shell is the host's, not a string inside the task.
	if !strings.Contains(source, "shellCommand(ctx, cmdline)") {
		t.Fatal("the shell task does not go through shellCommand")
	}
}

// TestTheCapOfTheOutputIsTheBoundedOne, on the helper the task uses.
func TestTheCapOfTheOutputIsTheBoundedOne(t *testing.T) {
	small := []byte("the whole answer")
	got, cut := capOutput(small)
	if cut || !bytes.Equal(got, small) {
		t.Fatalf("a small answer was cut: %q %v", got, cut)
	}
	big := bytes.Repeat([]byte("a"), 4<<20)
	got, cut = capOutput(big)
	if !cut {
		t.Fatal("4 MB came back whole")
	}
	if len(got) >= len(big) {
		t.Fatalf("the cap kept %d of %d bytes", len(got), len(big))
	}
}
