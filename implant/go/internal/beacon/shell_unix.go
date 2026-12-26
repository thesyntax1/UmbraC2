//go:build !windows

package beacon

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"syscall"
)

// The shell of the host the implant runs on.
//
// Every place in the implant that runs a line of commands had "/bin/sh"
// written into it, which is the right answer on every host this implant was
// ever run on and no answer at all on the one host it was never run on.  The
// shell is named here, once, for the build: a Windows build gets a Windows
// shell and everything above this file -- the senses, the shell task, the
// forensics -- is the same code.
//
// A POSIX host has the shell the implant always used, and it is named by path
// so a PATH on the target cannot choose another one.

// shellCommand is the shell that runs a line, and the flag that says a line
// follows.  The context is the operator's time limit, when there is one.
//
// The child gets a process group of its own, and the timeout kills the group.
// Killing only the shell is not enough, and this is the fault the timeout test
// found: `sh -c "sleep 30"` may run the command in a child of its own, the
// shell dies at the deadline and the `sleep` keeps running -- and because it
// still holds the pipe, `CombinedOutput` waits for it.  A one-second timeout
// took thirty seconds and came back with exit code -1 and no output at all.
//
// Killing the group also takes the grandchildren a command started, which is
// the difference between "the line was stopped" and "the line was asked to
// stop".
func shellCommand(ctx context.Context, line string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "/bin/sh", "-c", line)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	// A timeout kills the group, not just the shell.
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	// The bound on waiting for the pipe, for whatever escaped the group.
	cmd.WaitDelay = shellWaitDelay
	return cmd
}

// shellName is how the platform is described in a report.
const shellName = "/bin/sh"

// deletionLine is the line that removes a path after this process ends.
//
// The quoting is the POSIX one: a single quote inside a single-quoted string
// is written by closing the string, escaping a quote and opening it again.  A
// path with a quote in it is a path a shell would otherwise read as the end of
// the string and the start of a command.
func deletionLine(path string) string {
	quoted := "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
	return fmt.Sprintf("(sleep 2; rm -f %s) >/dev/null 2>&1 &", quoted)
}
