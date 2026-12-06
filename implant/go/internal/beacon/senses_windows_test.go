//go:build windows

package beacon

// The Windows senses, tested on Windows.
//
// These tests run on a Windows host only -- the build tag says so, and the CI
// job for the windows target compiles the package rather than running it, so
// what they are is a specification the next person on a Windows box can run.
//
// The reason they exist is the fault they were written after: every place in
// the implant that ran a line of commands asked for "/bin/sh".  On the host the
// Windows build was compiled for there is no such file, so the shell task, the
// senses and the forensics all answered "cannot find the file" and the Windows
// beacon was a beacon that could only check in.  The dispatch is by build tag
// now, and the first test says so.

import (
	"context"
	"strings"
	"testing"
)

// TestTheShellOfThisBuildIsCmd.
func TestTheShellOfThisBuildIsCmd(t *testing.T) {
	cmd := shellCommand(context.Background(), "echo hello")
	if !strings.HasSuffix(strings.ToLower(cmd.Path), "cmd.exe") {
		t.Fatalf("the shell of this build is %q", cmd.Path)
	}
	if shellName != "cmd.exe" {
		t.Fatalf("the shell is reported as %q", shellName)
	}
	// The console is hidden: a black window on the desktop of the user the
	// implant runs as is the implant being found.
	if cmd.SysProcAttr == nil || !cmd.SysProcAttr.HideWindow {
		t.Fatal("the shell would open a console window")
	}
}

// TestTheTranslationOfAPOSIXLine.  Every command inside the implant carries the
// redirection of a POSIX shell; cmd.exe reads `2>/dev/null` as "write the errors
// to a file called /dev/null", which on Windows is a directory named "dev" that
// does not exist.
func TestTheTranslationOfAPOSIXLine(t *testing.T) {
	cases := map[string]string{
		"whoami 2>/dev/null":        "whoami 2>NUL",
		"ipconfig >/dev/null":       "ipconfig >NUL",
		"dir 2>&1":                  "dir 2>&1",
		`type 'C:\Windows\win.ini'`: `type "C:\Windows\win.ini"`,
		"echo $(whoami)":            "echo ",
		"cmd /c echo hi":            "cmd /c echo hi",
	}
	for in, want := range cases {
		if got := cmdLine(in); got != want {
			t.Errorf("cmdLine(%q) = %q, want %q", in, got, want)
		}
	}
}

// TestAShellTaskRunsALineOnWindows is the end of the fault: a shell task of
// the Windows beacon runs a line and brings back what it printed.
func TestAShellTaskRunsALineOnWindows(t *testing.T) {
	b := &Beacon{}
	out := b.taskShell(map[string]any{"cmdline": "echo umbra-windows-shell"})
	if out.Code != 0 {
		t.Fatalf("the shell task answered %d: %s", out.Code, out.Err)
	}
	if !strings.Contains(string(out.Out), "umbra-windows-shell") {
		t.Fatalf("the shell task printed %q", out.Out)
	}
}

// TestTheWindowTableOfAWindowsHost.  A desktop has windows; a service account
// has none, and either answer is a success -- the failure would be "not
// implemented", which is what it used to be.
func TestTheWindowTableOfAWindowsHost(t *testing.T) {
	b := &Beacon{}
	out := b.taskWindowList(map[string]any{})
	if out.Err != "" && strings.Contains(out.Err, "POSIX") {
		t.Fatalf("the Windows beacon still asks for a POSIX desktop: %s", out.Err)
	}
	if out.Code == 0 && !strings.Contains(string(out.Out), "windows (powershell)") {
		t.Fatalf("the window table answered in a shape the console does not read: %q", out.Out)
	}
}

// TestTheClipboardOfASession.  The clipboard may hold nothing, and a service
// account has none at all; what must not happen is the POSIX answer, which
// names tools this host does not have.
func TestTheClipboardOfASession(t *testing.T) {
	text, err := readClipboard()
	if err != nil {
		if strings.Contains(err.Error(), "no tool of the session") {
			t.Fatalf("the Windows beacon looked for a POSIX clipboard tool: %v", err)
		}
		return
	}
	if strings.TrimSpace(text) == "" && text != "" {
		t.Fatalf("the clipboard came back as whitespace: %q", text)
	}
}
