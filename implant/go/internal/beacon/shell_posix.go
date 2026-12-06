//go:build !windows

package beacon

import (
	"fmt"
	"strings"
)

// The desktop senses of a POSIX host, for the calls that name a Windows one.
//
// The dispatch in senses.go asks the build whether it has a Windows answer.  On
// a POSIX build it does not, and the answer is the one the implant always gave:
// the window table of a POSIX desktop is read with the tools of the session, and
// the clipboard with the tool of the session or not at all.

// taskWindowListWindows is never reached on this build: `runtime.GOOS` is not
// "windows" here.  It exists so the dispatch is one function on every platform
// instead of a build tag in the middle of the code.
func (b *Beacon) taskWindowListWindows() Outcome {
	return Outcome{Code: 1, Err: "the window table of this implant needs a POSIX desktop"}
}

// readClipboardWindows is never reached on this build, for the same reason.
func readClipboardWindows() (string, error) {
	return "", fmt.Errorf("the clipboard is read with the tools of the session on this host")
}

// windowsPowerShell is named here so a test of the translation above can find
// the interpreter it is meant to run.
const windowsPowerShell = "powershell.exe -NoProfile -NonInteractive -Command "

// windowsTranslation is the translation of a POSIX line into a cmd.exe line.
// This build has no cmd.exe, so there is nothing to translate: the table test
// in cmdline_test.go skips itself, and the rules are asserted on the build that
// runs them.
var windowsTranslation func(string) string

var _ = strings.TrimSpace
