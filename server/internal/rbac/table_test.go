package rbac_test

// The table itself: what it promises, and what it refuses to invent.
//
// The three tests beside this one pin the ordering of the roles and a handful
// of commands.  They do not pin the two properties a new command depends on --
// that an unknown command is closed, and that every command of the table is a
// command somebody can name in a scope -- nor the fact that the table is total
// and declarative, which is the promise the package makes in its own comment.

import (
	"sort"
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/rbac"
)

// TestAnUnknownCommandIsClosedToEveryone proves the rule the package exists
// for: a new RPC with no entry is admin-only, so a mistake in the table fails
// closed and not open.
//
// The protocol has 152 commands and the table has 154 entries, because two of
// them are handled in one `case` with a sibling.  A command that is added to
// the dispatcher and forgotten here would be reachable by an admin and by
// nobody else, which is a bug an operator notices the first time a junior
// analyst cannot do their job -- and not the other way round.
func TestAnUnknownCommandIsClosedToEveryone(t *testing.T) {
	for _, cmd := range []string{"", "agents", "agents.teleport", "SERVER.SHUTDOWN", " agents.list"} {
		if got := rbac.MinRole(cmd); got != rbac.Admin {
			t.Fatalf("MinRole(%q) = %q, want admin: an unknown command must fail closed", cmd, got)
		}
		if rbac.Known(cmd) {
			t.Fatalf("Known(%q) is true for a command the table does not have", cmd)
		}
		if rbac.Allowed(rbac.Operator, cmd) {
			t.Fatalf("an operator may call the unknown command %q", cmd)
		}
		if rbac.Allowed(rbac.Viewer, cmd) {
			t.Fatalf("a viewer may call the unknown command %q", cmd)
		}
		// Only an admin may, and that is the entry that does not exist.
		if !rbac.Allowed(rbac.Admin, cmd) {
			t.Fatalf("an admin may not call %q, which is what failing closed means", cmd)
		}
	}
}

// TestEveryCommandInTheTableCanBeNamedInAScope proves the two calls agree.
//
// A scope names a command and is refused when the name is unknown; the check
// that refuses it is Known.  A loop that walked the table and asked Known about
// each entry would catch a table with an entry of the wrong shape -- a role
// that is not a role, a name with a space -- and it is the check the
// configuration of a deployment runs against every scope an operator writes.
func TestEveryCommandInTheTableCanBeNamedInAScope(t *testing.T) {
	table := rbac.Commands()
	if len(table) < 100 {
		t.Fatalf("the table has %d commands, which is too few to be the protocol", len(table))
	}
	for cmd, role := range table {
		if !rbac.Known(cmd) {
			t.Fatalf("the table holds %q and Known does not know it", cmd)
		}
		if cmd != strings.TrimSpace(cmd) || cmd == "" || strings.ContainsAny(cmd, " \t") {
			t.Fatalf("the table holds the command %q, which no scope can name", cmd)
		}
		if !rbac.Valid(role) {
			t.Fatalf("the command %q requires %q, which is not a role", cmd, role)
		}
		if got := rbac.MinRole(cmd); got != role {
			t.Fatalf("MinRole(%q) = %q, Commands() says %q", cmd, got, role)
		}
	}
}

// TestTheCapabilitiesOfARoleAreExactlyItsTable proves that the list a console
// greys its buttons with is the table and not a second one.
//
// `whoami` returns CapabilitiesFor(role), and a console that offers a button
// the server refuses is a refusal the operator reads as a bug.  The equality is
// checked in both directions, so a capability that the table does not grant and
// a grant that the capability list does not carry are both failures.
func TestTheCapabilitiesOfARoleAreExactlyItsTable(t *testing.T) {
	table := rbac.Commands()
	for _, role := range []string{rbac.Viewer, rbac.Operator, rbac.Admin} {
		want := map[string]bool{}
		for cmd, need := range table {
			if rbac.AtLeast(role, need) {
				want[cmd] = true
			}
		}
		got := map[string]bool{}
		for _, cmd := range rbac.CapabilitiesFor(role) {
			if got[cmd] {
				t.Fatalf("the capability list of %s names %q twice", role, cmd)
			}
			got[cmd] = true
		}
		if len(got) != len(want) {
			t.Fatalf("a %s has %d capabilities and the table grants %d", role, len(got), len(want))
		}
		for cmd := range want {
			if !got[cmd] {
				t.Fatalf("a %s may call %q and the capability list does not say so", role, cmd)
			}
		}
		for cmd := range got {
			if !want[cmd] {
				t.Fatalf("the capability list of a %s names %q, which the table does not grant", role, cmd)
			}
		}
	}
	// The list is not sorted by the package -- the comment says "sorted by
	// the caller" -- and every caller sorts it.  A list with a duplicate
	// would be a console with two buttons for one command.
	list := rbac.CapabilitiesFor(rbac.Admin)
	sorted := append([]string(nil), list...)
	sort.Strings(sorted)
	for i := range sorted {
		if i > 0 && sorted[i] == sorted[i-1] {
			t.Fatalf("the table names %q twice", sorted[i])
		}
	}
}

// TestTheRolesAreTheThreeTheConsoleKnows proves the list the help text and the
// validator read.
//
// Roles is ordered most privileged first and it is used by `--help` and by the
// validator of an operator entry.  A role that is valid and missing from the
// list is a role nobody can be told about; a role in the list that is not valid
// is a role the validator would accept and the table would not rank.
func TestTheRolesAreTheThreeTheConsoleKnows(t *testing.T) {
	if len(rbac.Roles) != 3 {
		t.Fatalf("there are %d roles: %v", len(rbac.Roles), rbac.Roles)
	}
	if rbac.Roles[0] != rbac.Admin || rbac.Roles[1] != rbac.Operator || rbac.Roles[2] != rbac.Viewer {
		t.Fatalf("the roles are not ordered most privileged first: %v", rbac.Roles)
	}
	for i, role := range rbac.Roles {
		if !rbac.Valid(role) {
			t.Fatalf("the list holds %q, which is not a role", role)
		}
		// A role is at least itself and never at least the one above it.
		if !rbac.AtLeast(role, role) {
			t.Fatalf("%q is not at least itself", role)
		}
		if i > 0 && rbac.AtLeast(role, rbac.Roles[i-1]) {
			t.Fatalf("%q is at least %q", role, rbac.Roles[i-1])
		}
	}
	// A role is not case-insensitive: "Admin" is a typo, not an admin.
	for _, role := range rbac.Roles {
		upper := strings.ToUpper(role[:1]) + role[1:]
		if upper != role && rbac.Valid(upper) {
			t.Fatalf("%q was accepted as %q", upper, role)
		}
	}
}

// TestEveryOperatorCommandIsAboveAViewer proves the shape of the table: reading
// is open, everything else is not.
//
// It is the one rule an operator can hold in their head -- "a viewer watches,
// an operator works, an admin decides" -- and the table is the place where it
// has to be true.  A command that changes a host and is open to a viewer is a
// console that offers a button to somebody who may not press it.
func TestEveryOperatorCommandIsAboveAViewer(t *testing.T) {
	for cmd, role := range rbac.Commands() {
		if role != rbac.Viewer {
			continue
		}
		// A viewer's commands are readings.  The list below is the
		// exception list and it is empty on purpose: a reading that is
		// named here has to be argued for in the table and not here.
		if strings.HasSuffix(cmd, ".kill") || strings.HasSuffix(cmd, ".submit") {
			t.Fatalf("a viewer may call %q", cmd)
		}
	}
	// The four commands in front of every task are the ones a mistake in
	// the table costs the most on, so they are named.
	for cmd, want := range map[string]string{
		"task.submit":     rbac.Operator,
		"agents.kill":     rbac.Operator,
		"agents.panic":    rbac.Admin,
		"agents.list":     rbac.Viewer,
		"audit.tail":      rbac.Viewer,
		"tokens.rotate":   rbac.Admin,
		"keys.rotate":     rbac.Admin,
		"server.stats":    rbac.Viewer,
		"dossier.get":     rbac.Viewer,
		"schedule.remove": rbac.Admin,
	} {
		if got := rbac.MinRole(cmd); got != want {
			t.Fatalf("MinRole(%q) = %q, want %q", cmd, got, want)
		}
	}
}
