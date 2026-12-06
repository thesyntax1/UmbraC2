// Package dossier gathers what the server knows about one host.
//
// A dossier is the answer to the question an operator asks at the end of
// an engagement: "what do we know about this machine, and what did we
// do to it?".  The server already keeps the inventory, the tasks, the
// persistence, the posture, the health, the canaries and the approvals
// of every host, and the dossier puts the pieces of one host on one
// page.
//
// The package does not read the store: the caller hands over the
// records, so the rules of the dossier can be read and tested without
// the rest of the server.  The same is true of the health it carries:
// the score and its reasons are the score of the health package, and
// the dossier only puts them in the place where the operator reads
// them.
//
// Three rules hold:
//
//   - the work is counted, not described: the dossier says how many
//     tasks the host ran, how many failed and how many are still
//     waiting;
//   - a broken thing is named: a broken persistence entry, a canary
//     that was touched, an approval that nobody decided -- each of them
//     is a line of its own, because a line an operator reads is worth
//     more than a paragraph;
//   - what is missing is said as well: a host that never checked in
//     has no identity, no posture and no work, and the dossier says
//     which of them it does not know instead of showing an empty table
//     or a bracket with nothing in it.
package dossier

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/approval"
	"github.com/thesyntax1/UmbraC2/server/internal/canary"
	"github.com/thesyntax1/UmbraC2/server/internal/health"
)

// Task is one piece of work the server ran on the host.
type Task struct {
	// ID is the id of the task.
	ID string
	// Kind is what the task was.
	Kind string
	// State is "queued", "done" or "failed".
	State string
	// Created is when it was queued.
	Created time.Time
	// Completed is when it was answered.
	Completed time.Time
	// Err is what went wrong, when something did.
	Err string
	// Attested says that the answer carried the signature of the agent.
	Attested bool
}

// Watch is one path the team watches on a host, with the drift of it.
type Watch struct {
	// ID is the short name of the watch: "b-0007".
	ID string `json:"id"`
	// Path is the path that is watched.
	Path string `json:"path"`
	// Label says what it is in the words of the team.
	Label string `json:"label,omitempty"`
	// State is "unknown", "present", "changed", "missing" or
	// "appeared".
	State string `json:"state"`
	// SHA256 is the digest of the last look.
	SHA256 string `json:"sha256,omitempty"`
	// Size is the size of the file of the last look.
	Size int64 `json:"size,omitempty"`
	// Seen is when the last look was taken.
	Seen time.Time `json:"seen,omitempty"`
	// Changed is when the drift was noticed the last time.
	Changed time.Time `json:"changed,omitempty"`
	// Changes is how many times the path drifted.
	Changes int `json:"changes"`
	// LastNote says what the last look saw.
	LastNote string `json:"last_note,omitempty"`
}

// Persist is one entry of the persistence of the host.
type Persist struct {
	// Technique is the id of the technique.
	Technique string
	// Name is the label the operator gave it.
	Name string
	// Trigger is what starts it.
	Trigger string
	// Location is where it lives on the host.
	Location string
	// State is "installed" or "broken".
	State string
}

// Host is what the dossier needs to know about a host.
type Host struct {
	// ID is the host.
	ID string
	// Host is the name of the machine.
	Host string
	// OS and Arch are what the host runs.
	OS   string
	Arch string
	// User is the account the implant runs as.
	User string
	// Version is the version of the implant.
	Version string
	// Transport is how it reaches the server.
	Transport string
	// Addr is where it comes from.
	Addr string
	// Tags are the labels of the operator.
	Tags []string
	// State is "online" or "offline".
	State string
	// FirstSeen and LastSeen are the times of the host.
	FirstSeen time.Time
	LastSeen  time.Time
	// Checkins is how many times the host answered.
	Checkins uint64
	// Uptime is how long the implant said it had been running.
	Uptime int64
	// Impersonation is the account the implant took.
	Impersonation string
	// Posture is what the implant thinks of the machine.
	Posture string
	// Health is the score of the host, with its reasons.
	Health health.Report
	// Tasks are the pieces of work the server ran.
	Tasks []Task
	// Persist is the persistence of the host.
	Persist []Persist
	// Canaries are the tripwires planted on the host.
	Canaries []canary.Canary
	// Approvals are the requests about the host.
	Approvals []approval.Request
	// Watches are the paths the team watches on the host, and the
	// drift of them.  Build copies them into the file the operator
	// reads.
	Watches []Watch
	// Notes are the lines the team wrote about the host.  They are the
	// one part of the page that is memory rather than measurement, and
	// they travel with it: on a page of counts, the sentence an
	// operator wrote is often the line that explains the counts.
	Notes []string
}

// Dossier is the file of one host.
type Dossier struct {
	// ID is the host.
	ID string `json:"id"`
	// Host is the name of the machine.
	Host string `json:"host"`
	// OS, Arch and User say what it is.
	OS   string `json:"os,omitempty"`
	Arch string `json:"arch,omitempty"`
	User string `json:"user,omitempty"`
	// Version is the version of the implant.
	Version string `json:"version,omitempty"`
	// Transport and Addr say how it reaches the server.
	Transport string `json:"transport,omitempty"`
	Addr      string `json:"addr,omitempty"`
	// Tags are the labels of the operator.
	Tags []string `json:"tags,omitempty"`
	// State is "online" or "offline".
	State string `json:"state"`
	// FirstSeen and LastSeen are the times of the host.
	FirstSeen time.Time `json:"first_seen,omitempty"`
	LastSeen  time.Time `json:"last_seen,omitempty"`
	// Checkins is how many times the host answered.
	Checkins uint64 `json:"checkins"`
	// Uptime is how long the implant said it had been running.
	Uptime int64 `json:"uptime,omitempty"`
	// Impersonation is the account the implant took.
	Impersonation string `json:"impersonation,omitempty"`
	// Score and Grade are the health of the host.
	Score int    `json:"score"`
	Grade string `json:"grade"`
	// Parts are the components of the score.
	Parts []health.Part `json:"parts,omitempty"`
	// Tasks are the pieces of work the server ran on the host.
	Tasks []Task `json:"tasks,omitempty"`
	// Counts say how much work the host did.
	Done    int `json:"tasks_done"`
	Failed  int `json:"tasks_failed"`
	Pending int `json:"tasks_pending"`
	// Stopped is how many tasks ended in a state that is neither done
	// nor failed: cancelled, exhausted in the dead-letter queue, or
	// out of time.  They are not waiting for anything, and a page that
	// counted them as waiting would tell an operator that work is
	// still coming that never will.
	Stopped int `json:"tasks_stopped"`
	// Persist is the persistence of the host.
	Persist []Persist `json:"persist,omitempty"`
	// PersistBroken is how many of the entries are broken.
	PersistBroken int `json:"persist_broken"`
	// Posture is what the implant thinks of the machine.
	Posture string `json:"posture,omitempty"`
	// Canaries are the tripwires planted on the host.
	Canaries []canary.Canary `json:"canaries,omitempty"`
	// Approvals are the requests about the host.
	Approvals []approval.Request `json:"approvals,omitempty"`
	// Watches are the paths the team watches on the host, and the
	// drift of them.
	Watches []Watch `json:"watches,omitempty"`
	// Kinds says how much work of every kind the server ran on the host.
	Kinds map[string]int `json:"kinds,omitempty"`
	// Notes are the lines the console wrote about the host.
	Notes []string `json:"notes,omitempty"`
	// Summary is what the operator reads first.
	Summary []string `json:"summary,omitempty"`
	// Gaps are the things the server does not know.
	Gaps []string `json:"gaps,omitempty"`
}

// The four things that can have happened to a task.
//
// The store has more states than the page has headings -- queued,
// delivered, done, failed, cancelled, dead -- and the page has to put
// every one of them somewhere, because a task that is counted nowhere
// is work that vanished from the file.
const (
	// StateWaiting: the task has been handed to the host and has not
	// answered yet, or has not even been picked up.
	StateWaiting = iota
	// StateDone and StateFailed: the task answered, one way or another.
	StateDone
	StateFailed
	// StateStopped: the task ended without an answer.  Cancelled by an
	// operator, given up on, or out of time.  It is not waiting for
	// anything, and saying it is would be a lie the page tells the
	// operator about work that is never coming.
	StateStopped
)

// Classify is the only place that knows which store state is which kind
// of finished.  It is exported because the health of the host counts the
// work too, and a page that says "1 waiting" beside a score that counted
// three has told the operator two different things about one host.
//
// An unknown state -- one a newer server writes and this page has not
// learned -- is counted as waiting.  The page says "waiting" for a thing
// it does not understand, which is true: nobody knows whether it
// answered yet.
func Classify(state string) int {
	switch state {
	case "done":
		return StateDone
	case "failed":
		return StateFailed
	case "cancelled", "dead", "expired":
		return StateStopped
	default:
		return StateWaiting
	}
}

// Build gathers the file of one host.
//
// The order of the work is the order of the time: the newest task
// first, because the task that ran last is the one the operator was
// waiting for.
func Build(h Host) Dossier {
	d := Dossier{
		ID:            h.ID,
		Host:          h.Host,
		OS:            h.OS,
		Arch:          h.Arch,
		User:          h.User,
		Version:       h.Version,
		Transport:     h.Transport,
		Addr:          h.Addr,
		Tags:          append([]string(nil), h.Tags...),
		State:         h.State,
		FirstSeen:     h.FirstSeen,
		LastSeen:      h.LastSeen,
		Checkins:      h.Checkins,
		Uptime:        h.Uptime,
		Impersonation: h.Impersonation,
		Posture:       h.Posture,
		Score:         h.Health.Score,
		Grade:         h.Health.Grade,
		Parts:         h.Health.Parts,
		Persist:       append([]Persist(nil), h.Persist...),
		Canaries:      append([]canary.Canary(nil), h.Canaries...),
		Approvals:     append([]approval.Request(nil), h.Approvals...),
		Watches:       append([]Watch(nil), h.Watches...),
		Notes:         append([]string(nil), h.Notes...),
		Kinds:         map[string]int{},
	}
	// The work of the host, counted.
	tasks := append([]Task(nil), h.Tasks...)
	sort.SliceStable(tasks, func(i, j int) bool {
		if tasks[i].Created.Equal(tasks[j].Created) {
			return tasks[i].ID > tasks[j].ID
		}
		return tasks[i].Created.After(tasks[j].Created)
	})
	d.Tasks = tasks
	for _, t := range tasks {
		switch Classify(t.State) {
		case StateDone:
			d.Done++
		case StateFailed:
			d.Failed++
		case StateStopped:
			d.Stopped++
		default:
			d.Pending++
		}
		if t.Kind != "" {
			d.Kinds[t.Kind]++
		}
	}
	// The persistence of the host.
	for _, p := range h.Persist {
		if p.State == "broken" {
			d.PersistBroken++
		}
	}
	// The posture of the host: what the implant thinks of the machine.
	// The health package grades it, the dossier says what it was.
	// The summary and the gaps.
	d.Summary = summarise(d)
	d.Gaps = gaps(d)
	return d
}

// summarise writes the lines the operator reads first.
//
// The lines are short on purpose: a dossier is a page, and a page that
// needs a scroll is a page nobody reads.
func summarise(d Dossier) []string {
	out := make([]string, 0, 6)
	name := d.Host
	if name == "" {
		name = d.ID
	}
	state := d.State
	if state == "" {
		state = "unknown"
	}
	out = append(out, fmt.Sprintf("%s (%s) is %s, score %d (%s)",
		name, describe(d), state, d.Score, d.Grade))
	if !d.LastSeen.IsZero() {
		out = append(out, fmt.Sprintf("the host answered %d times, the last one at %s",
			d.Checkins, d.LastSeen.UTC().Format(time.RFC3339)))
	}
	if d.Done > 0 || d.Failed > 0 || d.Pending > 0 || d.Stopped > 0 {
		line := fmt.Sprintf("the work: %d done, %d failed, %d waiting",
			d.Done, d.Failed, d.Pending)
		// A host that has nothing stopped keeps the shorter line: the
		// "0 stopped" of a quiet host is a word that costs a line of a
		// narrow page to say nothing.
		if d.Stopped > 0 {
			line += fmt.Sprintf(", %d stopped", d.Stopped)
		}
		out = append(out, line)
		out = append(out, "the kinds of the work: "+kindsLine(d.Kinds))
	}
	if d.PersistBroken > 0 {
		out = append(out, fmt.Sprintf("%d persistence entries are broken", d.PersistBroken))
	}
	for _, c := range d.Canaries {
		if c.State == canary.StateChanged {
			out = append(out, fmt.Sprintf("the canary %q was touched", c.Label))
		}
		if c.State == canary.StateMissing {
			out = append(out, fmt.Sprintf("the canary %q is gone", c.Label))
		}
	}
	for _, a := range d.Approvals {
		if a.State == approval.StatePending {
			out = append(out, fmt.Sprintf("the request %q waits for a decision", a.Kind))
		}
	}
	return out
}

// describe says what the machine is, or says that the server does not
// know.
//
// The os and the arch of a host that never checked in are empty strings,
// and the plain join of them on the page is "(, )": brackets with a
// comma in them, which reads as a fact that is present and is not.  A
// host that has only one of the two says the one it has.
func describe(d Dossier) string {
	switch {
	case d.OS != "" && d.Arch != "":
		return d.OS + ", " + d.Arch
	case d.OS != "":
		return d.OS
	case d.Arch != "":
		return d.Arch
	default:
		return "what it runs is unknown"
	}
}

// kindsLine writes the histogram of the work as one line.
//
// The kinds are ordered by how much work they were, and the line stays
// short: the console prints it as it is.
func kindsLine(kinds map[string]int) string {
	if len(kinds) == 0 {
		return "none"
	}
	names := make([]string, 0, len(kinds))
	for name := range kinds {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if kinds[names[i]] == kinds[names[j]] {
			return names[i] < names[j]
		}
		return kinds[names[i]] > kinds[names[j]]
	})
	parts := make([]string, 0, len(names))
	for _, name := range names {
		parts = append(parts, fmt.Sprintf("%s %d", name, kinds[name]))
	}
	return strings.Join(parts, ", ")
}

// gaps says what the server does not know about the host.
//
// A gap is not a failure: it is the place where the operator has to go
// and look.
func gaps(d Dossier) []string {
	out := make([]string, 0, 6)
	if d.LastSeen.IsZero() {
		out = append(out, "the host has never answered")
	}
	if d.Version == "" {
		out = append(out, "the version of the implant is unknown")
	}
	if d.User == "" {
		out = append(out, "the account the implant runs as is unknown")
	}
	if len(d.Tasks) == 0 {
		out = append(out, "the server never ran a task on this host")
	}
	// The posture and the persistence are not the identity of the host:
	// they are what the implant reported about the machine, and only an
	// evasion task carries them.  A host that has never run one has no
	// posture at all, and the page says so rather than letting an
	// operator read the silence as "nothing to report".
	if d.Posture == "" {
		out = append(out, "the posture of the host is unknown: no evasion task has reported it")
	}
	if d.Impersonation == "" {
		out = append(out, "the host has never impersonated an account")
	}
	return out
}

// Line renders the dossier as the page the console prints.
//
// The format is one line per fact and a blank line between the
// sections, because the console is a terminal and a terminal is narrow.
func (d Dossier) Line() string {
	var sb strings.Builder
	name := d.Host
	if name == "" {
		name = d.ID
	}
	state := d.State
	if state == "" {
		state = "unknown"
	}
	fmt.Fprintf(&sb, "%s  %s  %s  score %d (%s)\n", name, describe(d),
		state, d.Score, d.Grade)
	if len(d.Tags) > 0 {
		fmt.Fprintf(&sb, "  tags: %s\n", strings.Join(d.Tags, ", "))
	}
	for _, line := range d.Summary {
		fmt.Fprintf(&sb, "  %s\n", line)
	}
	if len(d.Persist) > 0 {
		sb.WriteString("  the persistence:\n")
		for _, p := range d.Persist {
			fmt.Fprintf(&sb, "    %-18s %-10s %s\n", p.Technique, p.State, p.Location)
		}
	}
	if len(d.Canaries) > 0 {
		sb.WriteString("  the canaries:\n")
		for _, c := range d.Canaries {
			fmt.Fprintf(&sb, "    %-10s %-10s %s\n", c.ID, c.State, c.Label)
		}
	}
	if stopped := d.stoppedTasks(); len(stopped) > 0 {
		sb.WriteString("  the work that stopped:\n")
		for _, t := range stopped {
			line := fmt.Sprintf("    %-10s %-10s %s", t.ID, t.State, t.Kind)
			if t.Err != "" {
				line += "  " + t.Err
			}
			fmt.Fprintf(&sb, "%s\n", line)
		}
	}
	if len(d.Watches) > 0 {
		sb.WriteString("  the watched paths:\n")
		for _, w := range d.Watches {
			line := fmt.Sprintf("    %-10s %-10s %s", w.ID, w.State, w.Path)
			if w.Label != "" {
				line += "  " + w.Label
			}
			fmt.Fprintf(&sb, "%s\n", line)
		}
	}
	if len(d.Notes) > 0 {
		sb.WriteString("  the notes:\n")
		for _, n := range d.Notes {
			fmt.Fprintf(&sb, "    %s\n", n)
		}
	}
	if len(d.Gaps) > 0 {
		sb.WriteString("  what is not known:\n")
		for _, gap := range d.Gaps {
			fmt.Fprintf(&sb, "    %s\n", gap)
		}
	}
	return sb.String()
}

// stoppedTasks are the tasks that ended without an answer, newest first,
// which is the order the tasks of the page are already in.
func (d Dossier) stoppedTasks() []Task {
	out := make([]Task, 0, d.Stopped)
	for _, t := range d.Tasks {
		if Classify(t.State) == StateStopped {
			out = append(out, t)
		}
	}
	return out
}
