// Package dwell answers the question a defender asks after an engagement and
// an attacker asks before one: how long was this here, and what would have
// seen it?
//
// The rest of this server counts things -- beats, tasks, events, alerts. Each
// of those is a fact about one moment. Dwell is the first package that puts
// the facts on a *timeline* and asks what the timeline means:
//
//   - **when did it start?** The first moment the server knows about, which
//     is the first check-in, the first task, the first credential -- whichever
//     came first. Not the first alert: an alert is what a sensor said, and a
//     sensor that said nothing did not stop anything from happening.
//   - **how long was it visible?** The span between the first moment and the
//     last, which is the time an operator of the *other* side had to notice.
//     A dwell measured to the last event and not to "now" is deliberate: a
//     host that stopped checking in is not a host that is still here.
//   - **what could have seen it?** Every event maps to a technique, every
//     technique to the sensors the defence pack can deploy, and the answer is
//     the ones that were live on this fleet -- not the ones that exist in a
//     catalogue somewhere.
//
// The rules the package holds itself to are the rules of every analysis in
// this repository:
//
//   - it reads the journal and nothing else; it takes no lock the hub owns
//     while it computes, and it never asks an agent anything;
//   - a number it cannot compute is reported as `unknown` with a reason,
//     never as zero, because "the dwell was 0" and "the dwell was not
//     measured" are different findings;
//   - the coverage it reports is the coverage this fleet has, computed from
//     the same pack `attack.coverage` reads, so the two cannot disagree.
package dwell

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/hub"
)

// Limits.
//
// A dwell is a window, not a history: five hundred moments per host is enough
// to bound the engagement, and the oldest are dropped rather than the newest
// because the last thing that happened is what an operator is looking at.
const (
	// MaxMoments bounds the moments kept for one host.
	MaxMoments = 500
	// MaxHosts bounds the hosts kept at once.
	MaxHosts = 4096
)

// The stages, in the order an intrusion moves through them.
//
// They are the words an operator already uses, and they are ordered: a dwell
// that spans three stages is a different finding from one that never got past
// the first, and the *index* of the stage is what the report sorts by.
const (
	StageAccess  = "access"  // something got in
	StageExecute = "execute" // something ran
	StageCollect = "collect" // something was read
	StageMove    = "move"    // something went sideways
	StagePersist = "persist" // something was made to stay
	StageImpact  = "impact"  // something was destroyed or changed
	StageUnknown = "unknown"
)

// stageOrder is the sort order of the stages.  A stage not in this slice
// sorts last, which is what "unknown" is for.
var stageOrder = []string{
	StageAccess, StageExecute, StageCollect, StageMove, StagePersist, StageImpact, StageUnknown,
}

func stageRank(stage string) int { return Rank(stage) }

// Rank is where a stage sits in the order an intrusion moves, so another
// package can sort stages the way the report does without a second table.
func Rank(stage string) int {
	for i, name := range stageOrder {
		if name == stage {
			return i
		}
	}
	return len(stageOrder)
}

// Moment is one thing that happened, as the dwell sees it.
type Moment struct {
	At    time.Time `json:"at"`
	Kind  string    `json:"kind"`
	Stage string    `json:"stage"`
	// Sense is the sensor that would have recorded this moment, when the
	// telemetry map names one.  Empty means the pack has no line for it --
	// which is a finding, not a gap in the report.
	Sense string `json:"sense,omitempty"`
	// Task is the task this moment belongs to, when there was one.  A
	// registration has no task; a submitted task does.  It is the id, never
	// the arguments: the timeline says *that* something ran, and the record
	// of what it did is where it always was.
	Task string `json:"task,omitempty"`
}

// kindStages is which stage of an intrusion a task kind belongs to.
//
// The mapping is the one an operator would draw by hand, written down so two
// consoles cannot draw it differently.  A kind that is not here is
// `unknown`, and `unknown` is reported rather than assumed: an event nobody
// classified is exactly the event a coverage claim should not quietly absorb.
var kindStages = map[string]string{
	// access: the first foothold
	"shell": StageAccess, "sysinfo": StageAccess, "recon": StageAccess,
	"recon.suggest": StageAccess, "domain.map": StageAccess, "netinfo": StageAccess,
	"triage": StageAccess, "scan": StageAccess, "resolve": StageAccess,

	// execute: code runs on the host
	"bof": StageExecute, "ext": StageExecute, "wasm": StageExecute,
	"script": StageExecute, "shellcode": StageExecute, "inject": StageExecute,
	"wmi.exec": StageExecute, "smb.exec": StageExecute, "winrm.exec": StageExecute,
	"dcom.exec": StageExecute, "ssh.exec": StageExecute, "migrate": StageExecute,

	// collect: something is read
	"ls": StageCollect, "cat": StageCollect, "download": StageCollect,
	"creds": StageCollect, "token": StageCollect, "keylog": StageCollect,
	"keylog.file": StageCollect, "screenshot": StageCollect, "clipboard": StageCollect,
	"clipboard.watch": StageCollect, "screen.stream": StageCollect,
	"proc.memory": StageCollect, "browser.creds": StageCollect,
	"wifi.profiles": StageCollect, "usb.history": StageCollect, "av.survey": StageCollect,
	"find": StageCollect, "hash": StageCollect, "tail": StageCollect,
	"registry": StageCollect, "triage.findings": StageCollect,

	// move: sideways
	"tunnel": StageMove, "p2p": StageMove, "vpn": StageMove,
	"session.open": StageMove, "session.input": StageMove, "session.close": StageMove,
	"ldap.query": StageMove, "privesc": StageMove,

	// persist: made to stay
	"persist": StagePersist, "unpersist": StagePersist, "persist.migrate": StagePersist,
	"install": StagePersist, "update": StagePersist,

	// impact: destroyed or changed
	"wipe.run": StageImpact, "wipe.self": StageImpact, "wipe.deadman": StageImpact,
	"decommission": StageImpact, "anti.forensic": StageImpact, "evade.suicide": StageImpact,
	"proc.kill": StageImpact, "upload": StageImpact,
}

// Stage maps a task kind to the stage of the intrusion it belongs to.
func Stage(kind string) string {
	if stage, ok := kindStages[kind]; ok {
		return stage
	}
	return StageUnknown
}

// Registry keeps the moments of the engagement.
//
// It is fed by the hub's Dispatch tap, exactly like the rhythm and the
// silence ledgers: the journal is the one source of truth, and an analysis
// that reads it twice reads it the same way.
type Registry struct {
	// mu guards the map.  The hub taps the registry from the event fan-out,
	// so two beacons reporting at once would otherwise write one map
	// concurrently -- and a registry that races is a registry whose report
	// is somebody else's torn read.
	mu sync.Mutex
	// now is a seam: a test sets the clock, production never does.
	now func() time.Time
	// hosts is host -> moments, oldest first.
	hosts map[string][]Moment
	// caps is the capability set the fleet advertises, when the caller
	// supplies one.  It is what turns "the pack has a rule" into "this fleet
	// could have fired it".
	caps map[string]bool
}

// New creates an empty registry with the wall clock.
func New() *Registry {
	return &Registry{now: func() time.Time { return time.Now().UTC() }, hosts: map[string][]Moment{}}
}

// SetClock replaces the clock.  Tests only; the name says so.
func (r *Registry) SetClock(now func() time.Time) {
	if now != nil {
		r.now = now
	}
}

// Record adds one moment for a host.
//
// The bound is applied by dropping the *oldest*: a dwell is measured from the
// first thing the server still knows about, and the last thing is what an
// operator acts on.
func (r *Registry) Record(agentID string, at time.Time, kind string, taskIDs ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	agentID = strings.TrimSpace(agentID)
	if agentID == "" || kind == "" {
		return
	}
	if at.IsZero() {
		at = r.now()
	}
	list, seen := r.hosts[agentID]
	if !seen && len(r.hosts) >= MaxHosts {
		return
	}
	taskID := ""
	if len(taskIDs) > 0 {
		taskID = strings.TrimSpace(taskIDs[0])
	}
	list = append(list, Moment{At: at.UTC(), Kind: kind, Stage: Stage(kind), Task: taskID})
	if len(list) > MaxMoments {
		list = list[len(list)-MaxMoments:]
	}
	r.hosts[agentID] = list
}

// Dispatch is the hub tap.  Only task events are moments: a check-in is the
// host breathing, and counting it would make every dwell the age of the
// engagement instead of the age of the activity.
//
// The names below are the ones the hub actually emits.  A task is one
// moment, recorded when it is queued: the result of that same task is the
// end of the same work, not a second thing that happened, so it is not
// counted again -- a fleet that ran one command would otherwise report two
// moments and a dwell that measures the round trip instead of the
// engagement.
func (r *Registry) Dispatch(ev hub.Event) {
	if ev.AgentID == "" {
		return
	}
	switch ev.Kind {
	case "task.queued":
		kind, _ := ev.Data["kind"].(string)
		if kind == "" {
			// a task with no kind is a gap in the caller, not a stage of an
			// intrusion; naming it keeps the number honest
			kind = "unknown"
		}
		r.Record(ev.AgentID, ev.At, kind, ev.TaskID)
	case "agent.new", "agent.online":
		// The way in is a moment -- once.  A beacon whose transport drops and
		// reconnects is the same host in the same engagement, and the hub
		// cannot tell one from the other: a short-lived beacon emits
		// `agent.new` on every cycle.  So the registry tells them apart by
		// what it already knows.  Recording each reconnect would make a long
		// intrusion over an unreliable link read as a series of short ones,
		// and would bury the tasks under a column of "shell".
		//
		// The exception is a server that has no memory of the host -- it
		// restarted mid-engagement and the reconnect is the first thing it
		// sees.  Then the reconnect *is* the beginning.
		if _, known := r.Detail(ev.AgentID); !known {
			r.Record(ev.AgentID, ev.At, "shell")
		}
	}
}

// Host is the dwell of one host.
type Host struct {
	AgentID string `json:"agent_id"`
	// First and Last bound the activity the server knows about.
	First time.Time `json:"first,omitempty"`
	Last  time.Time `json:"last,omitempty"`
	// DwellMS is Last-First: how long this host was active while the fleet
	// was aware of it.  An unknown dwell is -1 and carries a Reason.
	DwellMS int64 `json:"dwell_ms"`
	// Moments is how many things happened.
	Moments int `json:"moments"`
	// Stages are the stages the host passed through, in order.
	Stages []string `json:"stages"`
	// Deepest is the furthest stage reached.
	Deepest string `json:"deepest"`
	// Kinds counts the task kinds, most frequent first.
	Kinds []KindCount `json:"kinds"`
	// Timeline is every moment, in the order it happened.
	Timeline []Moment `json:"timeline,omitempty"`
	// Reason explains a dwell that could not be measured.
	Reason string `json:"reason,omitempty"`
}

// KindCount is one kind and how often it happened.
type KindCount struct {
	Kind  string `json:"kind"`
	Count int    `json:"count"`
	Stage string `json:"stage"`
}

// Detail computes the dwell of one host, with the moments it was computed
// from.  The count is not enough to act on: "eleven things happened" answers
// nothing until it says which eleven, and in what order.
func (r *Registry) Detail(agentID string) (Host, bool) {
	r.mu.Lock()
	list, ok := r.hosts[strings.TrimSpace(agentID)]
	var snapshot []Moment
	if ok {
		snapshot = append([]Moment(nil), list...)
	}
	r.mu.Unlock()
	if !ok || len(snapshot) == 0 {
		return Host{}, false
	}
	return r.detailOf(agentID, snapshot)
}

// detailOf computes the dwell from a snapshot, so the lock is held for the
// copy and not for the arithmetic.
func (r *Registry) detailOf(agentID string, list []Moment) (Host, bool) {
	if len(list) == 0 {
		return Host{}, false
	}
	out := Host{AgentID: agentID, Moments: len(list)}
	// a copy, not the slice: the registry keeps appending to its own, and a
	// report that changed under the reader would be a report nobody trusts
	out.Timeline = append([]Moment(nil), list...)
	out.First, out.Last = list[0].At, list[len(list)-1].At
	if out.Moments < 2 {
		// One moment is not a span.  Saying 0 would be a measurement nobody
		// made, and the honest answer is that there is nothing to measure yet.
		out.DwellMS = -1
		out.Reason = "one moment is not a span: the server has seen this host act once"
	} else {
		out.DwellMS = out.Last.Sub(out.First).Milliseconds()
	}

	seenStage := map[string]bool{}
	counts := map[string]*KindCount{}
	order := []string{}
	for _, moment := range list {
		if !seenStage[moment.Stage] {
			seenStage[moment.Stage] = true
			out.Stages = append(out.Stages, moment.Stage)
		}
		if counts[moment.Kind] == nil {
			counts[moment.Kind] = &KindCount{Kind: moment.Kind, Stage: moment.Stage}
			order = append(order, moment.Kind)
		}
		counts[moment.Kind].Count++
	}
	sort.SliceStable(out.Stages, func(i, j int) bool {
		return stageRank(out.Stages[i]) < stageRank(out.Stages[j])
	})
	if len(out.Stages) > 0 {
		out.Deepest = out.Stages[len(out.Stages)-1]
	}
	out.Kinds = make([]KindCount, 0, len(order))
	for _, kind := range order {
		out.Kinds = append(out.Kinds, *counts[kind])
	}
	sort.SliceStable(out.Kinds, func(i, j int) bool {
		if out.Kinds[i].Count != out.Kinds[j].Count {
			return out.Kinds[i].Count > out.Kinds[j].Count
		}
		return out.Kinds[i].Kind < out.Kinds[j].Kind
	})
	return out, true
}

// Report is the dwell of the whole fleet.
type Report struct {
	// Hosts is every host the server has moments for, longest dwell first.
	Hosts []Host `json:"hosts"`
	// LongestMS is the longest dwell of the fleet, -1 when nothing could be
	// measured.
	LongestMS int64 `json:"longest_ms"`
	// TotalMoments is how many moments were read.
	TotalMoments int `json:"total_moments"`
	// Deepest is the furthest stage any host reached.
	Deepest string `json:"deepest"`
	// Reached counts the hosts per stage they reached.
	Reached map[string]int `json:"reached"`
	// Unclassified lists the kinds nobody mapped to a stage.  They are named
	// in the report because a coverage number that quietly folds them in is a
	// coverage number that is wrong.
	Unclassified []string `json:"unclassified,omitempty"`
	// Note is the sentence the report is summarised by.
	Note string `json:"note"`
}

// Hosts is how many hosts have a timeline, without building the report.
func (r *Registry) Hosts() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, list := range r.hosts {
		if len(list) > 0 {
			count++
		}
	}
	return count
}

// Report computes the dwell of every host.
func (r *Registry) Report() Report {
	r.mu.Lock()
	ids := make([]string, 0, len(r.hosts))
	for agentID, list := range r.hosts {
		if len(list) > 0 {
			ids = append(ids, agentID)
		}
	}
	snapshots := make(map[string][]Moment, len(ids))
	for _, agentID := range ids {
		snapshots[agentID] = append([]Moment(nil), r.hosts[agentID]...)
	}
	r.mu.Unlock()

	out := Report{LongestMS: -1, Reached: map[string]int{}}
	unclassified := map[string]bool{}
	for _, agentID := range ids {
		host, ok := r.detailOf(agentID, snapshots[agentID])
		if !ok {
			continue
		}
		out.Hosts = append(out.Hosts, host)
		out.TotalMoments += host.Moments
		if host.DwellMS > out.LongestMS {
			out.LongestMS = host.DwellMS
		}
		for _, stage := range host.Stages {
			out.Reached[stage]++
			// `unknown` is last in the order because it sorts last, not
			// because it is deep: a kind nobody mapped says nothing about how
			// far the intrusion got, and letting it win would report the
			// fleet as deeper than the map can prove
			if stage == StageUnknown {
				continue
			}
			if stageRank(stage) > stageRank(out.Deepest) || out.Deepest == "" {
				out.Deepest = stage
			}
		}
		for _, count := range host.Kinds {
			if count.Stage == StageUnknown {
				unclassified[count.Kind] = true
			}
		}
	}
	sort.SliceStable(out.Hosts, func(i, j int) bool {
		if out.Hosts[i].DwellMS != out.Hosts[j].DwellMS {
			return out.Hosts[i].DwellMS > out.Hosts[j].DwellMS
		}
		return out.Hosts[i].AgentID < out.Hosts[j].AgentID
	})
	for kind := range unclassified {
		out.Unclassified = append(out.Unclassified, kind)
	}
	sort.Strings(out.Unclassified)
	out.Note = note(out)
	return out
}

// note is the one sentence a person reads before the table.
func note(out Report) string {
	if len(out.Hosts) == 0 {
		return "no host has acted yet: the dwell of this engagement is not measured"
	}
	var b strings.Builder
	if out.LongestMS >= 0 {
		b.WriteString("the longest dwell is ")
		b.WriteString(humanDuration(time.Duration(out.LongestMS) * time.Millisecond))
		b.WriteString(" on ")
		b.WriteString(out.Hosts[0].AgentID)
	} else {
		b.WriteString("no host has acted twice, so no dwell can be measured")
	}
	b.WriteString("; ")
	if out.Deepest == "" || out.Deepest == StageUnknown {
		b.WriteString("no host reached a stage the map names")
	} else {
		b.WriteString("the fleet reached ")
		b.WriteString(out.Deepest)
	}
	if len(out.Unclassified) > 0 {
		b.WriteString("; ")
		b.WriteString(itoa(len(out.Unclassified)))
		b.WriteString(" kind(s) have no stage and are counted nowhere")
	}
	b.WriteString(".")
	return b.String()
}

// humanDuration says a duration the way an operator reads one, in days when
// the number is large: a dwell is measured in days far more often than in
// milliseconds.
func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	days := int64(d / (24 * time.Hour))
	rest := d - time.Duration(days)*24*time.Hour
	if days > 0 {
		// the hours are zero-padded when a day count leads: `6d05h` reads as
		// six days and five hours, and `6d5h` reads as a number somebody
		// built out of two ones
		hours := int64(rest / time.Hour)
		return itoa(int(days)) + "d" + pad2(int(hours)) + "h" +
			pad2(int((rest%time.Hour)/time.Minute)) + "m"
	}
	return shortClock(d)
}

func shortClock(d time.Duration) string {
	h := int64(d / time.Hour)
	m := int64((d % time.Hour) / time.Minute)
	s := int64((d % time.Minute) / time.Second)
	switch {
	case h > 0:
		return itoa(int(h)) + "h" + pad2(int(m)) + "m"
	case m > 0:
		return itoa(int(m)) + "m" + pad2(int(s)) + "s"
	default:
		return itoa(int(s)) + "s"
	}
}

func pad2(n int) string {
	if n < 10 {
		return "0" + itoa(n)
	}
	return itoa(n)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var digits []byte
	for n > 0 {
		digits = append([]byte{byte('0' + n%10)}, digits...)
		n /= 10
	}
	if neg {
		return "-" + string(digits)
	}
	return string(digits)
}
