// Package exposure is the question the other two packages cannot answer
// alone: not "how long did it run" and not "how far could it go", but "if it
// goes there, which of those steps would anybody see".
//
// The dwell knows which stages a defender with a given sensor set can see as
// they happen, see late, or never see at all.  The killpath knows which hosts
// the engagement can reach and through which accounts.  Put together they
// answer the question a blue team actually asks before a red team walks:
//
//	the file server is two hops away, and both hops collect nothing --
//	the path would be walked in the dark.
//
// The join is deliberately one-directional.  Exposure consumes the two
// answers; it does not re-derive their rules.  A stage is blind because the
// dwell said so, not because this package disagreed, and a host is two hops
// away because the killpath found a two-hop path.  If the two ever disagree
// with a person's intuition, the place to fix it is one of those packages,
// not a third opinion here.
package exposure

import (
	"sort"
	"strings"

	"github.com/thesyntax1/UmbraC2/server/internal/dwell"
	"github.com/thesyntax1/UmbraC2/server/internal/killpath"
)

// Verdict is how visible one promised host is along the path that reaches it.
//
// The words are the dwell's words, extended once: a path whose every stage is
// `seen` is `seen`; a path with at least one `blind` stage is `blind`, because
// one dark step is enough to walk the rest in the dark; anything else is
// `late` -- the step is in a log, but only after the fact.
const (
	// Silent is a path that would be walked with nothing watching.
	Silent = "blind"
	// Late is a path that shows up only afterwards.
	Latency = "late"
	// Visible is a path every stage of which would be seen as it happens.
	Visible = "seen"
)

// Step is one hop of a path, with what the fleet would have seen of it.
type Step struct {
	// From, Via and To are the killpath's hop.
	From string `json:"from"`
	Via  string `json:"via"`
	To   string `json:"to"`
	// Kind and Digest name the material without showing it.
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	// Confidence is how sure the record is, 0 to 100.
	Confidence int `json:"confidence"`
	// Stage is the stage of the intrusion this hop is: a hop that turns an
	// account into a session is `access`, and one that uses material found
	// elsewhere is still `access` -- moving with a credential is getting in
	// somewhere, not collecting.
	Stage string `json:"stage"`
	// Verdict is what the sensors would have made of that stage.
	Verdict string `json:"verdict"`
	// Earliest is the first sensor the fleet actually has for the stage,
	// empty when the stage is blind.
	Earliest string `json:"earliest_live,omitempty"`
}

// Path is one reachable host, and what the way there would look like.
type Path struct {
	From string `json:"from"`
	To   string `json:"to"`
	// Length is the number of hops.
	Length int `json:"length"`
	// Confidence is the lowest confidence on the way, as the killpath said.
	Confidence int `json:"confidence"`
	// Steps is every hop, each judged.
	Steps []Step `json:"steps"`
	// Verdict is the verdict of the whole path: the worst of its steps.
	Verdict string `json:"verdict"`
	// BlindStages names the stages nobody on this fleet would see.
	BlindStages []string `json:"blind_stages"`
	// Accounts is every account the path would spend.
	Accounts []string `json:"accounts"`
	// Note is the sentence a person reads.
	Note string `json:"note"`
}

// Report is the whole answer.
type Report struct {
	// Paths is every reachable host, the quietest first: the ones that
	// would be walked unseen are the ones to fix tonight.
	Paths []Path `json:"paths"`
	// Silent and Late count the paths by verdict.
	Silent int `json:"silent"`
	Late   int `json:"late"`
	// Visible is the paths that would be seen at every step.
	Visible int `json:"visible"`
	// BlindStages is every stage no reachable path could be watched
	// through: the collection gap this engagement actually has.
	BlindStages []string `json:"blind_stages"`
	// Note is the one sentence.
	Note string `json:"note"`
}

// Build joins a reach into a coverage judgement.
//
// `reach` is the killpath's answer, `stages` the dwell's judgement of the
// fleet's sensors.  Both come from the packages that own them, so this file
// has no opinion about what a stage is or what a sensor covers.
func Build(reach []killpath.Path, stages []dwell.Coverage) Report {
	verdicts := make(map[string]dwell.Coverage, len(stages))
	for _, row := range stages {
		verdicts[row.Stage] = row
	}

	out := Report{Paths: make([]Path, 0, len(reach))}
	blind := map[string]bool{}
	for _, path := range reach {
		row := judge(path, verdicts)
		out.Paths = append(out.Paths, row)
		switch row.Verdict {
		case Silent:
			out.Silent++
		case Latency:
			out.Late++
		case Visible:
			out.Visible++
		}
		for _, stage := range row.BlindStages {
			blind[stage] = true
		}
	}
	// The quietest first, then the shortest, then the nearest alphabetically.
	// The order is the answer: tonight's work is the top of this list.
	sort.SliceStable(out.Paths, func(i, j int) bool {
		rank := func(verdict string) int {
			switch verdict {
			case Silent:
				return 0
			case Latency:
				return 1
			default:
				return 2
			}
		}
		if rank(out.Paths[i].Verdict) != rank(out.Paths[j].Verdict) {
			return rank(out.Paths[i].Verdict) < rank(out.Paths[j].Verdict)
		}
		if out.Paths[i].Length != out.Paths[j].Length {
			return out.Paths[i].Length < out.Paths[j].Length
		}
		return out.Paths[i].To < out.Paths[j].To
	})
	for stage := range blind {
		out.BlindStages = append(out.BlindStages, stage)
	}
	sort.SliceStable(out.BlindStages, func(i, j int) bool {
		return dwell.Rank(out.BlindStages[i]) < dwell.Rank(out.BlindStages[j])
	})
	out.Note = sentence(out)
	return out
}

// judge walks one path, judging each hop's stage.
func judge(path killpath.Path, verdicts map[string]dwell.Coverage) Path {
	out := Path{
		From: path.From, To: path.To, Length: path.Length,
		Confidence: path.Confidence, Steps: make([]Step, 0, len(path.Hops)),
		Accounts: append([]string(nil), path.Accounts...),
	}
	if out.Accounts == nil {
		out.Accounts = []string{}
	}
	worst := Visible
	blind := []string{}
	seenBlind := map[string]bool{}
	for _, hop := range path.Hops {
		// Getting somewhere with a credential is the access stage.  A hop
		// is not collection, not persistence and not impact: those are what
		// the implant does once it arrives.  Mapping a hop anywhere else
		// would credit the fleet with seeing a stage the path never crosses.
		stage := dwell.StageAccess
		row, known := verdicts[stage]
		verdict := Silent
		earliest := ""
		if known {
			verdict = row.Verdict
			earliest = row.Earliest
		}
		// `unknown` sensor coverage is not "fine": a stage the dwell never
		// judged is a stage nobody can claim was watched
		out.Steps = append(out.Steps, Step{
			From: hop.From, Via: hop.Via, To: hop.To,
			Kind: hop.Kind, Digest: hop.Digest, Confidence: hop.Confidence,
			Stage: stage, Verdict: verdict, Earliest: earliest,
		})
		if ladder(verdict) < ladder(worst) {
			worst = verdict
		}
		if !seenBlind[stage] && ladder(verdict) < ladder(Latency) {
			seenBlind[stage] = true
			blind = append(blind, stage)
		}
	}
	out.Verdict = worst
	out.BlindStages = blind
	out.Note = pathNote(out)
	return out
}

// ladder orders the verdicts: blind is worse than late is worse than seen.
func ladder(verdict string) int {
	switch verdict {
	case Silent:
		return 0
	case Latency:
		return 1
	default:
		return 2
	}
}

func pathNote(path Path) string {
	var b strings.Builder
	b.WriteString(path.To)
	if path.Length == 1 {
		b.WriteString(" is one hop away and ")
	} else {
		b.WriteString(" is ")
		b.WriteString(itoa(path.Length))
		b.WriteString(" hops away and ")
	}
	switch path.Verdict {
	case Silent:
		b.WriteString("the way there is dark: ")
	case Latency:
		b.WriteString("the way there shows up only afterwards: ")
	default:
		b.WriteString("the way there would be seen: ")
	}
	for i, step := range path.Steps {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(step.Via)
		b.WriteString("@")
		b.WriteString(step.To)
		b.WriteString(" is ")
		b.WriteString(step.Verdict)
	}
	return b.String()
}

func sentence(out Report) string {
	if len(out.Paths) == 0 {
		return "nothing is reachable: there is no path for the sensors to miss"
	}
	reachable := itoa(len(out.Paths))
	var b strings.Builder
	b.WriteString(reachable)
	if len(out.Paths) == 1 {
		b.WriteString(" host is reachable, and ")
	} else {
		b.WriteString(" hosts are reachable, and ")
	}
	if out.Silent == 0 && out.Late == 0 {
		b.WriteString("every path to them would be seen as it happens")
		return b.String() + "."
	}
	if out.Silent > 0 {
		b.WriteString(itoa(out.Silent))
		if out.Silent == 1 {
			b.WriteString(" of them would be walked without a single sensor firing")
		} else {
			b.WriteString(" of them would be walked without a single sensor firing")
		}
	} else {
		b.WriteString("every one of them would show up only after the fact")
		return b.String() + "."
	}
	if len(out.BlindStages) > 0 {
		b.WriteString(": no host on this fleet collects ")
		b.WriteString(strings.Join(out.BlindStages, ", "))
	}
	b.WriteString(".")
	return b.String()
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	negative := n < 0
	if negative {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if negative {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
