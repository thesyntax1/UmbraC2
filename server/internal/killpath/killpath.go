// Package killpath answers the question an operator asks after a host is
// owned: which keys open the next door, and how few hops until the one that
// matters.
//
// The server already knows two things separately.  The vault knows which
// account holds which material on which host; the fleet knows which hosts
// the engagement has reached.  Neither answers the question by itself.  A
// password on the host you already own is a curiosity.  The same password
// on a domain controller is the engagement.
//
// So this package joins them into one graph -- accounts on one side, hosts on
// the other, a credential as an edge -- and asks the shortest question: from
// what I hold now, what is the fewest hops to a host I was asked about?
//
// Two rules keep the answer honest.
//
// The path is a plan, not a fact.  It says the material exists and the account
// is named; whether the authentication would *succeed* -- whether the account
// is still enabled, whether the password was rotated, whether the host is
// patched against the technique -- is something no server can know from a
// vault.  Every path carries the words "would" and the confidence, because a
// shortest path that is presented as a certainty is how people walk into
// honeypots.
//
// And the material never appears.  A path names the account, the host, the
// kind and the digest prefix -- never the secret.  The whole reason to hold
// it is that it can be tried; printing it in a report is the second leak.
package killpath

import (
	"sort"
	"strings"

	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// MaxHops bounds the search.  An intrusion that needs more than four
// pivots is not a path, it is a campaign, and the graph is not the tool
// for that -- a depth-guarded search that returns *some* long path would
// be read as the best one.
const MaxHops = 4

// MaxHosts bounds the graph so a pathological vault cannot make one
// query walk forever.
const MaxHosts = 4096

// Edge is one credential that crosses from a host to an account, or from
// an account to a host.
//
// The direction is the useful one: a credential *on* a host makes the
// host's material reachable, and material of *an account* opens the hosts
// where that account is used.  Both are the same record read two ways.
type Edge struct {
	// OnHost is where the material was found, when it was found on a host.
	OnHost string `json:"on_host,omitempty"`
	// Account is who the material belongs to.
	Account string `json:"account"`
	// Target is the host the account can open, when the record names one.
	Target string `json:"target,omitempty"`
	// Kind is password, hash, ticket, token or key.
	Kind string `json:"kind"`
	// Digest is the first hexits of the digest: the proof of reuse without
	// the material itself.
	Digest string `json:"digest"`
	// Confidence is the implant's own belief in the record, 0 to 100.
	Confidence int `json:"confidence"`
	// Source says how it was found ("lsass", "vault", "dpapi").
	Source string `json:"source,omitempty"`
}

// Hop is one step of a path: the account used, the host it opens, and the
// credential that carries the step.
type Hop struct {
	// From is the host the step starts on.
	From string `json:"from"`
	// Via is the account whose material is used.
	Via string `json:"via"`
	// To is the host the step reaches.
	To string `json:"to"`
	// Kind and Digest name the material, never show it.
	Kind   string `json:"kind"`
	Digest string `json:"digest"`
	// Confidence is the *lowest* confidence on the hop: a chain is as
	// believable as its weakest record.
	Confidence int `json:"confidence"`
	// Source says how the material was found, when the record says.
	Source string `json:"source,omitempty"`
}

// Path is a sequence of hops from an owned host to a goal.
type Path struct {
	// From and To bound it.
	From string `json:"from"`
	To   string `json:"to"`
	// Hops is every step, in order.  Empty when From *is* To.
	Hops []Hop `json:"hops"`
	// Length is the number of hops.
	Length int `json:"length"`
	// Confidence is the lowest confidence of any hop.
	Confidence int `json:"confidence"`
	// Accounts is every account used along the way, in order and without
	// repeats -- the list of everything that will need rotating once the
	// path is walked.
	Accounts []string `json:"accounts"`
	// Note is the sentence a person reads before the table.
	Note string `json:"note"`
}

// Graph is the joined view: which hosts are owned, and which credentials
// cross between hosts and accounts.
type Graph struct {
	owned map[string]bool
	// byAccount maps an account to the hosts its material opens.
	byAccount map[string][]Edge
	// byHost maps a host to the material found on it.
	byHost map[string][]Edge
	// hosts is every host the graph knows, owned or not.
	hosts map[string]bool
}

// Build joins the owned hosts and the vault into one graph.
//
// `owned` are the hosts the engagement has reached -- the starts.  `creds` is
// whatever the vault returned; the caller decides how much to read.
func Build(owned []string, creds []store.Credential) *Graph {
	g := &Graph{
		owned:     make(map[string]bool, len(owned)),
		byAccount: make(map[string][]Edge),
		byHost:    make(map[string][]Edge),
		hosts:     make(map[string]bool),
	}
	for _, host := range owned {
		host = normalize(host)
		if host == "" {
			continue
		}
		g.owned[host] = true
		g.hosts[host] = true
		if len(g.hosts) >= MaxHosts {
			return g
		}
	}
	for _, cred := range creds {
		account := normalize(cred.Account)
		if account == "" {
			// an anonymous credential opens nothing by name: it cannot be
			// chained, and inventing an account for it would put a step in
			// a path nobody can take
			continue
		}
		edge := Edge{
			OnHost:     normalize(cred.AgentID),
			Account:    account,
			Target:     normalize(cred.Target),
			Kind:       strings.TrimSpace(cred.Kind),
			Digest:     digestPrefix(cred.Digest),
			Confidence: clamp(cred.Confidence),
			Source:     strings.TrimSpace(cred.Source),
		}
		g.byAccount[account] = append(g.byAccount[account], edge)
		if edge.OnHost != "" {
			g.byHost[edge.OnHost] = append(g.byHost[edge.OnHost], edge)
			g.hosts[edge.OnHost] = true
		}
		if edge.Target != "" {
			g.hosts[edge.Target] = true
		}
	}
	return g
}

// Owned reports whether the engagement has reached a host.
func (g *Graph) Owned(host string) bool { return g.owned[normalize(host)] }

// Hosts lists every host the graph knows, sorted.
func (g *Graph) Hosts() []string {
	out := make([]string, 0, len(g.hosts))
	for host := range g.hosts {
		out = append(out, host)
	}
	sort.Strings(out)
	return out
}

// step is one move: from a host to a host, through an account.
type step struct {
	hop Hop
}

// Successors is every host reachable in one hop from `host`.
//
// The material on a host names the account it belongs to; the account's
// material on another host opens that host.  So a host is reachable when
// some account found on it also has material pointing at the host in
// question -- or when the record on it names the target directly, which is
// what a pivoted credential looks like.
func (g *Graph) Successors(host string) []step {
	seen := map[string]bool{}
	out := []step{}
	for _, edge := range g.byHost[host] {
		// the direct case: the record says "this account opens that host"
		if edge.Target != "" && edge.Target != host && !seen[edge.Target] {
			seen[edge.Target] = true
			out = append(out, step{hop: Hop{
				From: host, Via: edge.Account, To: edge.Target,
				Kind: edge.Kind, Digest: edge.Digest,
				Confidence: edge.Confidence, Source: edge.Source,
			}})
		}
		// the chained case: the same account holds material that names
		// another host
		for _, other := range g.byAccount[edge.Account] {
			target := other.Target
			if target == "" || target == host || seen[target] {
				continue
			}
			seen[target] = true
			// the step is as believable as the weaker of the two records:
			// the one that found the account here, and the one that says it
			// opens there
			conf := edge.Confidence
			if other.Confidence < conf {
				conf = other.Confidence
			}
			out = append(out, step{hop: Hop{
				From: host, Via: edge.Account, To: target,
				Kind: other.Kind, Digest: other.Digest,
				Confidence: conf, Source: other.Source,
			}})
		}
	}
	// a stable order, so two runs of the same graph print the same path and
	// a reader can diff two reports
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].hop.To != out[j].hop.To {
			return out[i].hop.To < out[j].hop.To
		}
		return out[i].hop.Via < out[j].hop.Via
	})
	return out
}

// Shortest finds the fewest hops from any owned host to `goal`.
//
// The search is breadth-first over at most MaxHops, and the answer is the
// first path found at the shallowest depth.  Ties are broken by confidence
// and then by the order of the accounts, so the path printed is the most
// believable of the shortest ones rather than whichever the map happened to
// yield first.
func (g *Graph) Shortest(goal string) (Path, bool) {
	goal = normalize(goal)
	if goal == "" {
		return Path{}, false
	}
	if g.owned[goal] {
		// already there: the path is empty, and pretending it has a hop
		// would be a lie about the work left
		return Path{
			From: goal, To: goal, Hops: []Hop{}, Length: 0, Confidence: 100,
			Accounts: []string{},
			Note:     goal + " is already owned: there is no path to walk",
		}, true
	}

	starts := make([]string, 0, len(g.owned))
	for host := range g.owned {
		starts = append(starts, host)
	}
	sort.Strings(starts)

	type node struct {
		host  string
		hops  []Hop
		conf  int
		accts []string
	}
	// visited is per host at the shallowest depth it was seen.  A breadth
	// first search that does not prune by depth turns a graph with cycles --
	// and credentials form cycles -- into an infinite one.
	visited := make(map[string]int, len(g.hosts))
	queue := make([]node, 0, len(starts))
	for _, host := range starts {
		visited[host] = 0
		queue = append(queue, node{host: host, conf: 100})
	}

	best, found := node{}, false
	for depth := 0; depth < MaxHops && len(queue) > 0; depth++ {
		next := make([]node, 0)
		for _, current := range queue {
			for _, step := range g.Successors(current.host) {
				if seen, ok := visited[step.hop.To]; ok && seen <= depth+1 {
					continue
				}
				visited[step.hop.To] = depth + 1
				hops := append(append([]Hop(nil), current.hops...), step.hop)
				conf := current.conf
				if step.hop.Confidence < conf {
					conf = step.hop.Confidence
				}
				accts := append(append([]string(nil), current.accts...), step.hop.Via)
				child := node{host: step.hop.To, hops: hops, conf: conf, accts: accts}
				if step.hop.To == goal {
					if !found || better(child.conf, best.conf) {
						best, found = child, true
					}
					continue
				}
				next = append(next, child)
			}
		}
		if found {
			// every path at this depth is as short as every other; the one
			// kept is the most believable
			break
		}
		queue = next
	}
	if !found {
		return Path{}, false
	}
	return Path{
		From:       best.hops[0].From,
		To:         goal,
		Hops:       best.hops,
		Length:     len(best.hops),
		Confidence: best.conf,
		Accounts:   uniqueStrings(best.accts),
		Note:       sentence(best.hops, best.conf, goal),
	}, true
}

// better breaks a tie between two equally short paths.
func better(conf, than int) bool { return conf > than }

// Reach lists every host reachable within MaxHops, with its shortest path.
//
// This is the "what could this engagement become" question, and it is a
// different question from "how do I get to the domain controller": the list
// is sorted by hops and then by confidence, so the near and believable ones
// come first.
func (g *Graph) Reach() []Path {
	targets := g.Hosts()
	out := make([]Path, 0, len(targets))
	for _, host := range targets {
		if g.owned[host] {
			continue
		}
		if path, ok := g.Shortest(host); ok {
			out = append(out, path)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Length != out[j].Length {
			return out[i].Length < out[j].Length
		}
		if out[i].Confidence != out[j].Confidence {
			return out[i].Confidence > out[j].Confidence
		}
		return out[i].To < out[j].To
	})
	return out
}

// sentence is the one line a person reads before the hops.
func sentence(hops []Hop, confidence int, goal string) string {
	if len(hops) == 0 {
		return goal + " is already owned"
	}
	var b strings.Builder
	b.WriteString(goal)
	b.WriteString(" is ")
	if len(hops) == 1 {
		b.WriteString("one hop away: ")
	} else {
		b.WriteString(itoa(len(hops)))
		b.WriteString(" hops away: ")
	}
	for i, hop := range hops {
		if i > 0 {
			b.WriteString(" -> ")
		}
		b.WriteString(hop.Via)
		b.WriteString("@")
		b.WriteString(hop.To)
	}
	b.WriteString("; the weakest record on the way is ")
	b.WriteString(itoa(confidence))
	b.WriteString("% sure.  This is a plan and not a promise: the material exists, the account is named, and whether the authentication succeeds is a question only the host can answer.")
	return b.String()
}

// NoPath is the sentence for a goal the engagement cannot reach.
//
// The reason matters as much as the answer.  "No path" with an empty vault
// means the operator has collected nothing; with a full vault it means the
// material does not join up, which is a different finding about a different
// thing.  A report that said only "unreachable" would hide which of the two
// it is.
func NoPath(goal string, hosts, creds int) string {
	switch {
	case hosts == 0:
		return "no host is owned yet: there is nowhere for a path to start"
	case creds == 0:
		return "no material is in the vault: " + goal + " is not reachable because nothing was collected, not because nothing exists"
	default:
		return goal + " is not reachable from the hosts this engagement holds in at most four hops: the material does not join up"
	}
}

// Summary is the one sentence the whole reach is summarised by.
func Summary(paths []Path, hosts, creds int) string {
	if len(paths) == 0 {
		return NoPath("the fleet", hosts, creds)
	}
	nearest := paths[0]
	accounts := map[string]bool{}
	for _, path := range paths {
		for _, account := range path.Accounts {
			accounts[account] = true
		}
	}
	var b strings.Builder
	b.WriteString(itoa(len(paths)))
	if len(paths) == 1 {
		b.WriteString(" host is reachable")
	} else {
		b.WriteString(" hosts are reachable")
	}
	b.WriteString(" from the ")
	b.WriteString(itoa(hosts))
	if hosts == 1 {
		b.WriteString(" host this engagement holds")
	} else {
		b.WriteString(" hosts this engagement holds")
	}
	b.WriteString(": the nearest is ")
	b.WriteString(nearest.To)
	b.WriteString(" in ")
	b.WriteString(itoa(nearest.Length))
	if nearest.Length == 1 {
		b.WriteString(" hop, ")
	} else {
		b.WriteString(" hops, ")
	}
	b.WriteString("and walking every path would spend ")
	b.WriteString(itoa(len(accounts)))
	if len(accounts) == 1 {
		b.WriteString(" account that then needs rotating")
	} else {
		b.WriteString(" accounts that then need rotating")
	}
	b.WriteString(".  These are plans and not promises.")
	return b.String()
}

// normalize makes two spellings of one host comparable.
//
// Hosts arrive from an implant and from an operator, and the two write
// "WEB-01", "web-01" and "web-01.corp.local" for the same machine.  Folding
// case and dropping a trailing dot is the part that is safe to do without a
// directory; a suffix strip would join two different hosts that share a
// short name, which is worse than a missed join.
func normalize(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// digestPrefix is the proof of reuse without the material.
func digestPrefix(digest string) string {
	digest = strings.TrimSpace(digest)
	if len(digest) > 12 {
		return digest[:12]
	}
	return digest
}

func clamp(value int) int {
	if value < 0 {
		return 0
	}
	if value > 100 {
		return 100
	}
	return value
}

func uniqueStrings(values []string) []string {
	seen := make(map[string]bool, len(values))
	out := make([]string, 0, len(values))
	for _, value := range values {
		if value == "" || seen[value] {
			continue
		}
		seen[value] = true
		out = append(out, value)
	}
	return out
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
