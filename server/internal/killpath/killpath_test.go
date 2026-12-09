package killpath_test

import (
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/killpath"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

func cred(agent, account, target, kind string, confidence int) store.Credential {
	return store.Credential{
		AgentID: agent, Account: account, Target: target, Kind: kind,
		Digest: "0123456789abcdef", Confidence: confidence, Source: "lsass",
	}
}

// The plain case: material found on the host I own belongs to an account
// that is used on the host I want.
func TestOneHopFromTheHostIHold(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_sql", "db-01", "password", 90),
	})
	path, ok := g.Shortest("db-01")
	if !ok {
		t.Fatal("no path to a host one credential away")
	}
	if path.Length != 1 || path.From != "web-01" || path.To != "db-01" {
		t.Fatalf("path = %+v", path)
	}
	hop := path.Hops[0]
	if hop.Via != "svc_sql" || hop.Kind != "password" {
		t.Fatalf("hop = %+v", hop)
	}
	if path.Confidence != 90 {
		t.Fatalf("confidence = %d, want 90", path.Confidence)
	}
	if len(path.Accounts) != 1 || path.Accounts[0] != "svc_sql" {
		t.Fatalf("accounts = %v", path.Accounts)
	}
}

// A host that is already owned has no path to walk, and saying "one hop"
// would be a lie about the work left.
func TestAnOwnedHostIsZeroHops(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, nil)
	path, ok := g.Shortest("web-01")
	if !ok {
		t.Fatal("an owned host was reported as unreachable")
	}
	if path.Length != 0 || len(path.Hops) != 0 {
		t.Fatalf("path = %+v", path)
	}
	if path.Confidence != 100 {
		t.Fatalf("confidence = %d, want 100", path.Confidence)
	}
}

// The interesting case: the account is found on the host I own but its
// material that opens the target was found somewhere else.  The chain is
// account-first, and that is the whole point of the graph.
func TestTheChainGoesThroughTheAccount(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		// the account is found here, with no target of its own
		cred("web-01", "svc_backup", "", "hash", 80),
		// the same account opens the file server from somewhere else
		cred("web-02", "svc_backup", "fs-01", "hash", 70),
	})
	path, ok := g.Shortest("fs-01")
	if !ok {
		t.Fatal("the account-first chain was not found")
	}
	if path.Length != 1 || path.Hops[0].Via != "svc_backup" {
		t.Fatalf("path = %+v", path)
	}
	// the step is as believable as its weaker record: 70, not 80
	if path.Confidence != 70 {
		t.Fatalf("confidence = %d, want 70: the chain ignored its weaker record", path.Confidence)
	}
}

// Two hops: a host reached in one, whose own material reaches the next.
func TestTwoHops(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_a", "app-01", "password", 90),
		cred("app-01", "svc_b", "dc-01", "hash", 85),
	})
	path, ok := g.Shortest("dc-01")
	if !ok {
		t.Fatal("no two-hop path")
	}
	if path.Length != 2 {
		t.Fatalf("length = %d, want 2: %+v", path.Length, path.Hops)
	}
	if path.Hops[0].To != "app-01" || path.Hops[1].To != "dc-01" {
		t.Fatalf("hops = %+v", path.Hops)
	}
	// both accounts will need rotating once the path is walked
	if len(path.Accounts) != 2 {
		t.Fatalf("accounts = %v, want both", path.Accounts)
	}
	// the weakest record of both hops is the confidence of the path
	if path.Confidence != 85 {
		t.Fatalf("confidence = %d, want 85", path.Confidence)
	}
}

// Shortest means shortest.  A one-hop path wins even when a two-hop path is
// more believable: the operator asked how few doors, not which is nicest.
func TestTheShortestPathWinsOverTheMostBelievable(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_weak", "dc-01", "password", 20),
		cred("web-01", "svc_a", "app-01", "password", 95),
		cred("app-01", "svc_b", "dc-01", "hash", 95),
	})
	path, ok := g.Shortest("dc-01")
	if !ok {
		t.Fatal("no path")
	}
	if path.Length != 1 || path.Hops[0].Via != "svc_weak" {
		t.Fatalf("path = %+v: the longer path was reported as shorter", path)
	}
}

// A cycle of credentials must terminate.  Two hosts whose material names
// each other is the normal shape of a domain, not a pathological one.
func TestACycleTerminates(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_a", "web-02", "password", 90),
		cred("web-02", "svc_b", "web-01", "password", 90),
	})
	if _, ok := g.Shortest("dc-01"); ok {
		t.Fatal("a host nothing reaches was reported as reachable")
	}
	// and the reachable one is still one hop
	if path, ok := g.Shortest("web-02"); !ok || path.Length != 1 {
		t.Fatalf("path = %+v", path)
	}
}

// Nothing is invented.  The vault has no material, so no host is reachable.
func TestNoCredentialsMeansNoPaths(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, nil)
	if path, ok := g.Shortest("dc-01"); ok {
		t.Fatalf("a path was invented: %+v", path)
	}
	if reach := g.Reach(); len(reach) != 0 {
		t.Fatalf("reach = %v", reach)
	}
}

// A credential with no account opens nothing by name: it cannot be chained,
// and inventing an account for it would put a step in a path nobody can walk.
func TestAnonymousMaterialIsNotAStep(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		{AgentID: "web-01", Account: "", Target: "dc-01", Kind: "password", Confidence: 90},
	})
	if path, ok := g.Shortest("dc-01"); ok {
		t.Fatalf("material with no account made a path: %+v", path)
	}
}

// Hosts are written by implants and by people, and the two do not agree on
// case.  The same machine must not become two nodes.
func TestHostsAreFoldedByCase(t *testing.T) {
	g := killpath.Build([]string{"WEB-01"}, []store.Credential{
		cred("web-01", "svc_a", "DC-01", "password", 90),
	})
	if !g.Owned("web-01") {
		t.Fatal("the owned host was not recognised in another case")
	}
	if path, ok := g.Shortest("dc-01"); !ok || path.Length != 1 {
		t.Fatalf("a case difference broke the path: %+v", path)
	}
}

// The material never appears in a path.  The digest prefix proves reuse;
// the secret staying in the vault is the reason the vault exists.
func TestTheSecretNeverAppears(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		{
			AgentID: "web-01", Account: "svc_a", Target: "dc-01", Kind: "password",
			Digest: "abcdef0123456789", Confidence: 90, Secret: "hunter2-do-not-print",
		},
	})
	path, ok := g.Shortest("dc-01")
	if !ok {
		t.Fatal("no path")
	}
	if path.Hops[0].Digest != "abcdef012345" {
		t.Fatalf("digest = %q, want the twelve-hex prefix", path.Hops[0].Digest)
	}
	// the note is what a report prints, and it must not carry a secret
	if contains(path.Note, "hunter2") {
		t.Fatal("the path note carried the secret")
	}
}

// A path is a plan and not a promise, and every one says so.
func TestThePathSaysItIsAPlan(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_a", "dc-01", "password", 90),
	})
	path, _ := g.Shortest("dc-01")
	if !contains(path.Note, "plan") || !contains(path.Note, "not a promise") {
		t.Fatalf("note = %q: a path was presented as a certainty", path.Note)
	}
	if !contains(path.Note, "dc-01") {
		t.Fatalf("note = %q: the note does not name its goal", path.Note)
	}
}

// Reach ranks by hops and then by confidence, so the near and believable
// come first -- that is the order an operator triages in.
func TestReachIsOrderedByHopsThenConfidence(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, []store.Credential{
		cred("web-01", "svc_a", "near-weak", "password", 40),
		cred("web-01", "svc_b", "near-strong", "password", 95),
		cred("near-strong", "svc_c", "far-01", "hash", 99),
	})
	reach := g.Reach()
	if len(reach) != 3 {
		t.Fatalf("reach = %+v", reach)
	}
	if reach[0].To != "near-strong" {
		t.Fatalf("first = %q, want the believable one-hop host", reach[0].To)
	}
	if reach[1].To != "near-weak" {
		t.Fatalf("second = %q", reach[1].To)
	}
	if reach[2].Length != 2 {
		t.Fatalf("the far host is not last: %+v", reach[2])
	}
}

// The bound is four hops.  A fifth is a campaign, not a pivot, and a search
// that returned *some* long path would be read as the best one.
func TestTheSearchStopsAtFourHops(t *testing.T) {
	g := killpath.Build([]string{"h0"}, []store.Credential{
		cred("h0", "a1", "h1", "password", 90),
		cred("h1", "a2", "h2", "password", 90),
		cred("h2", "a3", "h3", "password", 90),
		cred("h3", "a4", "h4", "password", 90),
		cred("h4", "a5", "h5", "password", 90),
	})
	if path, ok := g.Shortest("h4"); !ok || path.Length != 4 {
		t.Fatalf("a four-hop path should be found: %+v", path)
	}
	if path, ok := g.Shortest("h5"); ok {
		t.Fatalf("a five-hop path was returned: %+v", path)
	}
}

// A host with no name is not a host.  A blank goal must not match the blank
// node a malformed record could create.
func TestABlankGoalIsRefused(t *testing.T) {
	g := killpath.Build([]string{"web-01"}, nil)
	if _, ok := g.Shortest("   "); ok {
		t.Fatal("a blank goal matched something")
	}
}

func contains(haystack, needle string) bool {
	return strings.Contains(haystack, needle)
}
