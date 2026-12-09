package link_test

import (
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// credsPathServer builds a server with two owned hosts and a vault that
// joins them: material on the host this engagement holds whose account is
// used on the host it does not.
func credsPathServer(t *testing.T) *client {
	t.Helper()
	srv, _, _, opAddr := newTestServer(t)

	for _, id := range []string{"web-01", "web-02"} {
		srv.Hub.Store().UpsertAgent(&store.Agent{ID: id, Host: id + ".corp.local", OS: "linux/amd64"})
	}
	// the account is found on the host we hold, with no target of its own
	srv.Hub.Store().AddCredential(&store.Credential{
		AgentID: "web-01", Account: "svc_backup", Kind: "hash",
		Digest: "aaaabbbbccccdddd", Confidence: 80, Source: "lsass",
	})
	// the same account opens the file server, from a host we do not hold
	srv.Hub.Store().AddCredential(&store.Credential{
		AgentID: "web-09", Account: "svc_backup", Target: "fs-01", Kind: "hash",
		Digest: "aaaabbbbccccdddd", Confidence: 70, Source: "lsass",
	})
	// and the direct case: one record, one hop
	srv.Hub.Store().AddCredential(&store.Credential{
		AgentID: "web-02", Account: "svc_sql", Target: "db-01", Kind: "password",
		Digest: "1234567890abcdef", Confidence: 90, Source: "vault",
	})

	return dial(t, opAddr, opToken, crypt.RoleOperator, "op1")
}

// The graph is the vault joined to the fleet.  With a goal, the answer is
// the fewest hops; the chain goes account-first, which is the whole point.
func TestCredsPathToAGoal(t *testing.T) {
	op := credsPathServer(t)
	data := ask(t, op, 1, "creds.path", upk.Map{"goal": "fs-01"})

	if reachable, _ := data["reachable"].(bool); !reachable {
		t.Fatalf("fs-01 was reported unreachable: %v", data["note"])
	}
	path, _ := data["path"].(map[string]any)
	if got := asInt(t, path["length"]); got != 1 {
		t.Fatalf("length = %v, want 1: %v", path["length"], path["hops"])
	}
	if got, _ := path["to"].(string); got != "fs-01" {
		t.Fatalf("to = %q", got)
	}
	// the step is as believable as its weaker record: 70, not 80
	if got := asInt(t, path["confidence"]); got != 70 {
		t.Fatalf("confidence = %v, want 70: the chain ignored its weaker record", path["confidence"])
	}
	hops, _ := path["hops"].([]any)
	if len(hops) != 1 {
		t.Fatalf("hops = %v", hops)
	}
	hop, _ := hops[0].(map[string]any)
	if got, _ := hop["via"].(string); got != "svc_backup" {
		t.Fatalf("via = %q, want svc_backup", got)
	}
	// the digest is a prefix; the material is never on the wire
	if got, _ := hop["digest"].(string); got != "aaaabbbbcccc" {
		t.Fatalf("digest = %q, want the twelve-hex prefix", got)
	}
	accounts, _ := path["accounts"].([]any)
	if len(accounts) != 1 {
		t.Fatalf("accounts = %v, want the account to rotate", accounts)
	}
	note, _ := path["note"].(string)
	if !contains(note, "plan") {
		t.Fatalf("the path did not say it is a plan: %q", note)
	}
}

// Without a goal the answer is everything the engagement could reach,
// nearest and most believable first.
func TestCredsPathReach(t *testing.T) {
	op := credsPathServer(t)
	data := ask(t, op, 2, "creds.path", upk.Map{})

	if got := asInt(t, data["count"]); got != 2 {
		t.Fatalf("count = %v, want fs-01 and db-01: %v", data["count"], data["paths"])
	}
	rows, _ := data["paths"].([]any)
	first, _ := rows[0].(map[string]any)
	// db-01 is 90% believable, fs-01 70%; both are one hop, so the
	// believable one comes first
	if got, _ := first["to"].(string); got != "db-01" {
		t.Fatalf("first = %q, want the most believable one-hop host", got)
	}
	note, _ := data["note"].(string)
	if !contains(note, "plans and not promises") {
		t.Fatalf("the summary did not say it is a plan: %q", note)
	}
}

// An owned host is zero hops, and a host nothing reaches is refused with a
// reason rather than an empty path.
func TestCredsPathOwnedAndUnreachable(t *testing.T) {
	op := credsPathServer(t)

	own := ask(t, op, 3, "creds.path", upk.Map{"goal": "web-01"})
	if reachable, _ := own["reachable"].(bool); !reachable {
		t.Fatal("an owned host was reported unreachable")
	}
	path, _ := own["path"].(map[string]any)
	if got := asInt(t, path["length"]); got != 0 {
		t.Fatalf("an owned host is %v hops, want 0", path["length"])
	}

	op.send(t, wire.MsgOpRequest, upk.Map{
		"rid": uint64(4), "cmd": "creds.path", "args": upk.Map{"goal": "dc-01"},
	})
	resp := op.recvResponse(t, 4)
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("an unreachable goal was an error instead of an answer: %v", resp["err"])
	}
	data, _ := resp["data"].(map[string]any)
	if reachable, _ := data["reachable"].(bool); reachable {
		t.Fatal("dc-01 was reported reachable with no material naming it")
	}
	if note, _ := data["note"].(string); note == "" {
		t.Fatal("an unreachable goal carried no reason")
	}
}

// The viewer may read the graph and nobody may write to it: the paths come
// from the vault, and the vault is fed by tasks.
func TestCredsPathIsAViewerRead(t *testing.T) {
	_, _, _, opAddr := newTestServer(t)
	viewer := dial(t, opAddr, viewerToken, crypt.RoleOperator, "viewer1")
	viewer.send(t, wire.MsgOpRequest, upk.Map{
		"rid": uint64(1), "cmd": "creds.path", "args": upk.Map{},
	})
	resp := viewer.recvResponse(t, 1)
	if ok, _ := resp["ok"].(bool); !ok {
		t.Fatalf("a viewer cannot read the paths: %v", resp["err"])
	}
}
