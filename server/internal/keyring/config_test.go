package keyring

// The paths from the configuration to the runtime keyring, and the editing of
// it while the server runs.
//
// The rotation and the overlap had tests.  What did not: the keyring that is
// built out of a configuration (the scopes, the expiries, the per-agent keys),
// the per-agent keys that are bound to an id, the operator that is created
// with a token while the server runs, and the list of operators the console
// reads -- which is every credential of the engagement in one answer.

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
)

// aConfig is the configured keyring the server starts with: a fleet key, two
// per-agent keys, an operator of each role, one with a scope and one with an
// expiry.
func aConfig(expiry time.Time) config.Keyring {
	return config.Keyring{
		AgentPSK: []byte(strings.Repeat("f", 32)),
		AgentKeys: map[string][]byte{
			"agent-two": []byte(strings.Repeat("2", 32)),
			"agent-one": []byte(strings.Repeat("1", 24)),
		},
		Operators: map[string][]byte{
			"alice": []byte(strings.Repeat("a", 32)),
			"bob":   []byte(strings.Repeat("b", 32)),
			"carol": []byte(strings.Repeat("c", 32)),
		},
		Roles:   map[string]string{"alice": "admin", "bob": "operator", "carol": "viewer"},
		Scopes:  map[string][]string{"bob": {"agents.list", "dossier.get"}},
		Expires: map[string]time.Time{"carol": expiry},
	}
}

// TestTheKeyringIsBuiltOutOfTheConfiguration proves that the runtime keyring
// carries every field of the configured one, and carries a copy.
//
// The configuration is a value that the caller may still hold; a keyring that
// shared a slice with it would change under the server's feet the moment
// somebody edited the struct after the load.
func TestTheKeyringIsBuiltOutOfTheConfiguration(t *testing.T) {
	cfg := aConfig(time.Now().Add(time.Hour))
	ring := FromConfig(cfg)

	// The fleet key and the per-agent keys are all there.
	if got := ring.AgentCandidates(); len(got) != 1 || !bytes.Equal(got[0], cfg.AgentPSK) {
		t.Fatalf("the fleet key candidates are %q", got)
	}
	bounds := ring.AgentKeyCandidates()
	if len(bounds) != 2 || bounds[0].ID != "agent-one" || bounds[1].ID != "agent-two" {
		t.Fatalf("the per-agent keys are %v, want the two ids in order", bounds)
	}
	if !bytes.Equal(bounds[0].PSK, cfg.AgentKeys["agent-one"]) {
		t.Fatalf("agent-one's key is %q", bounds[0].PSK)
	}

	// The operators carry their role, their scopes and their expiry.
	for name, role := range map[string]string{"alice": "admin", "bob": "operator", "carol": "viewer"} {
		op, ok := ring.Operator(name)
		if !ok {
			t.Fatalf("%s is not in the keyring", name)
		}
		if op.Role != role {
			t.Fatalf("%s has the role %q, want %q", name, op.Role, role)
		}
	}
	alice, _ := ring.Operator("alice")
	if !bytes.Equal(alice.Token, cfg.Operators["alice"]) {
		t.Fatalf("alice's token is %q", alice.Token)
	}
	bob, _ := ring.Operator("bob")
	if len(bob.Scopes) != 2 || bob.Scopes[0] != "agents.list" || bob.Scopes[1] != "dossier.get" {
		t.Fatalf("bob's scopes are %v", bob.Scopes)
	}
	carol, _ := ring.Operator("carol")
	if !carol.Expires.Equal(cfg.Expires["carol"]) {
		t.Fatalf("carol's expiry is %v, want %v", carol.Expires, cfg.Expires["carol"])
	}
	if alice, _ := ring.Operator("alice"); !alice.Expires.IsZero() {
		t.Fatalf("an operator with no expiry got one: %v", alice.Expires)
	}

	// The keyring is a copy: editing the configuration afterwards changes
	// nothing that is already loaded.
	cfg.AgentPSK[0] = 'X'
	cfg.Operators["alice"][0] = 'X'
	cfg.Scopes["bob"][0] = "changed"
	if got, _ := ring.Operator("alice"); got.Token[0] == 'X' {
		t.Fatal("the token follows the configuration it was built from")
	}
	if got := ring.AgentCandidates()[0]; got[0] == 'X' {
		t.Fatal("the fleet key follows the configuration it was built from")
	}
	if got, _ := ring.Operator("bob"); got.Scopes[0] == "changed" {
		t.Fatal("the scopes follow the configuration they were built from")
	}
}

// TestAnExpiredOperatorIsNotACandidate proves that a token with an expiry is
// not offered to the handshake after that moment.
//
// The handshake walks the candidates; a candidate that is offered and then
// refused is a login that fails in two places.  The keyring filters them, and
// Authenticate refuses them as well, so neither path is a way in.
func TestAnExpiredOperatorIsNotACandidate(t *testing.T) {
	ring := FromConfig(aConfig(time.Now().Add(-time.Hour)))
	for _, candidate := range ring.OperatorCandidates() {
		if candidate.Name == "carol" {
			t.Fatal("an expired operator is still a candidate")
		}
	}
	if _, ok := ring.Authenticate("carol", []byte(strings.Repeat("c", 32))); ok {
		t.Fatal("an expired operator authenticated")
	}
	// The other two are there, in the order of their names: the handshake
	// is reproducible and the audit reads the same way twice.
	names := []string{}
	for _, candidate := range ring.OperatorCandidates() {
		names = append(names, candidate.Name)
	}
	if len(names) != 2 || names[0] != "alice" || names[1] != "bob" {
		t.Fatalf("the candidates are %v", names)
	}
	// An operator whose expiry is in the future is a candidate.
	ring = FromConfig(aConfig(time.Now().Add(time.Hour)))
	found := false
	for _, candidate := range ring.OperatorCandidates() {
		if candidate.Name == "carol" {
			found = true
		}
	}
	if !found {
		t.Fatal("an operator whose token has not expired is not a candidate")
	}
}

// TestAPerAgentKeyCanBeSetAndTakenAway proves the two edits of the per-agent
// keys, and the rules of the key itself.
//
// The point of a per-agent key is that a stolen key impersonates one host: the
// key is bound to an id, and an id with no key is a host that cannot connect.
func TestAPerAgentKeyCanBeSetAndTakenAway(t *testing.T) {
	ring := FromConfig(aConfig(time.Time{}))
	fresh := []byte(strings.Repeat("9", 32))
	if err := ring.SetAgentKey("agent-three", fresh); err != nil {
		t.Fatalf("set the key: %v", err)
	}
	// A key that is shorter than sixteen bytes is not a key.
	if err := ring.SetAgentKey("agent-four", []byte("short")); err == nil {
		t.Fatal("a key of five bytes was accepted")
	}
	if err := ring.SetAgentKey("  ", fresh); err == nil {
		t.Fatal("a key was bound to an empty id")
	}
	// A key that is bound to an id replaces the old one and not the others.
	replacement := []byte(strings.Repeat("8", 32))
	if err := ring.SetAgentKey("agent-one", replacement); err != nil {
		t.Fatalf("replace the key: %v", err)
	}
	keys := ring.AgentKeyCandidates()
	byID := map[string][]byte{}
	for _, key := range keys {
		byID[key.ID] = key.PSK
	}
	if !bytes.Equal(byID["agent-one"], replacement) {
		t.Fatalf("agent-one's key is %q", byID["agent-one"])
	}
	if !bytes.Equal(byID["agent-two"], []byte(strings.Repeat("2", 32))) {
		t.Fatalf("replacing one key changed another: %q", byID["agent-two"])
	}
	// The copy is a copy: the caller's slice may change afterwards.
	fresh[0] = 'X'
	for _, key := range ring.AgentKeyCandidates() {
		if key.ID == "agent-three" && key.PSK[0] == 'X' {
			t.Fatal("the stored key follows the caller's slice")
		}
	}
	// Removing is a removal, and the second removal is a different answer.
	if !ring.RemoveAgentKey("agent-three") {
		t.Fatal("removing a key that is there answered false")
	}
	if ring.RemoveAgentKey("agent-three") {
		t.Fatal("removing a key twice answered true")
	}
	for _, key := range ring.AgentKeyCandidates() {
		if key.ID == "agent-three" {
			t.Fatal("the removed key is still a candidate")
		}
	}
}

// TestAnOperatorIsCreatedWithAToken proves that a new analyst can be given a
// token while the server runs, and that nothing else is invented.
//
// `tokens.rotate` is the one call of the console that adds an operator when it
// names one that does not exist; it does so only when it brings a token,
// because an operator with no token is an entry nobody can use.
func TestAnOperatorIsCreatedWithAToken(t *testing.T) {
	ring := FromConfig(aConfig(time.Time{}))
	token := []byte(strings.Repeat("d", 32))
	if err := ring.SetOperator("dave", "viewer", []string{"agents.list"}, time.Time{}, token); err != nil {
		t.Fatalf("create an operator: %v", err)
	}
	dave, ok := ring.Operator("dave")
	if !ok {
		t.Fatal("the created operator is not in the keyring")
	}
	if dave.Role != "viewer" || len(dave.Scopes) != 1 || !bytes.Equal(dave.Token, token) {
		t.Fatalf("the created operator is %+v", dave)
	}
	// And it authenticates with the token it was given.
	if got, ok := ring.Authenticate("dave", token); !ok || got.Name != "dave" {
		t.Fatal("the created operator cannot authenticate")
	}
	// Creating without a token is a refusal, and it does not leave a
	// half-made operator behind.
	if err := ring.SetOperator("erin", "viewer", nil, time.Time{}, nil); err == nil {
		t.Fatal("an operator with no token was created")
	}
	if _, ok := ring.Operator("erin"); ok {
		t.Fatal("a refused creation left an operator in the keyring")
	}
	// An unknown role and an unknown scope are refused before anything is
	// written, so a typo does not make a user with a role nobody has.
	if err := ring.SetOperator("frank", "king", nil, time.Time{}, token); err == nil {
		t.Fatal("an operator with an unknown role was created")
	}
	if err := ring.SetOperator("frank", "viewer", []string{"agents.teleport"}, time.Time{}, token); err == nil {
		t.Fatal("an operator with an unknown scope was created")
	}
	if _, ok := ring.Operator("frank"); ok {
		t.Fatal("a refused operator was created anyway")
	}
	// The wildcard scope is accepted and names no command of its own.
	if err := ring.SetOperator("gina", "operator", []string{"*"}, time.Time{}, token); err != nil {
		t.Fatalf("an operator with the wildcard scope was refused: %v", err)
	}
}

// TestAnOperatorsScopesAndExpiryAreReplacedWithTheToken proves that the whole
// credential is written in one call.
//
// The scopes and the expiry are part of the token's authority.  An operator
// whose scopes were narrowed but whose old scopes stayed would keep the
// authority the operator meant to take away -- and the console that took it
// away would show the new list while the server still used the old one.
func TestAnOperatorsScopesAndExpiryAreReplacedWithTheToken(t *testing.T) {
	ring := FromConfig(aConfig(time.Time{}))
	expiry := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	token := []byte(strings.Repeat("e", 32))
	if err := ring.SetOperator("bob", "viewer", []string{"audit.tail"}, expiry, token); err != nil {
		t.Fatalf("set the operator: %v", err)
	}
	bob, _ := ring.Operator("bob")
	if bob.Role != "viewer" || len(bob.Scopes) != 1 || bob.Scopes[0] != "audit.tail" {
		t.Fatalf("bob is %+v", bob)
	}
	if !bob.Expires.Equal(expiry) {
		t.Fatalf("bob's expiry is %v, want %v", bob.Expires, expiry)
	}
	// The old token still works for the overlap and the new one works at
	// once: a rotation is not a cut.
	old := []byte(strings.Repeat("b", 32))
	if _, ok := ring.Authenticate("bob", old); !ok {
		t.Fatal("the token from before the change stopped working at once")
	}
	if _, ok := ring.Authenticate("bob", token); !ok {
		t.Fatal("the new token does not work")
	}
	// The previous token is in the candidate list beside the new one, and
	// the candidate list carries the role and not the scopes: the scopes
	// are read from the operator on every call.
	seen := 0
	for _, candidate := range ring.OperatorCandidates() {
		if candidate.Name == "bob" {
			seen++
			if candidate.Role != "viewer" {
				t.Fatalf("the candidate carries the role %q", candidate.Role)
			}
		}
	}
	if seen != 2 {
		t.Fatalf("bob has %d candidates, want the new token and the old one", seen)
	}
}

// TestTheOperatorsAreListedAndACallerMustDropTheTokens proves what the list
// is and what it is not.
//
// `Operators()` is the server's own view: it carries the tokens, because the
// server's checks are about who may do what and not about what an operator is
// allowed to see.  An answer that leaves the server must drop them, and
// `tokens.list` does.  It is pinned here as well, from the side of the
// keyring: the list is sorted, the last use is in it, and it is a copy.
func TestTheOperatorsAreListedAndACallerMustDropTheTokens(t *testing.T) {
	ring := FromConfig(aConfig(time.Now().Add(time.Hour)))
	if _, ok := ring.Authenticate("alice", []byte(strings.Repeat("a", 32))); !ok {
		t.Fatal("alice cannot authenticate")
	}
	list := ring.Operators()
	if len(list) != 3 {
		t.Fatalf("the list holds %d operators", len(list))
	}
	// Sorted by name, so two consoles show the same order.
	if list[0].Name != "alice" || list[1].Name != "bob" || list[2].Name != "carol" {
		t.Fatalf("the list is %s, %s, %s", list[0].Name, list[1].Name, list[2].Name)
	}
	var alice Operator
	for _, op := range list {
		if op.Name == "alice" {
			alice = op
		}
	}
	if alice.LastUsed.IsZero() {
		t.Fatal("the list does not say when alice was last seen")
	}
	// The list is a copy: editing it does not edit the keyring.
	list[0].Role = "admin"
	if op, _ := ring.Operator("bob"); op.Role != "operator" {
		t.Fatal("the list handed out the keyring's own records")
	}
	// The token is in the record, so the caller that answers a console has
	// a token to drop: the test says so out loud, or a future caller will
	// read the list as if it were safe to send.
	if len(alice.Token) == 0 {
		t.Fatal("the server's own view does not carry the token it checks")
	}
}

// TestTheOverlapCanBeShortened proves the one knob of the rotation.
//
// A deployment that wants no overlap -- a token that was stolen, a key that
// was burned -- sets the window to zero and the old credential is gone at
// once.  The window is read at the moment of the rotation, so setting it
// early is the point.
func TestTheOverlapCanBeShortened(t *testing.T) {
	ring := New([]byte(strings.Repeat("f", 32)), "alice", []byte(strings.Repeat("a", 32)), "admin")
	if got := ring.Overlap(); got != DefaultOverlap {
		t.Fatalf("a new keyring has the overlap %v, want %v", got, DefaultOverlap)
	}
	ring.SetOverlap(0)
	if _, err := ring.RotateOperator("alice"); err != nil {
		t.Fatalf("rotate: %v", err)
	}
	if _, ok := ring.Authenticate("alice", []byte(strings.Repeat("a", 32))); ok {
		t.Fatal("a rotation with no overlap kept the old token working")
	}
	// The same for the fleet key.
	if _, err := ring.RotateAgentPSK(); err != nil {
		t.Fatalf("rotate the fleet key: %v", err)
	}
	if got := len(ring.AgentCandidates()); got != 1 {
		t.Fatalf("the keyring offers %d fleet keys after a rotation with no overlap", got)
	}
}

// TestAnOperatorCanBeTouchedAndRemoved proves the two edits that are not a
// rotation.
//
// Touch is for a caller that has already proved the token and wants the
// presence of the team to be right -- an authenticated console that reconnects
// on the same token.  Remove is the opposite of Set: the token is not in the
// keyring, so it is not a token that is temporarily refused; it does not
// exist.
func TestAnOperatorCanBeTouchedAndRemoved(t *testing.T) {
	ring := FromConfig(aConfig(time.Time{}))
	before, _ := ring.Operator("alice")
	time.Sleep(2 * time.Millisecond)
	ring.Touch("alice")
	after, _ := ring.Operator("alice")
	if !after.LastUsed.After(before.LastUsed) {
		t.Fatalf("Touch did not move the last use: %v, then %v", before.LastUsed, after.LastUsed)
	}
	// Touching someone who is not there is not an error and not an entry.
	before = after
	ring.Touch("nobody")
	if _, ok := ring.Operator("nobody"); ok {
		t.Fatal("Touch created an operator")
	}
	if after, _ := ring.Operator("alice"); !after.LastUsed.Equal(before.LastUsed) {
		t.Fatal("touching a stranger moved another operator's last use")
	}

	if !ring.RemoveOperator("bob") {
		t.Fatal("removing an operator that is there answered false")
	}
	if ring.RemoveOperator("bob") {
		t.Fatal("removing an operator twice answered true")
	}
	if _, ok := ring.Operator("bob"); ok {
		t.Fatal("the removed operator is still in the keyring")
	}
	// The removed token does not authenticate, even though it did a moment
	// ago: removal is not a refusal that may pass.
	if _, ok := ring.Authenticate("bob", []byte(strings.Repeat("b", 32))); ok {
		t.Fatal("a removed operator authenticated")
	}
	for _, candidate := range ring.OperatorCandidates() {
		if candidate.Name == "bob" {
			t.Fatal("a removed operator is still a candidate")
		}
	}
}
