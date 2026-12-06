package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// aFile writes a file into a temporary directory and returns its path.
func aFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
	return path
}

// anEnvironment sets the variables a test needs and clears them when it ends.
func anEnvironment(t *testing.T, kv map[string]string) {
	t.Helper()
	for name, value := range kv {
		t.Setenv(name, value)
	}
}

const (
	aFleetKey    = "00112233445566778899aabbccddeeff"
	anOperator   = "0123456789abcdef0123456789abcdef"
	anotherToken = "fedcba9876543210fedcba9876543210"
)

// TestTheConfigurationIsTheDefaultWhenThereIsNoFile proves that a server
// started without a file is a server started with the development defaults.
//
// It matters because the flags of the binary all override a field of this
// struct: if Load started from a zero value, every field the operator did not
// set would be empty, and an empty listener is not a listener.
func TestTheConfigurationIsTheDefaultWhenThereIsNoFile(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
	})
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("a configuration from the environment alone was refused: %v", err)
	}
	def := Default()
	if cfg.Server.AgentListen != def.Server.AgentListen {
		t.Fatalf("agent listener is %q, want the default %q", cfg.Server.AgentListen, def.Server.AgentListen)
	}
	if cfg.Server.DataFile != def.Server.DataFile || cfg.Server.AuditFile != def.Server.AuditFile {
		t.Fatalf("the data files are not the defaults: %q, %q", cfg.Server.DataFile, cfg.Server.AuditFile)
	}
	if cfg.Server.MaxQueuedTasks != def.Server.MaxQueuedTasks {
		t.Fatalf("the queue limit is %d, want the default %d", cfg.Server.MaxQueuedTasks, def.Server.MaxQueuedTasks)
	}
	if len(cfg.Keyring.AgentPSK) != 16 {
		t.Fatalf("the fleet key is %d bytes, want the 16 of the hex that was written", len(cfg.Keyring.AgentPSK))
	}
}

// TestTheFileOverridesTheDefaultsAndTheKeysComeFromTheEnvironment proves the
// two halves of a load: the file sets the fields, the environment sets the
// keys, and neither erases the other.
//
// A deployment keeps its listeners in a file and its keys in the environment;
// that is the whole reason the two sources exist.  A load that read the file
// after the keys, or the keys after the file, would lose one of them.
func TestTheFileOverridesTheDefaultsAndTheKeysComeFromTheEnvironment(t *testing.T) {
	path := aFile(t, "server.json", `{
		"agent_listen": "0.0.0.0:9001",
		"operator_listen": "0.0.0.0:9002",
		"data_file": "elsewhere/state.json",
		"beacon": {"sleep": 30, "jitter": 10},
		"limits": {"max_agents": 7, "max_operators": 3},
		"queue": {"max_attempts": 5}
	}`)
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
	})
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("a valid file was refused: %v", err)
	}
	if cfg.Server.AgentListen != "0.0.0.0:9001" || cfg.Server.OperatorListen != "0.0.0.0:9002" {
		t.Fatalf("the listeners are %q and %q", cfg.Server.AgentListen, cfg.Server.OperatorListen)
	}
	if cfg.Server.DataFile != "elsewhere/state.json" {
		t.Fatalf("the data file is %q", cfg.Server.DataFile)
	}
	if cfg.Server.Beacon.Sleep != 30 || cfg.Server.Beacon.Jitter != 10 {
		t.Fatalf("the beacon is %+v", cfg.Server.Beacon)
	}
	if cfg.Server.Limits.MaxAgents != 7 || cfg.Server.Limits.MaxOperators != 3 {
		t.Fatalf("the limits are %+v", cfg.Server.Limits)
	}
	if cfg.Server.Queue.MaxAttempts != 5 {
		t.Fatalf("the queue attempts are %d", cfg.Server.Queue.MaxAttempts)
	}
	// The fields the file did not name keep their defaults.
	if cfg.Server.AuditFile != Default().Server.AuditFile {
		t.Fatalf("an unnamed field lost its default: audit file is %q", cfg.Server.AuditFile)
	}
	// The keys are still the environment's.
	if len(cfg.Keyring.Operators) != 1 || string(cfg.Keyring.Operators["alice"]) != anOperator {
		t.Fatalf("the operator token is %q", cfg.Keyring.Operators["alice"])
	}
}

// TestABrokenFileIsALoadThatFails proves that a file that cannot be read or
// parsed stops the server rather than silently leaving the defaults in place.
//
// A server that came up on the defaults because of a typo in its file is a
// server on the loopback with the development limits, and the operator would
// find that out from one of two places: the log, or the incident.
func TestABrokenFileIsALoadThatFails(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
	})
	if _, err := Load(filepath.Join(t.TempDir(), "absent.json")); err == nil {
		t.Fatal("a file that does not exist must be an error")
	} else if !strings.Contains(err.Error(), "read") {
		t.Fatalf("the error does not say it could not read the file: %v", err)
	}
	path := aFile(t, "server.json", `{"agent_listen": `)
	if _, err := Load(path); err == nil {
		t.Fatal("a file that is not JSON must be an error")
	} else if !strings.Contains(err.Error(), "parse") {
		t.Fatalf("the error does not say it could not parse the file: %v", err)
	}
}

// TestTheFleetKeyComesFromTheFileWhenTheEnvironmentIsEmpty proves the second
// source of the fleet key.
//
// A lab that keeps the key on disk sets only the path; a deployment that
// keeps it in the environment sets only the variable.  The file is the
// fallback and it is read only when the variable is empty -- a variable that
// is set is a variable that wins, or an expired file would override the key
// the operator just rotated.
func TestTheFleetKeyComesFromTheFileWhenTheEnvironmentIsEmpty(t *testing.T) {
	keyFile := aFile(t, "agent.psk", aFleetKey+"\n")
	anEnvironment(t, map[string]string{
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
	})
	// The path is a field of the file, so the honest way to prove it is a
	// load whose file names it.
	path := aFile(t, "server.json", `{"psk_file": "`+keyFile+`"}`)
	loaded, err := Load(path)
	if err != nil {
		t.Fatalf("a key read from a file was refused: %v", err)
	}
	if len(loaded.Keyring.AgentPSK) != 16 {
		t.Fatalf("the key from the file is %d bytes, want 16", len(loaded.Keyring.AgentPSK))
	}
	// The environment wins over the file when both are there.
	anEnvironment(t, map[string]string{"UMBRA_AGENT_PSK": "ffffffffffffffffffffffffffffffff"})
	loaded, err = Load(path)
	if err != nil {
		t.Fatalf("a key in the environment over a file was refused: %v", err)
	}
	if loaded.Keyring.AgentPSK[0] != 0xff {
		t.Fatalf("the file won over the environment: %x", loaded.Keyring.AgentPSK[:4])
	}
}

// TestAnOperatorTokenHasFourShapes proves the four forms an operator entry may
// take, and that the shortest and the longest mean what the comment says.
//
// The forms are the format: name and token; name, role and token; name, role,
// scopes and token; and the same with an expiry in front of the token.  A
// parser that counted the fields wrong would give an operator the wrong role,
// which is the one field of the four that decides what may be done.
func TestAnOperatorTokenHasFourShapes(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK": aFleetKey,
		"UMBRA_OPERATOR_TOKENS": strings.Join([]string{
			"short:" + anOperator,
			"three:viewer:" + anotherToken,
			"scoped:operator:agents.list+dossier.get:" + anOperator,
			"timed:admin:*:4102444800:" + anotherToken,
		}, ","),
	})
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("four well formed entries were refused: %v", err)
	}
	if got := cfg.Keyring.Role("short"); got != DefaultOperatorRole {
		t.Fatalf("a name and a token got the role %q, want %q", got, DefaultOperatorRole)
	}
	if got := cfg.Keyring.Role("three"); got != "viewer" {
		t.Fatalf("the three field form got the role %q", got)
	}
	if got := cfg.Keyring.Role("scoped"); got != "operator" {
		t.Fatalf("the scoped form got the role %q", got)
	}
	scopes := cfg.Keyring.Scopes["scoped"]
	if len(scopes) != 2 || scopes[0] != "agents.list" || scopes[1] != "dossier.get" {
		t.Fatalf("the scopes are %v", scopes)
	}
	if got := cfg.Keyring.Role("timed"); got != "admin" {
		t.Fatalf("the timed form got the role %q", got)
	}
	exp := cfg.Keyring.Expires["timed"]
	if expired := !exp.Equal(time.Unix(4102444800, 0).UTC()); expired {
		t.Fatalf("the expiry is %v", exp)
	}
	// A wildcard scope is accepted and not narrowed to a list of one.
	if got := cfg.Keyring.Scopes["timed"]; len(got) != 1 || got[0] != "*" {
		t.Fatalf("the wildcard scope became %v", got)
	}
}

// TestAnOperatorEntryThatIsWrongIsNamedInTheError proves that every way an
// entry can be wrong is refused, and that the refusal names the entry.
//
// The operator who wrote the entry is the only one who can fix it, and the
// server knows which variable and which text it could not read.  A refusal
// that did not name them would leave the operator searching an environment.
func TestAnOperatorEntryThatIsWrongIsNamedInTheError(t *testing.T) {
	anEnvironment(t, map[string]string{"UMBRA_AGENT_PSK": aFleetKey})
	cases := []struct {
		name  string
		entry string
		want  string
	}{
		{"no token", "alice", "must be name:token"},
		{"empty name", ":" + anOperator, "must be name:token"},
		{"empty token", "alice:admin:", "must be name:token"},
		{"unknown role", "alice:king:" + anOperator, "unknown role"},
		{"unknown scope", "alice:operator:agents.teleport:" + anOperator, "unknown scope"},
		{"expiry that is not a time", "alice:admin:*:tomorrow:" + anOperator, "not a unix time"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("UMBRA_OPERATOR_TOKENS", c.entry)
			_, err := Load("")
			if err == nil {
				t.Fatalf("the entry %q was accepted", c.entry)
			}
			// A one field entry is reported by the length check, which
			// names the shape and not the value; every other refusal
			// quotes the entry.
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("the error %q does not say %q", err, c.want)
			}
			if c.name != "no token" && c.name != "empty name" && c.name != "empty token" &&
				!strings.Contains(err.Error(), "alice") {
				t.Fatalf("the error %q does not name the operator it refused", err)
			}
		})
	}
}

// TestAShortTokenStopsTheServer proves the length rule, which is the only
// rule about the token itself.
//
// The tokens are compared in constant time against a raw string, so their
// length is all the protection there is: a three character token would be
// guessed by a scanner in a second, and the server would look configured.
func TestAShortTokenStopsTheServer(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:short",
	})
	_, err := Load("")
	if err == nil {
		t.Fatal("a token under 16 bytes was accepted")
	}
	if !strings.Contains(err.Error(), "shorter than 16 bytes") {
		t.Fatalf("the error does not say the token is short: %v", err)
	}
}

// TestThereMustBeAnAdmin proves the rule that keeps an engagement manageable.
//
// A deployment of viewers can read everything and queue nothing: the crate
// of commands, the freeze and the key rotation are admin only, so a server
// that started with no admin would refuse every act that needs one -- and the
// operator would find out at the worst moment, which the comment on the rule
// says out loud.
func TestThereMustBeAnAdmin(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "v:viewer:" + anOperator,
	})
	_, err := Load("")
	if err == nil {
		t.Fatal("a configuration with no admin was accepted")
	}
	if !strings.Contains(err.Error(), "at least one operator token must have role admin") {
		t.Fatalf("the error does not say an admin is missing: %v", err)
	}
	// The same token with the role that is admin passes.
	t.Setenv("UMBRA_OPERATOR_TOKENS", "v:admin:"+anOperator)
	if _, err := Load(""); err != nil {
		t.Fatalf("the same token as an admin was refused: %v", err)
	}
}

// TestAnAgentKeyIsBoundToItsAgentID proves the per-agent keys and the rule
// they exist for.
//
// The pairs are "agent-id:key".  A key bound to an id may not claim another
// one, so the map is keyed by the id the operator wrote; a pair without a
// colon is skipped rather than taken as an id, because a fleet key in this
// variable would otherwise be a key with no host.
func TestAnAgentKeyIsBoundToItsAgentID(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
		"UMBRA_AGENT_KEYS": "agent-one:key-one, agent-two:key-two ," +
			"no-colon , :no-id , agent-three: , agent-four:key:with:colons",
	})
	path := aFile(t, "server.json", `{"agent_key_env": ["UMBRA_AGENT_KEYS"]}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("the agent keys were refused: %v", err)
	}
	if len(cfg.Keyring.AgentKeys) != 3 {
		t.Fatalf("the keys are %v, want three", cfg.Keyring.AgentKeys)
	}
	if string(cfg.Keyring.AgentKeys["agent-one"]) != "key-one" {
		t.Fatalf("agent-one's key is %q", cfg.Keyring.AgentKeys["agent-one"])
	}
	if string(cfg.Keyring.AgentKeys["agent-two"]) != "key-two" {
		t.Fatalf("whitespace around a pair was kept: %q", cfg.Keyring.AgentKeys["agent-two"])
	}
	// The key may carry colons of its own: only the first one splits.
	if string(cfg.Keyring.AgentKeys["agent-four"]) != "key:with:colons" {
		t.Fatalf("a key with a colon was truncated: %q", cfg.Keyring.AgentKeys["agent-four"])
	}
	// The fleet key is not a per-agent key.
	if _, ok := cfg.Keyring.AgentKeys[""]; ok {
		t.Fatal("a pair without an id became a key")
	}
}

// TestTheVaultAndArtifactKeysComeFromTheirVariables proves the two keys that
// are read from the environment by name.
//
// A key written in the file is a key in the repository; that is why the two
// fields are called *Env.  A value written in the file itself still counts,
// which is what a lab that has nothing to publish needs.
func TestTheVaultAndArtifactKeysComeFromTheirVariables(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:" + anOperator,
		"MY_VAULT_KEY":          "  the-vault-key  ",
		"MY_ARTIFACT_KEY":       "the-artifact-key",
	})
	path := aFile(t, "server.json", `{"vault_key_env": "MY_VAULT_KEY", "artifact_key_env": "MY_ARTIFACT_KEY"}`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("the keys were refused: %v", err)
	}
	// The value is trimmed: a key pasted from a password manager carries
	// the newline it was copied with.
	if cfg.Server.VaultKey != "the-vault-key" {
		t.Fatalf("the vault key is %q", cfg.Server.VaultKey)
	}
	if cfg.Server.ArtifactKey != "the-artifact-key" {
		t.Fatalf("the artifact key is %q", cfg.Server.ArtifactKey)
	}
	// A key in the file wins over the variable of the same name, because
	// the file is the more explicit of the two.
	path = aFile(t, "server.json", `{"vault_key": "from-the-file", "vault_key_env": "MY_VAULT_KEY"}`)
	cfg, err = Load(path)
	if err != nil {
		t.Fatalf("a key in the file was refused: %v", err)
	}
	if cfg.Server.VaultKey != "from-the-file" {
		t.Fatalf("the variable overwrote the file: %q", cfg.Server.VaultKey)
	}
}

// TestTheKeyringIsRedactedWhenItIsPrinted proves that printing the
// configuration prints no key.
//
// The composite literal of a struct is what fmt prints with %v, so a Keyring
// without a String method leaks every token into every log line that formats
// a configuration.  The method is one line and it is the difference between
// a log and a compromise.
func TestTheKeyringIsRedactedWhenItIsPrinted(t *testing.T) {
	k := Keyring{
		AgentPSK:  []byte(aFleetKey),
		Operators: map[string][]byte{"alice": []byte(anOperator)},
		Roles:     map[string]string{"alice": "admin"},
	}
	printed := k.String()
	if strings.Contains(printed, anOperator) || strings.Contains(printed, aFleetKey) {
		t.Fatalf("the printed keyring carries a key: %s", printed)
	}
	if !strings.Contains(printed, "redacted") {
		t.Fatalf("the printed keyring does not say it is redacted: %s", printed)
	}
}

// TestTwoScopesAreNotTwoOperators proves the separator of a scope list.
//
// The comma already separates one operator's entry from the next in the same
// variable.  A scope list joined by commas is therefore two entries, and the
// second one -- a name that is a scope, a role that is a scope, no token --
// is refused.  The refusal is the point: before the scopes were joined by
// "+", the four field form could not be written at all through the
// environment, because the parser cut the entry at the first comma and gave
// the operator the role's default with the first scope as the token.
func TestTwoScopesAreNotTwoOperators(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice:admin:agents.list,dossier.get:" + anOperator,
	})
	_, err := Load("")
	if err == nil {
		t.Fatal("a scope list joined by commas became an operator's token")
	}
	// The entry is cut at the comma, so the first scope is read as the
	// token and the length rule refuses it.  The message names the
	// operator; it is the length rule that had to fire, because the cut
	// happened before the scopes were looked at.
	if !strings.Contains(err.Error(), "alice") || !strings.Contains(err.Error(), "shorter than 16 bytes") {
		t.Fatalf("the refusal came from somewhere else: %v", err)
	}
	// The same list joined by "+" is one operator with two scopes.
	t.Setenv("UMBRA_OPERATOR_TOKENS", "alice:admin:agents.list+dossier.get:"+anOperator)
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("a scope list joined by '+' was refused: %v", err)
	}
	if got := cfg.Keyring.Scopes["alice"]; len(got) != 2 || got[0] != "agents.list" || got[1] != "dossier.get" {
		t.Fatalf("the scopes are %v", got)
	}
	if string(cfg.Keyring.Operators["alice"]) != anOperator {
		t.Fatalf("the token is %q, so the scopes ate it", cfg.Keyring.Operators["alice"])
	}
}

// TestTheRefusalOfAnEntryKeepsItsFirstTwoShapes proves the wording of the one
// message a deployment is likely to grep.
//
// The four shapes were named in the message when there were two of them, and
// a script -- this repository's own end-to-end suite is one -- looks for the
// first half of that sentence to tell "the entry has the wrong shape" from
// "the token is short".
func TestTheRefusalOfAnEntryKeepsItsFirstTwoShapes(t *testing.T) {
	anEnvironment(t, map[string]string{
		"UMBRA_AGENT_PSK":       aFleetKey,
		"UMBRA_OPERATOR_TOKENS": "alice=not-a-keyring-line",
	})
	_, err := Load("")
	if err == nil {
		t.Fatal("an entry that is not a keyring line was accepted")
	}
	for _, want := range []string{
		"name:token or name:role:token",
		"name:role:scopes:token",
		"name:role:scopes:expiry:token",
		"joined by '+'",
		"alice=not-a-keyring-line",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal does not say %q: %v", want, err)
		}
	}
}
