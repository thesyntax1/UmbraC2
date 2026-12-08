package main

// The command that starts the server had no test.
//
// Most of it is wiring: it opens the store, builds the keyring, starts the
// listeners.  The parts that can be wrong without a network are the parts that
// decide *which* file and *which* operator -- and both of them were wrong in a
// way that only shows up in a deployment with more than one operator.

import (
	"bytes"
	"context"
	"log/slog"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/rbac"
)

// TestTheFilesSitBesideTheStateFile.  Every ledger of the server is a file next
// to the state file, so one data directory holds one engagement.
func TestTheFilesSitBesideTheStateFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "engagement")
	state := filepath.Join(dir, "state.json")
	cases := map[string]func(string) string{
		"aliases.json":  aliasPath,
		"artifacts":     artifactDir,
		"hunt.json":     huntPath,
		"cases.json":    casePath,
		"approval.json": approvalPath,
		"baseline.json": baselinePath,
		"notes.json":    notePath,
		"hooks.json":    hookPath,
		"silences.json": silencePath,
		"tagrules.json": tagrulePath,
		"otp.json":      otpPath,
		"onboard.json":  onboardPath,
		"canary.json":   canaryPath,
	}
	for want, fn := range cases {
		got := fn(state)
		if got != filepath.Join(dir, want) {
			t.Errorf("%s is at %q, not beside the state file", want, got)
		}
		if fn("") != filepath.Join("data", want) {
			t.Errorf("%s with no state file is at %q", want, fn(""))
		}
	}
}

// TestTheFilesAreDistinct: two ledgers that land on one path are one ledger,
// and the second one to open it wins.  This is the failure that shows up as
// "the baseline was replaced by the notes".
func TestTheFilesAreDistinct(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state.json")
	fns := []func(string) string{aliasPath, artifactDir, huntPath, casePath,
		approvalPath, baselinePath, notePath, hookPath, silencePath,
		tagrulePath, otpPath, onboardPath, canaryPath}
	seen := map[string]string{}
	names := []string{"aliases.json", "artifacts", "hunt.json", "cases.json",
		"approval.json", "baseline.json", "notes.json", "hooks.json",
		"silences.json", "tagrules.json", "otp.json", "onboard.json", "canary.json"}
	for i, fn := range fns {
		path := fn(state)
		if other, ok := seen[path]; ok {
			t.Errorf("%s and %s are the same file: %q", names[i], other, path)
		}
		seen[path] = names[i]
	}
}

// TestAnEmptyDataFileIsNotTheWorkingDirectory.  filepath.Dir("") is ".", so a
// server started with no -data would put thirteen ledgers in the directory it
// was started from -- and `git status` would show them.  The default is the
// data directory of the repository, and it is the same for every ledger.
func TestAnEmptyDataFileIsNotTheWorkingDirectory(t *testing.T) {
	for _, fn := range []func(string) string{aliasPath, huntPath, casePath,
		approvalPath, baselinePath, notePath, hookPath, silencePath,
		tagrulePath, otpPath, onboardPath, canaryPath} {
		if got := fn(""); filepath.Dir(got) != "data" {
			t.Errorf("a ledger with no state file is at %q, not under data/", got)
		}
	}
}

// TestTheDashboardUsesOneOperator.
//
// The dashboard has one token and one role, and the server reads them from two
// functions.  The token was taken from the operator whose name sorts first and
// the role from whichever operator the map handed over first -- so a deployment
// with an `alice` who is a viewer and a `bob` who is an admin gave the
// dashboard alice's token with bob's role, and the dashboard could do what
// alice cannot.
func TestTheDashboardUsesOneOperator(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{
			"alice": []byte("token-of-alice"),
			"bob":   []byte("token-of-bob"),
			"carol": []byte("token-of-carol"),
		},
		Roles: map[string]string{
			"alice": rbac.Viewer,
			"bob":   rbac.Admin,
			"carol": rbac.Operator,
		},
	}}
	// The token is alice's: her name sorts first.
	if got := firstOperatorToken(cfg); got != "token-of-alice" {
		t.Fatalf("the dashboard token: %q", got)
	}
	// The role has to be alice's too.  Run it many times: a map walk gives
	// a different answer often enough for this to fail without the fix, and
	// a single run can pass by luck.
	for i := 0; i < 200; i++ {
		if got := dashboardRole(cfg); got != rbac.Viewer {
			t.Fatalf("the dashboard runs alice's token with %q on run %d, want %q",
				got, i, rbac.Viewer)
		}
	}
}

// TestTheDashboardSkipsAnOperatorWithNoToken: the first name may hold an empty
// token -- a placeholder, or a revoked key left in the file -- and the
// dashboard must not take it.
func TestTheDashboardSkipsAnOperatorWithNoToken(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{
			"alice": {},
			"bob":   []byte("token-of-bob"),
		},
		Roles: map[string]string{"alice": rbac.Viewer, "bob": rbac.Admin},
	}}
	if got := firstOperatorToken(cfg); got != "token-of-bob" {
		t.Fatalf("the token of an operator with none was taken: %q", got)
	}
	for i := 0; i < 200; i++ {
		if got := dashboardRole(cfg); got != rbac.Admin {
			t.Fatalf("the role of the operator with no token was used: %q on run %d", got, i)
		}
	}
}

// TestNoOperatorTokenMeansNoDashboard, and the role of a server with no
// operator is the narrowest one rather than an empty string.
func TestNoOperatorTokenMeansNoDashboard(t *testing.T) {
	empty := &config.Config{}
	if got := firstOperatorToken(empty); got != "" {
		t.Fatalf("a server with no operator has a token: %q", got)
	}
	if got := dashboardRole(empty); got != rbac.Viewer {
		t.Fatalf("a server with no operator runs as %q", got)
	}
}

// TestEveryOperatorTokenIsATunnelCredential: the layer-3 tunnel accepts the
// tokens of the operators, and a token that is empty is not a credential -- the
// tunnel would accept an empty password.
func TestEveryOperatorTokenIsATunnelCredential(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{
			"alice": []byte("token-of-alice"),
			"bob":   {},
			"carol": []byte("token-of-carol"),
		},
	}}
	keys := operatorKeys(cfg)
	if len(keys) != 2 {
		t.Fatalf("the tunnel credentials: %d, want 2 (the empty token is not one)", len(keys))
	}
	got := make([]string, 0, len(keys))
	for _, k := range keys {
		if len(k) == 0 {
			t.Fatal("an empty token was handed to the tunnel")
		}
		got = append(got, string(k))
	}
	sort.Strings(got)
	if got[0] != "token-of-alice" || got[1] != "token-of-carol" {
		t.Fatalf("the credentials: %v", got)
	}
}

// TestTheOverridesAreTheFlags, and an override that is not given does not erase
// what the file said.  A flag parsed to its zero value is not an instruction.
func TestTheOverridesAreTheFlags(t *testing.T) {
	cfg := &config.Config{Server: config.Server{
		AgentListen:    "0.0.0.0:4000",
		OperatorListen: "0.0.0.0:4001",
		HTTPListen:     "127.0.0.1:8080",
		DataFile:       "data/state.json",
		LogLevel:       "info",
	}}
	applyOverrides(cfg, "", "", "", "", "")
	if cfg.Server.AgentListen != "0.0.0.0:4000" || cfg.Server.DataFile != "data/state.json" {
		t.Fatalf("an empty override erased the configuration: %+v", cfg.Server)
	}
	applyOverrides(cfg, "1.2.3.4:5000", "1.2.3.4:5001", "1.2.3.4:8081", "/tmp/s.json", "debug")
	if cfg.Server.AgentListen != "1.2.3.4:5000" {
		t.Errorf("the agent address: %q", cfg.Server.AgentListen)
	}
	if cfg.Server.OperatorListen != "1.2.3.4:5001" {
		t.Errorf("the operator address: %q", cfg.Server.OperatorListen)
	}
	if cfg.Server.HTTPListen != "1.2.3.4:8081" {
		t.Errorf("the http address: %q", cfg.Server.HTTPListen)
	}
	if cfg.Server.DataFile != "/tmp/s.json" {
		t.Errorf("the data file: %q", cfg.Server.DataFile)
	}
	if cfg.Server.LogLevel != "debug" {
		t.Errorf("the log level: %q", cfg.Server.LogLevel)
	}
}

// TestAnUnknownLogLevelIsInfo.  A typo in a unit file must not silence the
// server or make it fail to start: the log is where the operator learns that
// the server is fine.
func TestAnUnknownLogLevelIsInfo(t *testing.T) {
	for _, level := range []string{"", "nonsense", "INFO", "warning"} {
		logger := newLogger(level)
		if logger == nil {
			t.Fatalf("no logger for %q", level)
		}
	}
}

// TestThePivotDenyRulesAreRead: the rules of the tunnel's egress are a list of
// `host` or `host:port` strings from the configuration.  A rule that was dropped
// is an egress the tunnel allows while the configuration says it does not.
func TestThePivotDenyRulesAreRead(t *testing.T) {
	rules := pivotDenyRules([]string{"10.0.0.0/8", " 192.168.0.0/16 ", "", "   ",
		"db.internal:5432", "not a host:port:at:all"})
	byHost := map[string]int{}
	for _, r := range rules {
		byHost[r.Host] = r.Port
	}
	// The empty entries are not rules.
	if len(rules) != 4 {
		t.Fatalf("the rules: %d, want 4 (the blank entries are not rules): %+v", len(rules), rules)
	}
	// A bare host is every port; a host with a port carries it.
	if port, ok := byHost["192.168.0.0/16"]; !ok || port != 0 {
		t.Errorf("a bare rule: %v", rules)
	}
	if port, ok := byHost["db.internal"]; !ok || port != 5432 {
		t.Errorf("the port of a rule was lost: %+v", rules)
	}
	// A string that is not a host:port is kept whole as a host, which is
	// what the operator typed and what the matcher will compare against.
	if _, ok := byHost["not a host:port:at:all"]; ok {
		return
	}
	joined := ""
	for _, r := range rules {
		joined += r.Host + ";"
	}
	if !strings.Contains(joined, "not a host") {
		t.Errorf("a malformed rule disappeared: %+v", rules)
	}
}

// TestTheLoggerOfALevel, and a level nobody knows is info rather than silence:
// a typo in a unit file must not stop the server from saying that it is fine.
func TestTheLoggerOfALevel(t *testing.T) {
	for _, level := range []string{"", "nonsense", "INFO", "warning", "debug", "warn", "error"} {
		if logger := newLogger(level); logger == nil {
			t.Fatalf("no logger for %q", level)
		}
	}
	// The handler is asked for the level it was given: the debug logger has
	// debug enabled, the info logger does not.
	if !newLogger("debug").Enabled(context.Background(), slog.LevelDebug) {
		t.Error("a debug logger does not log debug lines")
	}
	if newLogger("info").Enabled(context.Background(), slog.LevelDebug) {
		t.Error("an info logger logs debug lines")
	}
	if newLogger("nonsense").Enabled(context.Background(), slog.LevelDebug) {
		t.Error("a level nobody knows became debug")
	}
}

// TestTheFingerprintsAreNotTheTokens.  The startup log names the operators and
// the prefix of the digest of their token; a log line with the token in it is a
// token in every log collector of the engagement.
func TestTheFingerprintsAreNotTheTokens(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{"alice": []byte("token-of-alice")},
	}, Server: config.Server{DataFile: filepath.Join(t.TempDir(), "state.json")}}
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	logFingerprints(logger, cfg)
	out := buf.String()
	if strings.Contains(out, "token-of-alice") {
		t.Fatalf("the startup log holds a token:\n%s", out)
	}
	if !strings.Contains(out, "alice") || !strings.Contains(out, "sha256_prefix") {
		t.Fatalf("the startup log does not name the operator and the digest:\n%s", out)
	}
}

var _ = time.Now

// TestEveryOperatorTokenOpensTheDashboard: a person signs in with their own
// token and gets their own role.
//
// The dashboard used to accept one token -- the first operator's, in keyring
// order -- so an operator who typed a valid token of their own was told 401
// by a server that had just accepted it over the console.  This is the test
// that says every token works, and that the role travels with it.
func TestEveryOperatorTokenOpensTheDashboard(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{
			"alice": []byte("token-of-alice"),
			"bob":   []byte("token-of-bob"),
			"carol": []byte("token-of-carol"),
		},
		Roles: map[string]string{
			"alice": rbac.Admin, "bob": rbac.Operator, "carol": rbac.Viewer,
		},
	}}
	tokens := operatorTokens(cfg)
	want := map[string]string{
		"token-of-alice": rbac.Admin,
		"token-of-bob":   rbac.Operator,
		"token-of-carol": rbac.Viewer,
	}
	if len(tokens) != len(want) {
		t.Fatalf("the dashboard was given %d tokens, want %d", len(tokens), len(want))
	}
	for token, role := range want {
		if got := tokens[token]; got != role {
			t.Errorf("%s carries %q, want %q", token, got, role)
		}
	}
}

// TestASharedTokenIsTheWeakerRole: two operators with one token is one
// credential in two hands, and the dashboard must not be a way to promote
// the viewer.
func TestASharedTokenIsTheWeakerRole(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{
			"alice": []byte("shared-token"),
			"bob":   []byte("shared-token"),
		},
		Roles: map[string]string{"alice": rbac.Admin, "bob": rbac.Viewer},
	}}
	if got := operatorTokens(cfg)["shared-token"]; got != rbac.Viewer {
		t.Fatalf("a shared token carries %q, want %q", got, rbac.Viewer)
	}
}

// TestAnOperatorWithNoTokenIsNotOnTheDashboard: an empty token is not a
// token, and a map with an empty key would accept an empty password.
func TestAnOperatorWithNoTokenIsNotOnTheDashboard(t *testing.T) {
	cfg := &config.Config{Keyring: config.Keyring{
		Operators: map[string][]byte{"alice": {}, "bob": []byte("t")},
		Roles:     map[string]string{"alice": rbac.Admin, "bob": rbac.Admin},
	}}
	if _, ok := operatorTokens(cfg)[""]; ok {
		t.Fatal("the dashboard accepts an empty token")
	}
}
