package main

// The command line the operator meets before the server exists.
//
// Every flag below is a program that prints something and exits: the keys, the
// configuration, the fingerprint, the version.  None of them was covered, and
// each of them is a thing an operator pipes into a shell -- so a key that is
// not a key, or a configuration that is not JSON, breaks a deployment at the
// first step and not at the last.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
)

// runWithArgs is run() with a command line, and with stdout captured.
//
// run() parses the process flags, which a test cannot set twice; the flag set
// is therefore swapped around the call.  The capture is the point: the answer
// of every one of these flags is what it prints.
func runWithArgs(t *testing.T, args ...string) (string, error) {
	t.Helper()
	fs := flag.NewFlagSet("umbra-server", flag.ContinueOnError)
	var buf bytes.Buffer
	// os.Args is what runWith parses; the test's command line is a flag
	// of the process and the function reads the process, so the process is
	// what the test swaps.
	saved := os.Args
	os.Args = append([]string{"umbra-server"}, args...)
	defer func() { os.Args = saved }()
	err := runWith(fs, &buf)
	return buf.String(), err
}

// TestVersionSaysWhichProtocolItSpeaks proves that the version flag is the
// answer to "can this console talk to this server".
//
// The protocol string is part of the answer: a console and a server that
// agree on the version and not on the protocol are two programs that fail
// with a frame the operator cannot read.
func TestVersionSaysWhichProtocolItSpeaks(t *testing.T) {
	out, err := runWithArgs(t, "-version")
	if err != nil {
		t.Fatalf("the version flag failed: %v", err)
	}
	if !strings.Contains(out, "umbra-server") {
		t.Fatalf("the version does not name the server: %q", out)
	}
	if !strings.Contains(out, "umbra/v1") {
		t.Fatalf("the version does not name the protocol: %q", out)
	}
}

// TestTheKeysAreKeys proves the two generators, because the operator pipes
// them into an environment file.
//
// The key is printed as hex and it is 32 bytes: the fleet key needs sixteen at
// least and the beacon reads hex, and a generator that printed base64 would
// produce a beacon that never checks in.
func TestTheKeysAreKeys(t *testing.T) {
	for _, flag := range []string{"-gen-psk", "-gen-token"} {
		out, err := runWithArgs(t, flag)
		if err != nil {
			t.Fatalf("%s failed: %v", flag, err)
		}
		printed := strings.TrimSpace(out)
		raw, err := hex.DecodeString(printed)
		if err != nil {
			t.Fatalf("%s printed %q, which is not hex", flag, printed)
		}
		if len(raw) != 32 {
			t.Fatalf("%s printed %d bytes, want 32", flag, len(raw))
		}
		// Two calls are two keys: a generator that repeated itself would
		// give a fleet one key in a hundred deployments, and nobody would
		// see it.
		second, err := runWithArgs(t, flag)
		if err != nil {
			t.Fatalf("%s failed the second time: %v", flag, err)
		}
		if strings.TrimSpace(second) == printed {
			t.Fatalf("%s printed the same key twice", flag)
		}
	}
}

// TestTheGeneratedConfigurationStartsTheServer proves that what gen-config
// prints is what Load reads.
//
// The flag exists so that an operator can write a file without guessing the
// field names.  A printed configuration that the server then refuses is worse
// than no flag at all.  The keys are not in the file, so the environment is
// given the two the server insists on.
func TestTheGeneratedConfigurationStartsTheServer(t *testing.T) {
	out, err := runWithArgs(t, "-gen-config")
	if err != nil {
		t.Fatalf("gen-config failed: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("the generated configuration is not JSON: %v", err)
	}
	// A few fields by name: this is a document an operator edits.
	for _, key := range []string{"agent_listen", "operator_listen", "data_file", "beacon", "limits"} {
		if _, ok := parsed[key]; !ok {
			t.Fatalf("the generated configuration has no %q: %s", key, out)
		}
	}
	// And it loads, with the keys the environment supplies.
	path := filepath.Join(t.TempDir(), "server.json")
	if err := os.WriteFile(path, []byte(out), 0o600); err != nil {
		t.Fatalf("write the configuration: %v", err)
	}
	t.Setenv("UMBRA_AGENT_PSK", strings.Repeat("ab", 32))
	t.Setenv("UMBRA_OPERATOR_TOKENS", "alice:admin:"+strings.Repeat("cd", 32))
	if _, err := config.Load(path); err != nil {
		t.Fatalf("the configuration the server printed does not load: %v", err)
	}
}

// TestABrokenConfigurationIsAnErrorAndNotACrash proves that the first thing a
// wrong flag does is return an error.
//
// main prints it and exits one; a panic instead is a stack trace in the unit
// file of a service, and an operator who has to read Go to find the path of a
// file that is not there.
func TestABrokenConfigurationIsAnErrorAndNotACrash(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent.json")
	if _, err := runWithArgs(t, "-config", missing); err == nil {
		t.Fatal("a configuration file that does not exist was accepted")
	}
	path := filepath.Join(t.TempDir(), "broken.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := runWithArgs(t, "-config", path); err == nil {
		t.Fatal("a configuration file that is not JSON was accepted")
	}
	// A configuration that parses and does not validate is the third way:
	// the file is right and the deployment is not, and the reason has to be
	// the validator's.
	empty := filepath.Join(t.TempDir(), "empty.json")
	if err := os.WriteFile(empty, []byte(`{"agent_listen":""}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	t.Setenv("UMBRA_AGENT_PSK", "")
	t.Setenv("UMBRA_OPERATOR_TOKENS", "")
	if _, err := runWithArgs(t, "-config", empty); err == nil {
		t.Fatal("a configuration with no keys was accepted")
	}
}

// TestTheFingerprintIsTheFingerprint proves gen-spki, which is how the pin of
// a mutual-TLS deployment is written.
//
// The operator runs the flag on the certificate of a console and pastes the
// answer into the configuration.  The answer has to be the hex SHA-256 of the
// public key and of nothing else: a fingerprint of the file, or of the whole
// certificate, is a pin that never matches, and every console is refused with
// a message about the wrong thing.
func TestTheFingerprintIsTheFingerprint(t *testing.T) {
	path, want := aCertificate(t)
	out, err := runWithArgs(t, "-gen-spki", path)
	if err != nil {
		t.Fatalf("gen-spki failed: %v", err)
	}
	printed := strings.TrimSpace(out)
	if printed != want {
		t.Fatalf("gen-spki printed %q, the key is %q", printed, want)
	}
	// It is the shape the validator of the configuration accepts, which is
	// the other half of the promise: an answer the server refuses is not
	// an answer.
	cfg := config.Default()
	cfg.Keyring.AgentPSK = []byte(strings.Repeat("a", 16))
	cfg.Keyring.Operators = map[string][]byte{"alice": []byte(strings.Repeat("b", 16))}
	cfg.Keyring.Roles = map[string]string{"alice": "admin"}
	cfg.Server.TLSListen = "127.0.0.1:4443"
	cfg.Server.TLSCert = "server.pem"
	cfg.Server.TLSKey = "server.key"
	cfg.Server.TLSClientCA = "ca.pem"
	cfg.Server.TLSClientSPKI = printed
	if err := cfg.Validate(); err != nil {
		t.Fatalf("the fingerprint the server printed is refused by its own validator: %v", err)
	}
}

// TestAFingerprintOfNothingIsAnError proves that a path that is not a
// certificate is refused instead of printing a fingerprint of zero bytes.
func TestAFingerprintOfNothingIsAnError(t *testing.T) {
	if _, err := runWithArgs(t, "-gen-spki", filepath.Join(t.TempDir(), "absent.pem")); err == nil {
		t.Fatal("a certificate that does not exist produced a fingerprint")
	}
	notAPem := filepath.Join(t.TempDir(), "not.pem")
	if err := os.WriteFile(notAPem, []byte("this is not a certificate"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := runWithArgs(t, "-gen-spki", notAPem); err == nil {
		t.Fatal("a file that is not a certificate produced a fingerprint")
	}
}

// TestTheOverridesOfTheCommandLineAreTheHighest proves the flags that change
// the listeners of a loaded configuration.
//
// They are how a container runs: the file is baked into the image and the
// addresses come from the environment of the deployment.  An override that
// was ignored would bind the loopback inside a container and the port would
// never open.
func TestTheOverridesOfTheCommandLineAreTheHighest(t *testing.T) {
	cfg := config.Default()
	applyOverrides(cfg, "0.0.0.0:9001", "0.0.0.0:9002", "0.0.0.0:9003", "/tmp/state.json", "debug")
	if cfg.Server.AgentListen != "0.0.0.0:9001" || cfg.Server.OperatorListen != "0.0.0.0:9002" {
		t.Fatalf("the listeners are %q and %q", cfg.Server.AgentListen, cfg.Server.OperatorListen)
	}
	if cfg.Server.HTTPListen != "0.0.0.0:9003" || cfg.Server.DataFile != "/tmp/state.json" {
		t.Fatalf("the HTTP listener or the state file was not overridden: %q, %q",
			cfg.Server.HTTPListen, cfg.Server.DataFile)
	}
	if cfg.Server.LogLevel != "debug" {
		t.Fatalf("the log level is %q", cfg.Server.LogLevel)
	}
	// An empty flag is not an override: the value of the file stays.
	cfg = config.Default()
	before := *cfg
	applyOverrides(cfg, "", "", "", "", "")
	if !equalServers(before.Server, cfg.Server) {
		t.Fatal("an empty flag changed the configuration")
	}
}

// TestTheArtifactStoreFollowsTheConfiguration proves that the key of the
// artifact store is the key the configuration names, and nothing else.
//
// The store is opened at the launch of the server; a key that was read from
// the wrong field, or ignored, would leave the files of an engagement in the
// clear on a server whose operator asked for them sealed.
func TestTheArtifactStoreFollowsTheConfiguration(t *testing.T) {
	cfg := config.Default()
	cfg.Server.DataFile = filepath.Join(t.TempDir(), "data", "state.json")
	clear, err := openArtifactStore(cfg)
	if err != nil {
		t.Fatalf("open the clear store: %v", err)
	}
	if clear.Encrypted() {
		t.Fatal("the store is sealed without a key")
	}
	if want := filepath.Join(filepath.Dir(cfg.Server.DataFile), "artifacts"); clear.Dir() != want {
		t.Fatalf("the store lives in %q, want %q", clear.Dir(), want)
	}
	// The same directory with a key is a sealed store, and it refuses to
	// open in the clear afterwards: the two modes cannot be confused.
	cfg.Server.ArtifactKey = "the key of the artifact store"
	sealed, err := openArtifactStore(cfg)
	if err != nil {
		t.Fatalf("open the sealed store: %v", err)
	}
	if !sealed.Encrypted() {
		t.Fatal("the store is in the clear with a key")
	}
	if _, err := openArtifactStore(&config.Config{Server: config.Server{
		DataFile: cfg.Server.DataFile,
	}}); err != nil {
		// The store was created sealed and never written: its index does
		// not exist yet, so there is nothing to confuse the two modes
		// with.  What this call proves is that the same directory and a
		// key of the wrong kind is not a panic; the refusal of a sealed
		// index is pinned in the artifact package, where a file is
		// actually written.
		t.Fatalf("opening the directory in the clear failed: %v", err)
	}
}

// aCertificate writes a self-signed certificate and returns its path and the
// hex SHA-256 of its public key, computed here and not by the function under
// test.
func aCertificate(t *testing.T) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate a key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "console"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create the certificate: %v", err)
	}
	path := filepath.Join(t.TempDir(), "console.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatalf("write the certificate: %v", err)
	}
	// The fingerprint is the SHA-256 of the SubjectPublicKeyInfo, which is
	// the DER of the public key and not the DER of the certificate.
	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("marshal the key: %v", err)
	}
	sum := sha256.Sum256(spki)
	return path, hex.EncodeToString(sum[:])
}

// equalServers compares two configurations field by field through their JSON
// form, which is what the flags are documented to change.
func equalServers(a, b config.Server) bool {
	first, _ := json.Marshal(a)
	second, _ := json.Marshal(b)
	return string(first) == string(second)
}
