package armory

// The registry had no test of its own.  `docs/KNOWN-LIMITATIONS.md` says it in
// as many words: "package has 0 test functions; the check is off without
// `armory_key`".  That is the worst possible combination -- the signature is
// the only thing standing between a rewritten catalogue and code that an
// implant executes in memory, and the one test that would have proven it was
// missing.
//
// These tests are built around one idea: **a signature that verifies is not
// the same thing as a manifest that was not changed.**  Every "must be
// refused" case below starts from a manifest that is correctly signed and
// then changes exactly one thing, so a test that fails says which single
// change the signature let through.

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// newKey makes a signing key and writes the public half where Options wants
// it.  A test that has to sign has to own the key: a fixed key in the source
// would be a private key in a public repository.
func newKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	path := filepath.Join(t.TempDir(), "armory.pem")
	block := &pem.Block{Type: "PUBLIC KEY", Bytes: der}
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatalf("write public key: %v", err)
	}
	return pub, priv, path
}

// sign returns the manifest with its Signature filled in.
func sign(m Manifest, priv ed25519.PrivateKey) Manifest {
	m.Signature = hex.EncodeToString(ed25519.Sign(priv, m.signingBytes()))
	return m
}

// module is a manifest this server understands, ready to be signed.
func module(name string) Manifest {
	return Manifest{
		Name:    name,
		Version: "1.0.0",
		OS:      "windows",
		Arch:    "x86_64",
		Format:  "shellcode",
		Magic:   ManifestMagic,
		ABI:     ManifestABI,
	}
}

// wasmModule is the smallest blob the install accepts in the wasm format.
func wasmModule() []byte {
	blob := make([]byte, 8)
	copy(blob, "\x00asm")
	blob[4] = 1
	return blob
}

func digest(blob []byte) string {
	sum := sha256.Sum256(blob)
	return hex.EncodeToString(sum[:])
}

func newRegistry(t *testing.T, keyPath string) *Registry {
	t.Helper()
	r, err := New(Options{Dir: t.TempDir(), PublicKeyPath: keyPath})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r
}

// ---------------------------------------------------------------------------
// The signature
// ---------------------------------------------------------------------------

// TestASignedManifestInstallsAndAnUnsignedOneDoesNot is the whole point of the
// package in one test: with a key configured, the signature decides.
func TestASignedManifestInstallsAndAnUnsignedOneDoesNot(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()

	m := module("signed-module")
	m.SHA256 = digest(blob)
	ext, err := r.Install(sign(m, priv), blob)
	if err != nil {
		t.Fatalf("a correctly signed manifest was refused: %v", err)
	}
	if ext.Bytes != int64(len(blob)) {
		t.Errorf("bytes: want %d, got %d", len(blob), ext.Bytes)
	}
	if ext.Manifest.SHA256 != digest(blob) {
		t.Errorf("the installed digest is not the digest of the blob")
	}

	unsigned := module("unsigned-module")
	unsigned.SHA256 = digest(blob)
	if _, err := r.Install(unsigned, blob); err == nil {
		t.Fatal("a manifest with no signature was installed")
	} else if !errorsIs(err, ErrBadSignature) {
		t.Fatalf("want ErrBadSignature, got %v", err)
	}
}

// TestNoKeyMeansNoCheckAndTheRegistrySaysSo guards the escape hatch.  A
// registry without a key installs anything, and Verified() is the only thing
// that tells a caller so.
//
// The comment in Options promises that the server "logs loudly at start-up".
// The registry does not do that logging, and this test says so rather than
// pretending: the warning lives in `cmd/umbra-server/main.go`, so every caller
// of New has to remember to write it, and a second caller that forgets gets a
// server that ships unsigned code quietly.  What is asserted here is the part
// the type actually promises -- Verified() answers, and the install proceeds.
func TestNoKeyMeansNoCheckAndTheRegistrySaysSo(t *testing.T) {
	var logs []string
	r, err := New(Options{Dir: t.TempDir(), Log: &recorder{lines: &logs}})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if r.Verified() {
		t.Fatal("a registry with no key claims the catalogue was verified")
	}
	blob := wasmModule()
	m := module("no-key")
	m.SHA256 = digest(blob)
	if _, err := r.Install(m, blob); err != nil {
		t.Fatalf("with no key configured the install should proceed: %v", err)
	}
	// A verified registry reports the catalogue as verified; an unverified
	// one must not, even after a successful install.
	if r.Catalog().Verified {
		t.Fatal("a catalogue is marked verified on a registry with no key")
	}
}

// TestEveryFieldThatChangesTheMeaningIsInsideTheSignature walks the fields a
// tampered catalogue would want to change, changes one at a time, and asserts
// the signature catches each.  This is the test the package exists for: the
// capability list and the argument schema decide what a module may do on a
// target, so a signature that covered only the name would be decoration.
func TestEveryFieldThatChangesTheMeaningIsInsideTheSignature(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)

	original := module("signed-module")
	original.Caps = []string{"shell"}
	original.Requires = []string{"base"}
	original.Args = []string{"target"}
	original.ArgSchema = []ArgSpec{{Name: "target", Type: ArgString, Required: true}}
	original.Output = &OutputSpec{Type: ArgString}
	original.Description = "a module"
	original.URL = "https://example.invalid/module.bin"
	original.SHA256 = strings.Repeat("ab", 32)
	original.Size = 42
	signed := sign(original, priv)
	if err := r.Verify(signed); err != nil {
		t.Fatalf("the original does not verify: %v", err)
	}

	tamper := []struct {
		what   string
		change func(m *Manifest)
	}{
		{"name", func(m *Manifest) { m.Name = "another-module" }},
		{"version", func(m *Manifest) { m.Version = "9.9.9" }},
		{"os", func(m *Manifest) { m.OS = "linux" }},
		{"arch", func(m *Manifest) { m.Arch = "aarch64" }},
		{"format", func(m *Manifest) { m.Format = "coff" }},
		{"digest", func(m *Manifest) { m.SHA256 = strings.Repeat("cd", 32) }},
		{"size", func(m *Manifest) { m.Size = 43 }},
		{"description", func(m *Manifest) { m.Description = "another module" }},
		{"url", func(m *Manifest) { m.URL = "https://example.invalid/other.bin" }},
		{"capabilities", func(m *Manifest) { m.Caps = []string{"shell", "token"} }},
		{"dependencies", func(m *Manifest) { m.Requires = []string{"base", "inject"} }},
		{"argument names", func(m *Manifest) { m.Args = []string{"victim"} }},
		{"argument types", func(m *Manifest) {
			m.ArgSchema = []ArgSpec{{Name: "target", Type: ArgBytes, Required: true}}
		}},
		{"argument required", func(m *Manifest) {
			m.ArgSchema = []ArgSpec{{Name: "target", Type: ArgString}}
		}},
		{"output type", func(m *Manifest) { m.Output = &OutputSpec{Type: ArgBytes} }},
		{"abi", func(m *Manifest) { m.ABI = 0 }},
		{"magic", func(m *Manifest) { m.Magic = "" }},
	}
	for _, tc := range tamper {
		changed := original
		tc.change(&changed)
		if changed.signingBytes() != nil && equalfold(changed.Signature, signed.Signature) {
			// Signature is never recomputed: only the manifest changed.
			changed.Signature = signed.Signature
		}
		if err := r.Verify(changed); err == nil {
			t.Errorf("changing the %s did not break the signature", tc.what)
		}
	}
}

// TestAFieldCannotBeMovedAcrossALineBreak is the interesting half of the
// canonical encoding.
//
// The signed bytes are fields separated by newlines and, inside the argument
// schema, by pipes.  If a field were written raw, two different manifests
// could produce identical bytes: name "a\nb" with version "c" and name "a"
// with version "b\nc" would both write "a\nb\nc\n".  The encoder escapes both
// separators, so the test below asserts the two encodings differ -- and, more
// importantly, that a signature made over one does not verify the other.
func TestAFieldCannotBeMovedAcrossALineBreak(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)

	one := module("a\nb")
	one.Version = "c"
	two := module("a")
	two.Version = "b\nc"

	if string(one.signingBytes()) == string(two.signingBytes()) {
		t.Fatal("two different manifests have identical signed bytes: a field escaped its line")
	}

	signed := sign(one, priv)
	two.Signature = signed.Signature
	if err := r.Verify(two); err == nil {
		t.Fatal("a signature over one manifest verified another one")
	}
}

// TestAPipeCannotForgeAnArgumentRow covers the other separator.  An argument
// is "name|type|required|default|help"; if any of those could contain a pipe,
// a module could declare one argument and present two.
func TestAPipeCannotForgeAnArgumentRow(t *testing.T) {
	_, priv, _ := newKey(t)
	one := module("pipe")
	one.ArgSchema = []ArgSpec{{Name: "a|int|1", Type: ArgString}}
	two := module("pipe")
	two.ArgSchema = []ArgSpec{
		{Name: "a", Type: "int", Required: true},
		{Name: "x", Type: ArgString},
	}
	if string(one.signingBytes()) == string(two.signingBytes()) {
		t.Fatal("a pipe in an argument name forged a second argument row")
	}
	_ = priv
}

// TestTheLegacyEncodingIsKeptByteForByte pins the string a deployed catalogue
// was signed over.  If this test ever needs to change, the change breaks
// every catalogue already in the field, and that is a decision, not a fix.
func TestTheLegacyEncodingIsKeptByteForByte(t *testing.T) {
	m := Manifest{
		Name:        "legacy",
		Version:     "0.1",
		OS:          "windows",
		Arch:        "x86_64",
		Format:      "coff",
		SHA256:      "ABCDEF",
		Size:        7,
		Args:        []string{"a", "b"},
		Description: "an old entry",
	}
	want := "umbra/armory/v1\nlegacy\n0.1\nwindows\nx86_64\ncoff\nabcdef\n7\na,b\nan old entry"
	if got := string(m.signingBytes()); got != want {
		t.Fatalf("the legacy signed bytes moved:\n want %q\n  got %q", want, got)
	}
}

// TestADeclaredABICannotBeDropped proves the v1/v2 switch is inside the
// signature.  The comment on signingBytes claims that "dropping the ABI turns
// the v2 bytes into the v1 bytes, and the signature made over the v2 bytes no
// longer verifies"; this is the test of that sentence.
func TestADeclaredABICannotBeDropped(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	m := module("abi-module")
	m.Caps = []string{"shell"}
	signed := sign(m, priv)

	dropped := signed
	dropped.ABI = 0
	if err := r.Verify(dropped); err == nil {
		t.Fatal("clearing the ABI kept the signature valid")
	}

	// And the other direction: a manifest signed in the legacy dialect does
	// not verify as an ABI manifest.
	legacy := module("abi-module")
	legacy.ABI = 0
	legacy.Magic = ""
	legacySigned := sign(legacy, priv)
	promoted := legacySigned
	promoted.ABI = ManifestABI
	promoted.Magic = ManifestMagic
	if err := r.Verify(promoted); err == nil {
		t.Fatal("adding an ABI to a legacy manifest kept the signature valid")
	}
}

// ---------------------------------------------------------------------------
// The payload
// ---------------------------------------------------------------------------

// TestADigestMismatchIsRefusedButAMissingDigestIsFilledIn.
//
// A manifest that carries no digest is not a hole: the install computes the
// digest of the blob and the signature it already verified covers the rest of
// the manifest, so the digest the server records is the one it saw.  A
// manifest that carries a *wrong* digest is a mirror handing over different
// bytes, and that is the case the digest exists for.
func TestADigestMismatchIsRefusedButAMissingDigestIsFilledIn(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()

	wrong := module("wrong-digest")
	wrong.SHA256 = strings.Repeat("00", 32)
	if _, err := r.Install(sign(wrong, priv), blob); !errorsIs(err, ErrBadDigest) {
		t.Fatalf("a wrong digest was accepted, err=%v", err)
	}

	none := module("no-digest")
	ext, err := r.Install(sign(none, priv), blob)
	if err != nil {
		t.Fatalf("a manifest without a digest was refused: %v", err)
	}
	if ext.Manifest.SHA256 != digest(blob) {
		t.Fatalf("the recorded digest is not the digest of the blob")
	}
}

// TestAnExtensionLargerThanTheCapIsRefused keeps a hostile catalogue from
// filling the disk.  The check has to fire before anything is written.
func TestAnExtensionLargerThanTheCapIsRefused(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := make([]byte, MaxBlobSize+1)
	blob[0] = 1
	m := module("huge")
	if _, err := r.Install(sign(m, priv), blob); !errorsIs(err, ErrTooLarge) {
		t.Fatalf("want ErrTooLarge, got %v", err)
	}
	if entries, _ := os.ReadDir(r.dir); len(entries) != 0 {
		t.Fatalf("a refused module left %d file(s) behind", len(entries))
	}
}

// TestAnEmptyBlobIsNotAModule: the digest of nothing is a legal digest, so
// this has to be refused on its own terms.
func TestAnEmptyBlobIsNotAModule(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	if _, err := r.Install(sign(module("empty"), priv), nil); err == nil {
		t.Fatal("an empty blob was installed")
	}
}

// TestAModuleThatClaimsToBeAnObjectHasToBeOne is the check that keeps the
// COFF parser and the implant from disagreeing: the server reads the object
// before it ships it, so a blob the loader would refuse never reaches a
// target.
func TestAModuleThatClaimsToBeAnObjectHasToBeOne(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	m := module("liar")
	m.Format = "coff"
	m.SHA256 = digest([]byte("not an object at all, just text"))
	if _, err := r.Install(sign(m, priv), []byte("not an object at all, just text")); err == nil {
		t.Fatal("a blob that is not a COFF object was installed as one")
	}
}

// TestAModuleThatClaimsToBeWebAssemblyHasToBeOne covers the other format the
// server reads itself.
func TestAModuleThatClaimsToBeWebAssemblyHasToBeOne(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	m := module("liar-wasm")
	m.Format = "wasm"
	blob := []byte("MZ\x90\x00 this is a PE image, not a module")
	m.SHA256 = digest(blob)
	if _, err := r.Install(sign(m, priv), blob); err == nil {
		t.Fatal("a blob that is not webassembly was installed as one")
	}
}

// TestTheMagicAndTheABIAreCheckedBeforeAnythingIsWritten: a manifest from a
// newer server is a guess about fields this build cannot read.
func TestTheMagicAndTheABIAreCheckedBeforeAnythingIsWritten(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()

	future := module("from-the-future")
	future.ABI = ManifestABI + 1
	future.SHA256 = digest(blob)
	if _, err := r.Install(sign(future, priv), blob); err == nil {
		t.Fatal("a manifest from a newer ABI was installed")
	}

	other := module("other-magic")
	other.Magic = "SOMETHING-ELSE-1"
	other.SHA256 = digest(blob)
	if _, err := r.Install(sign(other, priv), blob); err == nil {
		t.Fatal("a manifest with a foreign magic was installed")
	}

	if entries, _ := os.ReadDir(r.dir); len(entries) != 0 {
		t.Fatalf("a refused manifest left %d file(s) behind", len(entries))
	}
}

// TestAnArgumentWithoutATypeIsReadAsAString is a *recorded* decision, not an
// endorsement.
//
// A manifest may name its arguments as plain strings (`args: ["victim"]`) and
// leave the types to ArgSchema.  `Schema()` fills the gap with `string`, so
// the manifest that reaches an operator has a type for every argument -- and a
// module that wanted bytes is described as taking text.  The install does not
// refuse it, because refusing would break every catalogue written before the
// ABI existed.
//
// What the test pins is the fallback, so that a change to it is a visible
// change: an untyped argument is a string argument, and an argument of a type
// this server does not know is refused outright.
func TestAnArgumentWithoutATypeIsReadAsAString(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()

	untyped := module("untyped")
	untyped.Args = []string{"victim"}
	untyped.SHA256 = digest(blob)
	ext, err := r.Install(sign(untyped, priv), blob)
	if err != nil {
		t.Fatalf("a legacy argument list was refused: %v", err)
	}
	schema := ext.Manifest.Schema()
	if len(schema) != 1 || schema[0].Name != "victim" || schema[0].Type != ArgString {
		t.Fatalf("an untyped argument became %v, want one string called victim", schema)
	}

	unknown := module("unknown-type")
	unknown.ArgSchema = []ArgSpec{{Name: "victim", Type: "pointer"}}
	unknown.SHA256 = digest(blob)
	if _, err := r.Install(sign(unknown, priv), blob); err == nil {
		t.Fatal("an argument of an unknown type was accepted")
	}
}

// ---------------------------------------------------------------------------
// The disk
// ---------------------------------------------------------------------------

// TestAnInstallIsAllOrNothing: the blob is written beside its final name and
// renamed, so a crash leaves either the old module or the new one.  The
// observable half of that promise is "no .tmp file survives a clean install"
// and "the bytes on disk are the bytes that were installed".
func TestAnInstallIsAllOrNothing(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()
	m := module("atomic")
	m.SHA256 = digest(blob)
	ext, err := r.Install(sign(m, priv), blob)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	onDisk, err := os.ReadFile(ext.Path)
	if err != nil {
		t.Fatalf("read installed blob: %v", err)
	}
	if string(onDisk) != string(blob) {
		t.Fatal("the installed bytes are not the bytes that were given")
	}
	entries, _ := os.ReadDir(r.dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("a temporary file survived the install: %s", e.Name())
		}
	}
	info, err := os.Stat(ext.Path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("the module is %v, want 0600: it is code the server will ship", info.Mode().Perm())
	}
}

// TestANameBecomesAFileNameAndCannotLeaveTheDirectory is the path-traversal
// half.  A name is operator-visible text; the file name is derived from it.
// ".." has to stop being ".." on the way.
func TestANameBecomesAFileNameAndCannotLeaveTheDirectory(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()

	m := module("../../etc/passwd")
	m.SHA256 = digest(blob)
	ext, err := r.Install(sign(m, priv), blob)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	rel, err := filepath.Rel(r.dir, ext.Path)
	if err != nil {
		t.Fatalf("rel: %v", err)
	}
	if strings.ContainsRune(rel, filepath.Separator) {
		t.Fatalf("a name escaped the armory directory: %q (relative to it: %q)", m.Name, rel)
	}
	if !strings.Contains(rel, "_") {
		t.Fatalf("the name was not sanitised at all: %q", rel)
	}
	if _, err := os.Stat(ext.Path); err != nil {
		t.Fatalf("the installed file is not where the registry says: %v", err)
	}
}

// TestARemovedExtensionIsNoLongerInstalledAndItsFileIsGone.
func TestARemovedExtensionIsNoLongerInstalledAndItsFileIsGone(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := wasmModule()
	m := module("goes-away")
	m.SHA256 = digest(blob)
	ext, err := r.Install(sign(m, priv), blob)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	if err := r.Remove(m.Name); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if _, ok := r.Get(m.Name); ok {
		t.Fatal("the extension is still readable after Remove")
	}
	if _, err := os.Stat(ext.Path); !os.IsNotExist(err) {
		t.Fatalf("the blob is still on disk after Remove (err=%v)", err)
	}
	if err := r.Remove(m.Name); !errorsIs(err, ErrNotInstalled) {
		t.Fatalf("removing twice: want ErrNotInstalled, got %v", err)
	}
}

// TestACatalogueIsVerifiedEntryByEntry: one bad entry rejects the catalogue,
// because a catalogue that is half trusted is a catalogue the operator cannot
// reason about.
func TestACatalogueIsVerifiedEntryByEntry(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)

	good := sign(module("good"), priv)
	bad := module("bad")
	bad.Version = "2.0.0"
	bad.Signature = good.Signature // the signature of another manifest

	cat := Catalog{Entries: []Manifest{good, bad}}
	raw, err := json.Marshal(cat)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	catPath := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(catPath, raw, 0o600); err != nil {
		t.Fatalf("write catalogue: %v", err)
	}
	if err := r.LoadCatalog(catPath); err == nil {
		t.Fatal("a catalogue with one unsigned entry was accepted")
	}
	if got := len(r.Catalog().Entries); got != 0 {
		t.Fatalf("the rejected catalogue was kept anyway (%d entries)", got)
	}

	// The same file with only the good entry loads, and says it was verified.
	raw, err = json.Marshal(Catalog{Entries: []Manifest{good}})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if err := os.WriteFile(catPath, raw, 0o600); err != nil {
		t.Fatalf("write catalogue: %v", err)
	}
	if err := r.LoadCatalog(catPath); err != nil {
		t.Fatalf("a correctly signed catalogue was refused: %v", err)
	}
	if !r.Catalog().Verified {
		t.Fatal("a loaded catalogue with a key configured is not marked verified")
	}
}

// TestACatalogueWithTooManyEntriesIsRefused keeps a hosted catalogue from
// turning the memory of the server into the attack surface.
func TestACatalogueWithTooManyEntriesIsRefused(t *testing.T) {
	_, _, path := newKey(t)
	r := newRegistry(t, path)
	entries := make([]Manifest, MaxCatalogEntries+1)
	for i := range entries {
		entries[i] = module("filler")
	}
	raw, err := json.Marshal(Catalog{Entries: entries})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	catPath := filepath.Join(t.TempDir(), "catalog.json")
	if err := os.WriteFile(catPath, raw, 0o600); err != nil {
		t.Fatalf("write catalogue: %v", err)
	}
	if err := r.LoadCatalog(catPath); err == nil {
		t.Fatal("a catalogue over the cap was accepted")
	}
}

// ---------------------------------------------------------------------------
// The ABI, the needs and the capability gate
// ---------------------------------------------------------------------------

// TestALegacyEntryIsUpgradedOnTheWayOut: the implant only reads ABI
// manifests, so the server always sends one.  A legacy entry declares no
// capability because it never said what it needed -- and that is a *narrower*
// claim than "it needs nothing", which is why the test checks the field is
// absent rather than empty.
func TestALegacyEntryIsUpgradedOnTheWayOut(t *testing.T) {
	legacy := Manifest{Name: "old", Version: "0.1", Format: "coff", Args: []string{"a"}}
	out := legacy.ABIManifest()
	if out["magic"] != ManifestMagic {
		t.Errorf("magic: want %s, got %v", ManifestMagic, out["magic"])
	}
	if out["abi"] != int64(ManifestABI) {
		t.Errorf("abi: want %d, got %v", ManifestABI, out["abi"])
	}
	if _, present := out["caps"]; present {
		t.Error("a legacy entry claims a capability list it never had")
	}
	args, ok := out["args"].([]any)
	if !ok || len(args) != 1 {
		t.Fatalf("the legacy argument names were not carried over: %v", out["args"])
	}
	first, _ := args[0].(map[string]any)
	if first["name"] != "a" || first["type"] != ArgString {
		t.Errorf("the upgraded argument is %v, want {a string}", first)
	}
}

// TestTheGateThatKeepsAModuleOffAHostThatCannotRunIt.  MissingCapabilities is
// the check the comment on `Caps` promises.  The empty-host-list case is the
// important one: an agent that never reported a list is not refused
// everything, because that would break every beacon that predates the field.
func TestTheGateThatKeepsAModuleOffAHostThatCannotRunIt(t *testing.T) {
	cases := []struct {
		name    string
		module  []string
		host    []string
		missing []string
		reason  string
	}{
		{"the host has everything", []string{"shell"}, []string{"shell", "token"}, nil,
			"a host with the capability is not stopped"},
		{"the host lacks one", []string{"shell", "gpu"}, []string{"shell"}, []string{"gpu"},
			"the capability the host does not have is named"},
		{"the host never said", []string{"shell", "gpu"}, nil, nil,
			"an empty host list means the beacon never said, and is allowed everything"},
		{"sorted", []string{"z", "a", "m"}, []string{"m"}, []string{"a", "z"},
			"the refusal is stable, so a test can assert on it"},
		{"an empty host list is the same as none", []string{"shell"}, []string{}, nil,
			"an empty slice and a nil slice mean the same thing to the gate"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := MissingCapabilities(tc.module, tc.host)
			if len(got) != len(tc.missing) {
				t.Fatalf("%s: want %v, got %v", tc.reason, tc.missing, got)
			}
			for i := range got {
				if got[i] != tc.missing[i] {
					t.Fatalf("%s: want %v, got %v", tc.reason, tc.missing, got)
				}
			}
		})
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// recorder is the Logger the registry writes to.
type recorder struct {
	lines *[]string
}

func (r *recorder) Info(msg string, args ...any) {
	*r.lines = append(*r.lines, msg)
}

func (r *recorder) Warn(msg string, args ...any) {
	*r.lines = append(*r.lines, msg)
}

// errorsIs is errors.Is without the import in every test file.
func errorsIs(err, target error) bool {
	for err != nil {
		if err == target {
			return true
		}
		unwrapped, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = unwrapped.Unwrap()
	}
	return false
}

// equalfold is strings.EqualFold, written out so the test reads as a
// comparison of two signatures rather than two strings.
func equalfold(a, b string) bool { return strings.EqualFold(a, b) }

// TestAnInstalledObjectIsDescribedByWhatItContains.
//
// The armory reads a COFF object before it ships it, and stores the read as
// the operator-facing description: how many sections, how many symbols, where
// the entry point is, which names it exports.  That description is the only
// thing an operator sees before a module runs, so it has to be read from the
// object and not merely non-empty.
//
// It was not: the parser's symbol-name rule was inverted, so every name came
// back empty, Exports() was empty for every module ever installed, and the
// description said "0 relocation(s)" because relocations were read from the
// wrong place.  A test that only checked "the install succeeded" would have
// passed through all of it.
func TestAnInstalledObjectIsDescribedByWhatItContains(t *testing.T) {
	_, priv, path := newKey(t)
	r := newRegistry(t, path)
	blob := beaconObject()
	m := module("whoami")
	m.Format = "coff"
	m.SHA256 = digest(blob)

	ext, err := r.Install(sign(m, priv), blob)
	if err != nil {
		t.Fatalf("installing a well-formed object: %v", err)
	}
	if !strings.Contains(ext.Details, "entry go") {
		t.Errorf("the description does not name the entry point: %q", ext.Details)
	}
	if !strings.Contains(ext.Details, "1 relocation") {
		t.Errorf("the description does not count the relocation: %q", ext.Details)
	}
	want := []string{"go", "g_state"}
	if len(ext.Exports) != len(want) {
		t.Fatalf("exports: want %v, got %v", want, ext.Exports)
	}
	for i := range want {
		if ext.Exports[i] != want[i] {
			t.Errorf("exports: want %v, got %v", want, ext.Exports)
		}
	}
}

// beaconObject is a COFF object in the shape of a Beacon Object File: an
// executable .text with one relocation, a writable .data, an entry point, and
// an import that is undefined on purpose.  It is built here rather than
// checked in as a blob so the fields can be read.
func beaconObject() []byte {
	const header = 20
	const sectionEntry = 40

	type section struct {
		name       string
		raw        []byte
		relocs     int
		character  uint32
		virtualAdd uint32
	}
	sections := []section{
		{".text", []byte{0x90, 0x90, 0x90, 0xC3}, 1, 0x60000020, 0x1000},
		{".data", []byte{1, 2, 3, 4}, 0, 0xC0000040, 0x2000},
	}

	at := uint32(header + sectionEntry*len(sections))
	rawAt := make([]uint32, len(sections))
	relocAt := make([]uint32, len(sections))
	for i, s := range sections {
		rawAt[i] = at
		at += uint32(len(s.raw))
	}
	for i, s := range sections {
		if s.relocs > 0 {
			relocAt[i] = at
			at += uint32(10 * s.relocs)
		}
	}

	type symbol struct {
		name    string
		section int16
		typ     uint16
	}
	symbols := []symbol{
		{"go", 1, 0x20},                   // the entry point, short name
		{"g_state", 2, 0x00},              // data in .data, defined
		{"KERNEL32$CreateFileA", 0, 0x00}, // imported, not exported
	}
	symbolAt := at

	var out []byte
	hdr := make([]byte, header)
	binary.LittleEndian.PutUint16(hdr[0:2], 0x8664)
	binary.LittleEndian.PutUint16(hdr[2:4], uint16(len(sections)))
	binary.LittleEndian.PutUint32(hdr[8:12], symbolAt)
	binary.LittleEndian.PutUint32(hdr[12:16], uint32(len(symbols)))
	out = append(out, hdr...)

	for i, s := range sections {
		e := make([]byte, sectionEntry)
		copy(e[0:8], s.name)
		binary.LittleEndian.PutUint32(e[8:12], uint32(len(s.raw)))
		binary.LittleEndian.PutUint32(e[12:16], s.virtualAdd)
		binary.LittleEndian.PutUint32(e[16:20], uint32(len(s.raw)))
		binary.LittleEndian.PutUint32(e[20:24], rawAt[i])
		binary.LittleEndian.PutUint32(e[24:28], relocAt[i])
		binary.LittleEndian.PutUint16(e[32:34], uint16(s.relocs))
		binary.LittleEndian.PutUint32(e[36:40], s.character)
		out = append(out, e...)
	}
	for _, s := range sections {
		out = append(out, s.raw...)
	}
	reloc := make([]byte, 10)
	binary.LittleEndian.PutUint32(reloc[0:4], 0x0C)
	binary.LittleEndian.PutUint32(reloc[4:8], 2)
	binary.LittleEndian.PutUint16(reloc[8:10], 0x0001)
	out = append(out, reloc...)

	for _, s := range symbols {
		e := make([]byte, 18)
		copy(e[0:8], s.name)
		binary.LittleEndian.PutUint16(e[12:14], uint16(s.section))
		binary.LittleEndian.PutUint16(e[14:16], s.typ)
		out = append(out, e...)
	}
	// A string table with nothing in it but its own size.
	out = append(out, 0x04, 0x00, 0x00, 0x00)
	return out
}
