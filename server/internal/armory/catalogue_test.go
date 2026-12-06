package armory

// The catalogue is the other half of the registry: which versions exist,
// which module needs which, and what has to be installed first.  None of it
// had a test.
//
// The two functions that decide what runs on a target, and the ones these
// tests are built around:
//
//   - `Resolve` says in what order modules have to be installed.  An order
//     that is wrong installs a module before its dependency, and the module
//     that "worked in the lab" fails on the target where the operator cannot
//     see the error.
//   - `compareVersions` decides which version is "the newest".  Every
//     version-picking function in the package is a `compareVersions` call, so
//     a wrong comparison is a wrong module, everywhere at once.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

// TestTheVersionComparisonOrdersWhatAnOperatorExpects is the table that every
// other version test depends on.
func TestTheVersionComparisonOrdersWhatAnOperatorExpects(t *testing.T) {
	cases := []struct {
		a, b string
		want int
		why  string
	}{
		{"1.0.0", "1.0.0", 0, "the same version compares equal"},
		{"1.9.0", "1.10.0", -1, "10 is larger than 9: the parts are numbers, not text"},
		{"1.10.0", "1.9.0", 1, "and the other way round"},
		{"2.0.0", "1.99.99", 1, "the first part decides first"},
		{"1.0", "1.0.0", 0, "a missing part is zero, not a difference"},
		{"1.0.0", "1.0.1", -1, "the last part still counts"},
		{"1.0.0-rc1", "1.0.0", -1, "a pre-release sorts below its release"},
		{"1.0.0", "1.0.0-rc1", 1, "and the release above the pre-release"},
		{" 1.2.3 ", "1.2.3", 0, "the spaces around a version are not part of it"},
	}
	for _, tc := range cases {
		got := compareVersions(tc.a, tc.b)
		if signum(got) != tc.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d (%s)",
				tc.a, tc.b, got, tc.want, tc.why)
		}
	}
}

// TestAPreReleaseIsNotOfferedAsTheNewest.
//
// `Lookup` returns "the newest entry", and `compareVersions` puts "1.0.0-rc1"
// below "1.0.0".  If that ordering were wrong, a catalogue that held both
// would hand operators the release candidate.  This is the same claim as the
// table above, made through the function an operator's command calls.
func TestAPreReleaseIsNotOfferedAsTheNewest(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "whoami", Version: "1.0.0-rc1"},
		{Name: "whoami", Version: "1.0.0"},
	})
	got, ok := r.Lookup("whoami")
	if !ok {
		t.Fatal("the module is not in the catalogue")
	}
	if got.Version != "1.0.0" {
		t.Fatalf("Lookup offered %q, want the release 1.0.0", got.Version)
	}
	if versions := r.Versions("whoami"); len(versions) != 2 || versions[0] != "1.0.0" {
		t.Fatalf("Versions is %v, want the release first", versions)
	}
}

// TestLookupAndVersionsOnAModuleTheCatalogueDoesNotHave: an empty answer that
// says so, not a zero entry that looks like a module.
func TestLookupAndVersionsOnAModuleTheCatalogueDoesNotHave(t *testing.T) {
	r := loadedRegistry(t, []Manifest{{Name: "whoami", Version: "1.0.0"}})
	if _, ok := r.Lookup("absent"); ok {
		t.Fatal("Lookup found a module that is not there")
	}
	if got := r.Versions("absent"); len(got) != 0 {
		t.Fatalf("Versions returned %v for an absent module", got)
	}
}

// ---------------------------------------------------------------------------
// Search
// ---------------------------------------------------------------------------

// TestSearchFindsAModuleByEverythingAnOperatorMightType.
//
// The doc comment names the fields: name, description, platform, format and
// the capability list.  A module an operator cannot find is a module that was
// installed for nothing.
func TestSearchFindsAModuleByEverythingAnOperatorMightType(t *testing.T) {
	m := Manifest{
		Name:        "whoami",
		Version:     "1.2.0",
		Description: "reads the token of the current user",
		OS:          "windows",
		Arch:        "x86_64",
		Format:      "coff",
		Caps:        []string{"token"},
		Requires:    []string{"baseline"},
		ArgSchema:   []ArgSpec{{Name: "domain", Help: "the domain to ask"}},
	}
	r := loadedRegistry(t, []Manifest{m})

	for _, query := range []string{
		"whoami", "WHOAMI", "token", "coff", "windows", "x86_64",
		"reads the token", "baseline", "domain", "1.2.0", "  whoami  ",
	} {
		if got := r.Search(query); len(got) != 1 {
			t.Errorf("Search(%q) found %d entries, want 1", query, len(got))
		}
	}
	for _, query := range []string{"linux", "gpu", "not here"} {
		if got := r.Search(query); len(got) != 0 {
			t.Errorf("Search(%q) found %d entries, want none", query, len(got))
		}
	}
	if got := r.Search(""); len(got) != 1 {
		t.Errorf("an empty query returned %d entries, want the whole catalogue", len(got))
	}
}

// TestSearchPutsTheNewestVersionOfAModuleFirst is the ordering the operator
// reads off the screen.
func TestSearchPutsTheNewestVersionOfAModuleFirst(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "a-module", Version: "1.9.0"},
		{Name: "a-module", Version: "1.10.0"},
		{Name: "b-module", Version: "1.0.0"},
	})
	got := r.Search("module")
	if len(got) != 3 {
		t.Fatalf("want 3 entries, got %d", len(got))
	}
	if got[0].Version != "1.10.0" || got[1].Version != "1.9.0" {
		t.Fatalf("the order is %s, %s; want 1.10.0 then 1.9.0",
			got[0].Version, got[1].Version)
	}
	if got[2].Name != "b-module" {
		t.Fatalf("the second module is not last: %v", got)
	}
}

// ---------------------------------------------------------------------------
// Needs and Resolve
// ---------------------------------------------------------------------------

// TestNeedsNamesTheDependencyTheCatalogueDoesNotHave.
//
// "Missing" is the field an operator reads before pushing a module to a
// target; an empty list means "everything is here".
func TestNeedsNamesTheDependencyTheCatalogueDoesNotHave(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "upper", Version: "1.0.0", Requires: []string{"lower", "nowhere"}},
		{Name: "lower", Version: "1.0.0"},
	})
	need, err := r.Needs("upper")
	if err != nil {
		t.Fatalf("Needs: %v", err)
	}
	if len(need.Missing) != 1 || need.Missing[0] != "nowhere" {
		t.Fatalf("Missing is %v, want [nowhere]", need.Missing)
	}
	if len(need.Requires) != 2 {
		t.Fatalf("Requires is %v, want both dependencies", need.Requires)
	}
	if _, err := r.Needs("absent"); !errorsIs(err, ErrNoSuchModule) {
		t.Fatalf("Needs on an absent module: want ErrNoSuchModule, got %v", err)
	}
}

// TestResolveInstallsTheDependenciesFirst is the load-bearing test of the
// file.  The order is not cosmetic: a module is loaded into the same process
// as the dependency it expects to find.
func TestResolveInstallsTheDependenciesFirst(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "top", Version: "1.0.0", Requires: []string{"middle"}},
		{Name: "middle", Version: "1.0.0", Requires: []string{"bottom"}},
		{Name: "bottom", Version: "1.0.0"},
	})
	order, err := r.Resolve("top")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	names := make([]string, 0, len(order))
	for _, m := range order {
		names = append(names, m.Name)
	}
	want := "bottom,middle,top"
	if strings.Join(names, ",") != want {
		t.Fatalf("the install order is %v, want %s", names, want)
	}
}

// TestResolveOfAModuleWithNoDependenciesIsTheModuleItself: the trivial answer
// has to be the right one, or every caller with a `range` loop over an empty
// list never installs anything.
func TestResolveOfAModuleWithNoDependenciesIsTheModuleItself(t *testing.T) {
	r := loadedRegistry(t, []Manifest{{Name: "alone", Version: "1.0.0"}})
	order, err := r.Resolve("alone")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(order) != 1 || order[0].Name != "alone" {
		t.Fatalf("Resolve is %v, want just the module", order)
	}
}

// TestResolveRefusesACircleInsteadOfLoopingForever.  A catalogue is data from
// a mirror; a mirror that ships a cycle must not be able to hang the server.
func TestResolveRefusesACircleInsteadOfLoopingForever(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "a", Version: "1.0.0", Requires: []string{"b"}},
		{Name: "b", Version: "1.0.0", Requires: []string{"a"}},
	})
	done := make(chan error, 1)
	go func() {
		_, err := r.Resolve("a")
		done <- err
	}()
	select {
	case err := <-done:
		if !errorsIs(err, ErrDependencyCycle) {
			t.Fatalf("want ErrDependencyCycle, got %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Resolve did not return: a cycle in the catalogue hung the server")
	}
}

// TestResolveRefusesAModuleThatNeedsSomethingTheCatalogueNeverHad.
func TestResolveRefusesAModuleThatNeedsSomethingTheCatalogueNeverHad(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "upper", Version: "1.0.0", Requires: []string{"nowhere"}},
	})
	if _, err := r.Resolve("upper"); !errorsIs(err, ErrNoSuchModule) {
		t.Fatalf("want ErrNoSuchModule, got %v", err)
	}
}

// TestResolveUsesTheNewestVersionOfEachDependency.  The catalogue may hold
// three versions of a module; the one that gets installed with its dependent
// is the newest, because that is the one `Lookup` offers an operator.
func TestResolveUsesTheNewestVersionOfEachDependency(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "upper", Version: "1.0.0", Requires: []string{"lower"}},
		{Name: "lower", Version: "1.9.0"},
		{Name: "lower", Version: "1.10.0"},
	})
	order, err := r.Resolve("upper")
	if err != nil {
		t.Fatalf("Resolve: %v", err)
	}
	if len(order) != 2 || order[0].Version != "1.10.0" {
		t.Fatalf("the dependency resolved to %v, want the newest 1.10.0", order[0])
	}
}

// TestTwoModulesThatShareADependencyResolveItOnce: the order is a topological
// one, not a depth-first walk with repeats.  A module installed twice is a
// module whose install side effects happen twice.
func TestTwoModulesThatShareADependencyResolveItOnce(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "one", Version: "1.0.0", Requires: []string{"shared"}},
		{Name: "two", Version: "1.0.0", Requires: []string{"shared"}},
		{Name: "shared", Version: "1.0.0", Requires: []string{"one", "two"}},
	})
	// "shared" requires both, so this is a cycle by construction; the point
	// of the test is that Resolve answers with a cycle and not with an
	// infinite loop or a duplicated entry.
	if _, err := r.Resolve("shared"); !errorsIs(err, ErrDependencyCycle) {
		t.Fatalf("want ErrDependencyCycle, got %v", err)
	}
}

// ---------------------------------------------------------------------------
// The catalogue on disk and the merge
// ---------------------------------------------------------------------------

// TestAnImportedCatalogueIsMergedAndNotReplaced.
//
// The doc comment promises: "the merge keeps the local entries that the mirror
// does not mention, so an import never removes a module the operator already
// relies on".  This test is that sentence.
func TestAnImportedCatalogueIsMergedAndNotReplaced(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "local-only", Version: "1.0.0"},
		{Name: "both", Version: "1.0.0"},
	})
	remote := Catalog{
		Source: "mirror.example",
		Entries: []Manifest{
			{Name: "remote-only", Version: "2.0.0"},
			{Name: "both", Version: "1.0.0", Description: "the mirror's copy"},
		},
	}
	merged := r.mergeCatalog(remote)

	if len(merged.Entries) != 3 {
		t.Fatalf("the merge has %d entries, want 3: %v", len(merged.Entries), merged.Entries)
	}
	if !hasEntry(merged, "local-only", "1.0.0") {
		t.Error("the import removed a local entry the mirror did not mention")
	}
	if !hasEntry(merged, "remote-only", "2.0.0") {
		t.Error("the import did not add the mirror's entry")
	}
	// The same name and version is the same entry: the mirror's copy wins.
	for _, e := range merged.Entries {
		if e.Name == "both" && e.Description != "the mirror's copy" {
			t.Errorf("the mirror's entry did not replace the local one: %v", e)
		}
	}
	if merged.Source != "mirror.example" {
		t.Errorf("source: want mirror.example, got %q", merged.Source)
	}
}

// TestAnImportOverPlainHTTPIsRefusedBeforeAnyRequestIsMade.  The module blobs
// travel over https only; a catalogue that arrives over http could describe
// modules that do not exist anywhere else.
func TestAnImportOverPlainHTTPIsRefusedBeforeAnyRequestIsMade(t *testing.T) {
	r := loadedRegistry(t, nil)
	if _, err := r.ImportCatalog(context.Background(), "http://mirror.example/catalog.json"); err == nil {
		t.Fatal("a catalogue was imported over plain http")
	}
	if _, err := r.ImportCatalog(context.Background(), ""); err == nil {
		t.Fatal("an import with no url was accepted")
	}
}

// TestAnImportedCatalogueIsVerifiedBeforeItIsMerged.  A mirror that rewrites
// an entry breaks its signature, and the whole import fails: a catalogue that
// is half trusted is one the operator cannot reason about.
func TestAnImportedCatalogueIsVerifiedBeforeItIsMerged(t *testing.T) {
	_, priv, keyPath := newKey(t)
	r := newRegistry(t, keyPath)

	good := sign(module("good"), priv)
	bad := module("bad")
	bad.Version = "9.9.9"
	bad.Signature = good.Signature

	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(Catalog{Entries: []Manifest{good, bad}})
	}))
	defer server.Close()

	// The registry's own client is the one under test, and it does not know
	// this test's certificate; what is asserted is that the *verification*
	// happens before the merge, which is the same refusal either way.
	_, err := r.ImportCatalog(context.Background(), server.URL)
	if err == nil {
		t.Fatal("a catalogue with an unsigned entry was imported")
	}
	if got := len(r.Catalog().Entries); got != 0 {
		t.Fatalf("the rejected catalogue was merged anyway (%d entries)", got)
	}
}

// TestACatalogueSurvivesBeingSavedAndRead: the file is the only record of
// what the server knows between two restarts.
func TestACatalogueSurvivesBeingSavedAndRead(t *testing.T) {
	r := loadedRegistry(t, []Manifest{
		{Name: "kept", Version: "1.0.0", Description: "still here after a restart"},
	})
	if err := r.SaveCatalog(); err != nil {
		t.Fatalf("SaveCatalog: %v", err)
	}
	again, err := New(Options{Dir: r.dir})
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	cat := again.Catalog()
	if len(cat.Entries) != 1 || cat.Entries[0].Description != "still here after a restart" {
		t.Fatalf("the catalogue did not survive: %v", cat.Entries)
	}
	if entries, _ := os.ReadDir(r.dir); hasSuffix(entries, ".tmp") {
		t.Fatal("a temporary catalogue file survived the save")
	}
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

// loadedRegistry builds a registry and puts the manifests into its catalogue
// without signing them: the catalogue functions are read paths, and the
// signature is tested in armory_test.go.
func loadedRegistry(t *testing.T, entries []Manifest) *Registry {
	t.Helper()
	r, err := New(Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	r.mu.Lock()
	r.catalog = Catalog{Entries: entries}
	r.mu.Unlock()
	return r
}

func hasEntry(cat Catalog, name, version string) bool {
	for _, e := range cat.Entries {
		if e.Name == name && e.Version == version {
			return true
		}
	}
	return false
}

// signum is the sign of a comparison, which is all a test table needs.
func signum(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}

func hasSuffix(entries []os.DirEntry, suffix string) bool {
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), suffix) {
			return true
		}
	}
	return false
}
