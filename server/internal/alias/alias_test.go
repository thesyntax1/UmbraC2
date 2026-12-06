package alias

// The command namespace had no test.  It is the layer between "an operator
// types a name" and "a task runs on a host": `alias.run` expands a template
// and hands the merged arguments to the task queue, so a fault here is a task
// that runs with the wrong arguments -- or with none of them, and no error
// anywhere.
//
// The fault these tests were written for is the one that only shows up after a
// restart: the namespace is written to a JSON file and read back, and JSON has
// one number type.  A template registered in the running server holds an `int`
// where it held an `int`; the same template read from the file holds a
// `float64`.  The beacon reads its numeric arguments with a type switch over
// int64 and uint64 (implant/go/internal/beacon/values.go), so a float64 falls
// through to the fallback: the task runs, succeeds, and does something other
// than what the alias says.
//
// A test of a registry has to check what crosses the boundary, not what the
// map holds: `Expand` returns `map[string]any`, and the types in it are the
// contract.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// the built-in namespace
// ---------------------------------------------------------------------------

// TestTheBuiltInsRegisterAndExpand: the defaults are what every server starts
// with, and every one of them has to be usable.
func TestTheBuiltInsRegisterAndExpand(t *testing.T) {
	r := NewWithDefaults()
	list := r.List()
	if len(list) == 0 {
		t.Fatal("the built-in namespace is empty")
	}
	for _, a := range list {
		if a.Name == "" || (a.Kind == "" && a.Extension == "") {
			t.Errorf("a built-in is not usable: %+v", a)
		}
		if a.Description == "" {
			t.Errorf("the built-in %q has no description; the operator sees only the name", a.Name)
		}
		kind, _, ext, err := r.Expand(a.Name, nil)
		if err != nil {
			t.Errorf("%s: %v", a.Name, err)
			continue
		}
		if ext == "" && kind == "" {
			t.Errorf("%s expands to nothing", a.Name)
		}
	}
	// Sorted by name: the console shows the list as it is.
	for i := 1; i < len(list); i++ {
		if list[i-1].Name > list[i].Name {
			t.Fatalf("the list is not sorted: %q before %q", list[i-1].Name, list[i].Name)
		}
	}
}

// TestRegisterRefusesATemplateThatCannotRun.
func TestRegisterRefusesATemplateThatCannotRun(t *testing.T) {
	cases := map[string]Alias{
		"no name":         {Kind: "find"},
		"no kind":         {Name: "nothing"},
		"both":            {Name: "both", Kind: "find", Extension: "whoami"},
		"a name too long": {Name: strings.Repeat("a", MaxNameLen+1), Kind: "find"},
	}
	for name, a := range cases {
		r := New()
		if err := r.Register(a); err == nil {
			t.Errorf("%s: a template that cannot run was registered", name)
		}
	}
	// The boundary itself is allowed.
	r := New()
	if err := r.Register(Alias{Name: strings.Repeat("a", MaxNameLen), Kind: "find"}); err != nil {
		t.Fatalf("a name of exactly %d characters was refused: %v", MaxNameLen, err)
	}
}

// TestTheNamespaceIsBounded: an operator can add templates, and the bound is
// what keeps the list a list.
func TestTheNamespaceIsBounded(t *testing.T) {
	r := New()
	for i := 0; i < MaxAliases; i++ {
		if err := r.Register(Alias{Name: "a" + itoa(i), Kind: "find"}); err != nil {
			t.Fatalf("registering alias %d: %v", i, err)
		}
	}
	if err := r.Register(Alias{Name: "one-too-many", Kind: "find"}); err == nil {
		t.Fatal("the namespace grew past its bound")
	}
	// Replacing an existing one is still allowed: the namespace is full, not
	// frozen.
	if err := r.Register(Alias{Name: "a0", Kind: "cat"}); err != nil {
		t.Fatalf("replacing an alias in a full namespace: %v", err)
	}
	got, ok := r.Get("a0")
	if !ok || got.Kind != "cat" {
		t.Fatalf("the replacement did not take: %+v", got)
	}
}

// TestTheArgumentCountIsBounded.
func TestTheArgumentCountIsBounded(t *testing.T) {
	args := map[string]any{}
	for i := 0; i < MaxArgs+1; i++ {
		args["k"+itoa(i)] = i
	}
	r := New()
	if err := r.Register(Alias{Name: "too-many", Kind: "find", Args: args}); err == nil {
		t.Fatalf("a template with %d arguments was registered", len(args))
	}
}

// ---------------------------------------------------------------------------
// expansion
// ---------------------------------------------------------------------------

// TestTheTemplateWinsOverTheCaller.  An alias is a fixed recipe; letting a
// caller quietly override a fixed argument turns the registered name into a
// lie, and the name is what the team agreed on.
func TestTheTemplateWinsOverTheCaller(t *testing.T) {
	r := New()
	if err := r.Register(Alias{Name: "find-root", Kind: "find",
		Args: map[string]any{"path": "/etc"}}); err != nil {
		t.Fatal(err)
	}
	kind, args, ext, err := r.Expand("find-root", map[string]any{"path": "/root", "pattern": "*.conf"})
	if err != nil {
		t.Fatal(err)
	}
	if kind != "find" || ext != "" {
		t.Fatalf("expanded to kind %q extension %q", kind, ext)
	}
	if args["path"] != "/etc" {
		t.Fatalf("the caller overrode a fixed argument: path is %v", args["path"])
	}
	if args["pattern"] != "*.conf" {
		t.Fatalf("the caller's new argument was dropped: %v", args)
	}
}

// TestAnExtensionAliasExpandsToTheExtension: the kind becomes "ext" and the
// extension name is handed back separately, which is what the operator path
// branches on.
func TestAnExtensionAliasExpandsToTheExtension(t *testing.T) {
	r := New()
	if err := r.Register(Alias{Name: "coffee", Extension: "coffee",
		Args: map[string]any{"path": "C:\\Windows\\Temp"}}); err != nil {
		t.Fatal(err)
	}
	kind, args, ext, err := r.Expand("coffee", nil)
	if err != nil {
		t.Fatal(err)
	}
	if kind != "ext" || ext != "coffee" {
		t.Fatalf("kind %q extension %q", kind, ext)
	}
	if args["path"] != "C:\\Windows\\Temp" {
		t.Fatalf("the template argument is %v", args["path"])
	}
}

// TestAnUnknownAliasIsAnError, not an empty expansion: the operator typed a
// name and the name does not exist.
func TestAnUnknownAliasIsAnError(t *testing.T) {
	r := NewWithDefaults()
	if _, _, _, err := r.Expand("no-such-alias", nil); err != ErrNoSuchAlias {
		t.Fatalf("expanding an unknown alias: %v", err)
	}
}

// TestExpandDoesNotShareTheRegistrysMap.  An expansion that returns the
// registry's own map would let one caller's arguments appear in the next
// caller's task.
func TestExpandDoesNotShareTheRegistrysMap(t *testing.T) {
	r := New()
	if err := r.Register(Alias{Name: "a", Kind: "find", Args: map[string]any{"path": "/etc"}}); err != nil {
		t.Fatal(err)
	}
	_, first, _, err := r.Expand("a", nil)
	if err != nil {
		t.Fatal(err)
	}
	first["path"] = "/tampered"
	first["smuggled"] = true
	_, second, _, err := r.Expand("a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if second["path"] != "/etc" {
		t.Fatalf("a caller changed the registry: %v", second["path"])
	}
	if _, ok := second["smuggled"]; ok {
		t.Fatal("a caller added an argument to the registry")
	}
}

// ---------------------------------------------------------------------------
// the persistence boundary -- the fault this file was written for
// ---------------------------------------------------------------------------

// TestANumberSurvivesTheDiskAsTheTypeTheBeaconReads.
//
// The namespace is written as JSON and read back, and JSON has one number
// type: `json.Unmarshal` into `map[string]any` produces `float64`.  The
// template that was registered in this process holds an `int`; the same
// template after a restart holds a `float64`.  The beacon reads a numeric
// argument with a type switch over int64 and uint64 and falls back to its
// default for anything else -- so the task succeeds and does something else.
//
// The registry decodes with UseNumber and then hands the numbers to the caller
// as the integers they were, so the two paths agree.
func TestANumberSurvivesTheDiskAsTheTypeTheBeaconReads(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aliases.json")

	r := New()
	r.SetPath(path)
	if err := r.Register(Alias{Name: "tail-lines", Kind: "tail", Args: map[string]any{
		"path":  "/var/log/syslog",
		"lines": 200,
		"all":   true,
		"ratio": 0.5,
		"note":  "the last two hundred lines",
	}}); err != nil {
		t.Fatal(err)
	}
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}

	// A new server reads the same file.
	reloaded := New()
	reloaded.SetPath(path)
	if err := reloaded.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	_, args, _, err := reloaded.Expand("tail-lines", nil)
	if err != nil {
		t.Fatal(err)
	}
	// The beacon's own readers, copied: this is the contract.
	if v, ok := args["lines"].(int64); !ok || v != 200 {
		t.Fatalf("lines came back as %T(%v); the beacon reads int64 or uint64 and falls back otherwise", args["lines"], args["lines"])
	}
	if args["path"] != "/var/log/syslog" {
		t.Fatalf("path came back as %v", args["path"])
	}
	if args["all"] != true {
		t.Fatalf("a boolean came back as %T(%v)", args["all"], args["all"])
	}
	if args["note"] != "the last two hundred lines" {
		t.Fatalf("a string came back as %T(%v)", args["note"], args["note"])
	}
	// And the same rule in the process that wrote it, so the two paths do
	// not disagree before the first restart either.
	_, fresh, _, err := r.Expand("tail-lines", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := fresh["lines"].(int64); !ok {
		t.Fatalf("in-process, lines is %T(%v); the two paths have to agree", fresh["lines"], fresh["lines"])
	}
	_ = args["ratio"]
}

// TestAWholeNumberIsNotAFloat.  `1.0` in the file is the number one; `0.5` is
// not a whole number and keeps the type JSON gave it.  A registry that turned
// every number into an integer would silently round the ones that are not.
func TestAWholeNumberIsNotAFloat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aliases.json")
	raw := `[{"name":"a","kind":"find","args":{"one":1,"half":0.5,"big":9007199254740993},"description":"x"}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	_, args, _, err := r.Expand("a", nil)
	if err != nil {
		t.Fatal(err)
	}
	if v, ok := args["one"].(int64); !ok || v != 1 {
		t.Errorf("1 came back as %T(%v)", args["one"], args["one"])
	}
	if v, ok := args["half"].(float64); !ok || v != 0.5 {
		t.Errorf("0.5 came back as %T(%v), and a fraction is not a whole number", args["half"], args["half"])
	}
	// A number past 2^53 cannot be a float64 without losing its value; it
	// stays a number and keeps its digits.
	if got := numberText(args["big"]); got != "9007199254740993" {
		t.Errorf("a large integer came back as %q", got)
	}
}

// TestTheNamespaceRoundTripsThroughTheFile: everything the operator wrote is
// there when the server comes back, and nothing else is.
func TestTheNamespaceRoundTripsThroughTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "aliases.json")
	r := NewWithDefaults()
	r.SetPath(path)
	if err := r.Register(Alias{Name: "team-scan", Kind: "find", Args: map[string]any{
		"path": "/", "pattern": "*.key",
	}, ArgsSpec: []string{"path"}, Description: "the keys nobody named",
		CreatedBy: "alice"}); err != nil {
		t.Fatal(err)
	}
	if err := r.Save(); err != nil {
		t.Fatalf("save: %v", err)
	}
	// The file is not world readable: it says what the team does on hosts.
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("the namespace is %v; it is for the operator, not for everyone", mode)
	}

	back := New()
	back.SetPath(path)
	if err := back.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	got, ok := back.Get("team-scan")
	if !ok {
		t.Fatal("the alias did not survive the file")
	}
	if got.CreatedBy != "alice" || got.Description != "the keys nobody named" {
		t.Fatalf("the alias lost its provenance: %+v", got)
	}
	if got.Args["pattern"] != "*.key" {
		t.Fatalf("the arguments did not survive: %v", got.Args)
	}
	if len(got.ArgsSpec) != 1 || got.ArgsSpec[0] != "path" {
		t.Fatalf("the argument spec did not survive: %v", got.ArgsSpec)
	}
	// The built-ins of the reading registry are still there: the file holds
	// the team's templates, and the binary holds the rest.
	if _, ok := back.Get("find"); !ok {
		t.Fatal("loading the file removed the built-ins")
	}
}

// TestAFileThatCannotBeReadIsNotFatal.
//
// The server starts with the built-ins and says so.  A namespace that is lost
// is a nuisance; a namespace that is silently wrong is a trap -- so a file
// that does not parse is an error the caller can log, not a crash and not a
// half-loaded namespace.
func TestAFileThatCannotBeReadIsNotFatal(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aliases.json")

	// Missing: no error, the built-ins stay.
	r := NewWithDefaults()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("a missing file: %v", err)
	}
	if _, ok := r.Get("find"); !ok {
		t.Fatal("a missing file removed the built-ins")
	}

	// Broken: an error, and the built-ins still work.
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r2 := NewWithDefaults()
	r2.SetPath(path)
	if err := r2.Load(); err == nil {
		t.Fatal("a file that does not parse loaded without a word")
	}
	if _, ok := r2.Get("find"); !ok {
		t.Fatal("a broken file removed the built-ins")
	}
}

// TestOneBrokenEntryDoesNotTakeTheNamespaceWithIt.
func TestOneBrokenEntryDoesNotTakeTheNamespaceWithIt(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "aliases.json")
	raw := `[{"name":"","kind":"find"},{"name":"good","kind":"find"},{"name":"both","kind":"find","extension":"x"},{"name":"also-good","kind":"cat"}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	r := New()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	for _, name := range []string{"good", "also-good"} {
		if _, ok := r.Get(name); !ok {
			t.Errorf("%q was lost because another entry was broken", name)
		}
	}
	for _, name := range []string{"", "both"} {
		if _, ok := r.Get(name); ok {
			t.Errorf("%q was loaded, and it cannot run", name)
		}
	}
}

// TestATeamTemplateReplacesTheBuiltInOfTheSameName: the namespace belongs to
// the team, not to the binary.
func TestATeamTemplateReplacesTheBuiltInOfTheSameName(t *testing.T) {
	builtin, ok := NewWithDefaults().Get("find")
	if !ok {
		t.Fatal("there is no built-in find to replace")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "aliases.json")
	raw := `[{"name":"find","kind":"find","args":{"path":"/etc"},"description":"ours"}]`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	r := NewWithDefaults()
	r.SetPath(path)
	if err := r.Load(); err != nil {
		t.Fatalf("load: %v", err)
	}
	got, _ := r.Get("find")
	if got.Description != "ours" || got.Args["path"] != "/etc" {
		t.Fatalf("the team's find did not replace the built-in (%v): %+v", builtin.Description, got)
	}
}

// TestSaveWithoutAPathIsANoOp: a registry that is not kept on the disk is not
// an error, it is a registry that is not kept.
func TestSaveWithoutAPathIsANoOp(t *testing.T) {
	r := New()
	if err := r.Save(); err != nil {
		t.Fatalf("save without a path: %v", err)
	}
	if err := r.Load(); err != nil {
		t.Fatalf("load without a path: %v", err)
	}
	if r.Path() != "" {
		t.Fatalf("the path is %q", r.Path())
	}
}

// ---------------------------------------------------------------------------
// concurrency
// ---------------------------------------------------------------------------

// TestTheRegistryIsSafeUnderConcurrentUse.  The console reads the list while
// another operator adds a template; `-race` is the assertion and this is the
// traffic that provokes it.
func TestTheRegistryIsSafeUnderConcurrentUse(t *testing.T) {
	r := NewWithDefaults()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 25; j++ {
				_ = r.Register(Alias{Name: "w" + itoa(n) + "-" + itoa(j), Kind: "find"})
				_ = r.List()
				_, _ = r.Get("find")
				_, _, _, _ = r.Expand("find", map[string]any{"path": "/"})
				_ = r.Remove("w" + itoa(n) + "-" + itoa(j))
			}
		}(i)
	}
	wg.Wait()
	// The built-ins are untouched by all of it.
	if _, ok := r.Get("find"); !ok {
		t.Fatal("the built-in namespace was lost under concurrent use")
	}
	// And no work alias was left behind.
	for _, a := range r.List() {
		if strings.HasPrefix(a.Name, "w") && strings.Contains(a.Name, "-") {
			t.Fatalf("an alias was left behind: %q", a.Name)
		}
	}
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

// itoa is strconv.Itoa kept local so the file has one import block.
func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var digits []byte
	for v > 0 {
		digits = append([]byte{byte('0' + v%10)}, digits...)
		v /= 10
	}
	return string(digits)
}

// numberText is how a number is compared when its type is not the point.
func numberText(v any) string {
	switch n := v.(type) {
	case json.Number:
		return n.String()
	case int64:
		return itoa(int(n))
	case float64:
		raw, _ := json.Marshal(n)
		return string(raw)
	}
	return ""
}

// The tests above talk about time in one place; keeping the import honest.
var _ = time.Now
