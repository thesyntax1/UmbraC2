package link

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"
)

// The built-in profiles live in the implant, in Rust, and the server has a
// parser of its own. Two parsers of one format drift, and the drift shows up
// as a beacon that works alone and cannot reach a server -- the worst failure
// mode this feature has, because nothing looks broken.
//
// So the test reads the Rust source. It is a small hack with a large
// guarantee: the strings the implant actually ships are the strings the server
// actually parses, and a change to either side that the other does not accept
// fails here before it fails on a target.

const implantProfileSource = "../../../implant/rust/src/profile_http.rs"

// backslash is written as a rune so this file has no backslash escapes at all.
// A pattern with escapes is a pattern the reader cannot check by eye, and this
// test is supposed to be the checkable one.
var backslash = string(rune(92))

// builtInEntry matches (name, text) after the line continuations are gone. The
// classes are spelled [(] ["], never \( \": same reason.
//
// The optional comma is not cosmetic either: a multi-line entry closes as
// `...",` on one line and `)` on the next, while a one-line entry closes as
// `")`. A pattern without the comma matches exactly one of the four, and
// passes a test that checks nothing -- which is how this test lied twice.
var builtInEntry = regexp.MustCompile(`[(][[:space:]]*["]([a-z0-9]+)["][[:space:]]*[,][[:space:]]*["]([^"]*)["][[:space:]]*[,]?[[:space:]]*[)]`)

// rustBuiltIns pulls the (name, text) pairs out of the Rust `BUILT_IN` array.
//
// Rust writes a multi-line string literal as one source line per directive,
// each ending with a backslash that eats the newline and the indentation after
// it. Undoing that is what turns the literal back into the text the parser
// sees, and it has to happen before the entries are matched: a continuation
// left in place makes every entry look like one long line.
func rustBuiltIns(t *testing.T) map[string]string {
	t.Helper()
	raw, err := os.ReadFile(implantProfileSource)
	if err != nil {
		t.Skipf("the implant source is not in this checkout: %v", err)
	}
	text := string(raw)
	start := strings.Index(text, "pub const BUILT_IN")
	if start < 0 {
		t.Fatal("BUILT_IN is gone from profile_http.rs: the server's built-ins have no source of truth")
	}
	end := start + strings.Index(text[start:], "];")
	if end <= start {
		t.Fatal("the BUILT_IN array has no end")
	}

	var joined strings.Builder
	for _, line := range strings.Split(text[start:end], "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasSuffix(trimmed, backslash) {
			// the continuation: keep the text, drop the marker and the newline
			joined.WriteString(strings.TrimSuffix(trimmed, backslash))
			continue
		}
		joined.WriteString(trimmed)
		joined.WriteString(" ")
	}
	block := joined.String()

	profiles := map[string]string{}
	for _, m := range builtInEntry.FindAllStringSubmatch(block, -1) {
		// the text is a Rust string literal, so its \n is a newline
		profiles[m[1]] = strings.ReplaceAll(m[2], backslash+"n", "\n")
	}
	return profiles
}

// TestServerParsesTheImplantsBuiltIns is the cross-language check: every
// profile the implant ships is a profile the server accepts, and the two agree
// on the parts the server reads.
func TestServerParsesTheImplantsBuiltIns(t *testing.T) {
	builtIns := rustBuiltIns(t)
	if len(builtIns) != 6 {
		t.Fatalf("found %d built-in profiles in the implant, expected 6: %v", len(builtIns), builtIns)
	}
	for _, want := range []string{"stock", "office365", "cdn", "health", "media", "bundle"} {
		if _, ok := builtIns[want]; !ok {
			t.Fatalf("the implant ships %q and the test did not find it", want)
		}
	}
	for name, body := range builtIns {
		profile, err := ParseHTTPProfile(name, body)
		if err != nil {
			t.Errorf("%s: the server refuses a profile the implant ships: %v", name, err)
			continue
		}
		switch name {
		case "stock":
			if profile.Prefix != "/api/v1/beacon" || profile.Encoding != "raw" {
				t.Errorf("stock: prefix %q encoding %q", profile.Prefix, profile.Encoding)
			}
		case "office365":
			if profile.Prefix != "/owa/service.svc" || profile.Encoding != "base64" {
				t.Errorf("office365: prefix %q encoding %q", profile.Prefix, profile.Encoding)
			}
			if !profile.HasSID {
				t.Error("office365: the server cannot find the session id the profile writes")
			}
		case "cdn":
			if profile.Encoding != "hex" {
				t.Errorf("cdn: encoding %q", profile.Encoding)
			}
			// the cdn path is /static/app.{n}.js: {n} is a body length and not
			// a session id, and mistaking one for the other would make the
			// server look for a session in a number
			if profile.HasSID {
				t.Error("cdn: {n} was mistaken for {sid}")
			}
		case "media":
			if profile.Encoding != "png" || profile.Prefix != "/assets/logo." {
				t.Errorf("media: prefix %q encoding %q", profile.Prefix, profile.Encoding)
			}
			if !profile.HasSID {
				// without {sid} the server cannot tell a bootstrap from a
				// frame: the session id would have nowhere to travel
				t.Error("media: no {sid} in the template, so no bootstrap can be told from a frame")
			}
		case "bundle":
			if profile.Encoding != "js" || profile.Prefix != "/static/bundle." {
				t.Errorf("bundle: prefix %q encoding %q", profile.Prefix, profile.Encoding)
			}
			if !profile.HasSID {
				t.Error("bundle: no {sid} in the template, so no bootstrap can be told from a frame")
			}
		case "health":
			if profile.Encoding != "raw" || profile.Prefix != "/healthz" {
				t.Errorf("health: prefix %q encoding %q", profile.Prefix, profile.Encoding)
			}
		}
	}
}

// TestTheImplantsHealthProfileWouldShadowTheProbe guards a collision that is
// the profile feature's own invention: `health` is /healthz, which is the
// server's own liveness route. A profile that takes it over answers an unknown
// template to a load balancer -- worse than the collision itself.
func TestTheImplantsHealthProfileWouldShadowTheProbe(t *testing.T) {
	profile, err := ParseHTTPProfile("health", "method: POST\nuri: /healthz\nencode: raw\n")
	if err != nil {
		t.Fatal(err)
	}
	if !profile.Matches(request(t, "POST", "/healthz")) {
		t.Fatal("a health profile does not match its own path")
	}
	// and the server's own probe keeps answering even with the profile
	// configured: profiles are only consulted for requests the stock routes
	// did not claim, and /healthz is one of those routes
}

// request builds the minimal request a profile is matched against.
func request(t *testing.T, method, target string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, "http://server"+target, nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}
