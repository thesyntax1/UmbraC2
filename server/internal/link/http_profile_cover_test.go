package link

import (
	"bytes"
	"strings"
	"testing"
)

// The cover encodings (png/js/css) are a second shape for the same wire
// contract as base64 and hex: the implant wraps the frames in a body that
// looks like a picture, a script or a stylesheet, and the server unwraps
// them.  These tests pin the shapes themselves -- the other parser of
// this format is in Rust, and the built-in test keeps the two in step.

func TestCoverEncodingsRoundTrip(t *testing.T) {
	for _, encoding := range []string{"png", "js", "css"} {
		profile := HTTPProfile{Name: "t", Encoding: encoding}
		for length := 0; length < 40; length++ {
			body := make([]byte, length)
			for i := range body {
				body[i] = byte(i*11 + 3)
			}
			encoded := profile.Encode(body)
			decoded, err := profile.DecodeBody(encoded)
			if err != nil {
				t.Fatalf("%s length %d: %v", encoding, length, err)
			}
			if !bytes.Equal(decoded, body) {
				t.Fatalf("%s length %d: round trip changed the frames", encoding, length)
			}
		}
	}
}

func TestCoverBodiesHaveTheShapeTheyClaim(t *testing.T) {
	png := HTTPProfile{Encoding: "png"}.Encode([]byte{1, 2, 3})
	if !bytes.Equal(png[:8], pngSignature) {
		t.Fatal("the png body does not start with the PNG signature")
	}
	for _, chunk := range []string{"IHDR", "tEXt", "IEND"} {
		if !bytes.Contains(png, []byte(chunk)) {
			t.Fatalf("the png body has no %s chunk", chunk)
		}
	}
	js := HTTPProfile{Encoding: "js"}.Encode([]byte{1, 2, 3})
	if !strings.HasPrefix(string(js), "const _d = \"010203\";") {
		t.Fatalf("the js body is not a string constant: %q", js)
	}
	css := HTTPProfile{Encoding: "css"}.Encode([]byte{1, 2, 3})
	if !strings.HasPrefix(string(css), ".a{--d:\"010203\"}") {
		t.Fatalf("the css body is not a custom property: %q", css)
	}
}

func TestAPngCoverWithABadCRCIsRefused(t *testing.T) {
	png := HTTPProfile{Encoding: "png"}.Encode([]byte("payload"))
	// byte 45 is inside the tEXt keyword: flipping it breaks that
	// chunk's CRC, which the decoder checks before trusting anything
	png[45] ^= 0xff
	if _, err := HTTPProfile{Encoding: "png"}.DecodeBody(png); err == nil {
		t.Fatal("a tampered PNG CRC was accepted")
	}
	if _, err := HTTPProfile{Encoding: "png"}.DecodeBody([]byte("not a png")); err == nil {
		t.Fatal("a body without the PNG signature was accepted")
	}
}

func TestCoverNamesParseAndAGETRefusesThem(t *testing.T) {
	for _, line := range []string{"encode: png", "encode: js", "encode: javascript", "encode: css", "encode: stylesheet"} {
		if _, err := ParseHTTPProfile("t", line+"\n"); err != nil {
			t.Errorf("%q: refused: %v", line, err)
		}
	}
	if _, err := ParseHTTPProfile("t", "method: GET\nencode: png\n"); err == nil {
		t.Fatal("a GET with a png encoding was accepted: a GET carries no body")
	}
}
