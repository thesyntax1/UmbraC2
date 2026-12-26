package wire_test

import (
	"bytes"
	"testing"

	"github.com/thesyntax1/UmbraC2/implant/go/internal/wire"
)

// FuzzParsePrelude: the header is the first thing read off the socket.
// A length field that asks for more than the cap must be refused before
// anything allocates for it, and no input may panic the parser.
func FuzzParsePrelude(f *testing.F) {
	good := wire.BuildHeader(0, wire.MsgCheckin, wire.SuiteAES256GCM, 42)
	f.Add(good[:])
	f.Add([]byte{})
	f.Add([]byte("UB"))
	f.Fuzz(func(t *testing.T, data []byte) {
		h, err := wire.ParsePrelude(data)
		if err != nil {
			return
		}
		if h.Length > wire.MaxBody {
			t.Fatalf("accepted length %d over the cap", h.Length)
		}
	})
}

// FuzzSplitFrames: concatenated frames off the wire.  Whatever comes out
// must itself parse, and the frames joined back must be a prefix of the
// input (no padding invented, nothing dropped silently mid-stream).
func FuzzSplitFrames(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xff, 0x00, 0x01})
	good := wire.BuildHeader(0, wire.MsgCheckin, wire.SuiteChaCha20Poly1305, 3)
	frame := append(good[:], make([]byte, wire.NonceLen+3+wire.TagLen)...)
	f.Add(frame)
	f.Fuzz(func(t *testing.T, data []byte) {
		frames, err := wire.SplitFrames(data)
		if err != nil {
			return
		}
		var joined []byte
		for _, fr := range frames {
			if _, err := wire.ParsePrelude(fr); err != nil {
				t.Fatalf("split produced an unparseable frame: %v", err)
			}
			joined = append(joined, fr...)
		}
		if !bytes.HasPrefix(data, joined) {
			t.Fatalf("frames are not a prefix of the input")
		}
	})
}
