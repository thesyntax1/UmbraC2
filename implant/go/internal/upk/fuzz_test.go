package upk_test

import (
	"bytes"
	"testing"

	"github.com/thesyntax1/UmbraC2/implant/go/internal/upk"
)

// FuzzDecode: the decoder eats bytes an agent (or anyone impersonating
// one) sends.  It must never panic, and anything it accepts must
// re-encode to the identical canonical bytes: the encoder emits sorted
// map keys and minimal varints, so a value that decodes but does not
// round-trip is either a non-canonical encoding the decoder should have
// refused or a decoder bug.
func FuzzDecode(f *testing.F) {
	f.Add([]byte{0x00})
	f.Add([]byte{0x06, 0x03, 'a', 'b', 'c'})
	f.Add([]byte{0x09, 0x01, 0x06, 0x01, 'k', 0x03, 0x2a})
	f.Add([]byte{0x08, 0x02, 0x02, 0x01})
	f.Fuzz(func(t *testing.T, data []byte) {
		v, err := upk.DecodeExact(data)
		if err != nil {
			return
		}
		again, err := upk.Encode(v)
		if err != nil {
			t.Fatalf("decoded value does not re-encode: %v (input %x)", err, data)
		}
		if !bytes.Equal(again, data) {
			t.Fatalf("round trip changed the bytes:\n in:  %x\n out: %x", data, again)
		}
	})
}
