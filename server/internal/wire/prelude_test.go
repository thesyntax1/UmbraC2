package wire_test

// The prelude is the twelve cleartext bytes in front of every frame, and it is
// the first thing a server does with bytes it did not write.
//
// Every field of it is a number the sender chose: the length is how much the
// reader allocates, the suite is how much cryptography is behind the tag, and
// the type is what the server will do with the plaintext once it has it.  A
// prelude that is accepted when it should be refused is a frame the server reads
// before it has authenticated anything.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// prelude builds a prelude with one field changed from a good one.
func prelude(mutate func(p []byte)) []byte {
	p := wire.BuildHeader(0, wire.MsgCheckin, wire.SuiteAES256GCM, 4)
	out := make([]byte, wire.PreludeLen)
	copy(out, p[:])
	if mutate != nil {
		mutate(out)
	}
	return out
}

// TestAGoodPreludeIsReadFieldByField: the decoder is the only reader of these
// bytes, and the field order is the format.
func TestAGoodPreludeIsReadFieldByField(t *testing.T) {
	h, err := wire.ParsePrelude(prelude(func(p []byte) {
		p[3] = wire.FlagBootstrap
		p[4] = wire.MsgResult
		p[5] = wire.SuiteChaCha20Poly1305
	}))
	if err != nil {
		t.Fatalf("a good prelude was refused: %v", err)
	}
	if h.Version != wire.Version {
		t.Errorf("the version: %d", h.Version)
	}
	if h.Flags != wire.FlagBootstrap {
		t.Errorf("the flags: %#x", h.Flags)
	}
	if h.Type != wire.MsgResult {
		t.Errorf("the type: %#x", h.Type)
	}
	if h.Suite != wire.SuiteChaCha20Poly1305 {
		t.Errorf("the suite: %d", h.Suite)
	}
	if h.Length != 4 {
		t.Errorf("the length: %d", h.Length)
	}
	if !bytes.Equal(h.Prelude[:], prelude(func(p []byte) {
		p[3] = wire.FlagBootstrap
		p[4] = wire.MsgResult
		p[5] = wire.SuiteChaCha20Poly1305
	})) {
		t.Error("the header does not keep the prelude it read")
	}
}

// TestThePreludeIsRefusedForEachReason, one mutation at a time, and each one
// says which rule it broke: the caller logs the error and an operator has to
// know whether the peer spoke another protocol or lied about a length.
func TestThePreludeIsRefusedForEachReason(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
		want error
	}{
		{"short", prelude(nil)[:11], io.ErrUnexpectedEOF},
		{"empty", nil, io.ErrUnexpectedEOF},
		{"another magic", prelude(func(p []byte) { p[0] = 'X' }), wire.ErrBadMagic},
		{"half a magic", prelude(func(p []byte) { p[1] = 0 }), wire.ErrBadMagic},
		{"another version", prelude(func(p []byte) { p[2] = 9 }), wire.ErrBadVersion},
		{"a reserved byte is set", prelude(func(p []byte) { p[6] = 1 }), wire.ErrReserved},
		{"the other reserved byte", prelude(func(p []byte) { p[7] = 0xff }), wire.ErrReserved},
		{"an unknown suite", prelude(func(p []byte) { p[5] = 7 }), nil},
		{"the suite nobody has", prelude(func(p []byte) { p[5] = 0 }), nil},
	}
	for _, c := range cases {
		_, err := wire.ParsePrelude(c.raw)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: the error is %v, want %v", c.name, err, c.want)
		}
	}
}

// TestAnUnknownSuiteIsNamed: a peer that negotiates a suite this build does not
// have is a frame the server must not try to open, and the error says which
// number it was.
func TestAnUnknownSuiteIsNamed(t *testing.T) {
	_, err := wire.ParsePrelude(prelude(func(p []byte) { p[5] = 7 }))
	if err == nil || !strings.Contains(err.Error(), "7") {
		t.Fatalf("the error does not name the suite: %v", err)
	}
}

// TestTheLengthIsBounded.  The length is how much the reader allocates before it
// has authenticated anything; a peer that says one gigabyte and sends twelve
// bytes makes the server hold a gigabyte.
func TestTheLengthIsBounded(t *testing.T) {
	atLimit := prelude(func(p []byte) {
		binary.BigEndian.PutUint32(p[8:12], wire.MaxBody)
	})
	if _, err := wire.ParsePrelude(atLimit); err != nil {
		t.Fatalf("a body at the limit was refused: %v", err)
	}
	over := prelude(func(p []byte) {
		binary.BigEndian.PutUint32(p[8:12], wire.MaxBody+1)
	})
	if _, err := wire.ParsePrelude(over); !errors.Is(err, wire.ErrTooLarge) {
		t.Fatalf("a body over the limit: %v", err)
	}
	// The worst number a u32 can hold, which is the one an attacker sends.
	worst := prelude(func(p []byte) {
		binary.BigEndian.PutUint32(p[8:12], 0xffffffff)
	})
	if _, err := wire.ParsePrelude(worst); !errors.Is(err, wire.ErrTooLarge) {
		t.Fatalf("a four-gigabyte body: %v", err)
	}
}

// TestAFrameIsReadWholeOrNotAtAll: the reader takes exactly one frame and leaves
// the next one in the buffer.  A transport that reads two frames as one gets a
// body that is the second frame's prelude.
func TestAFrameIsReadWholeOrNotAtAll(t *testing.T) {
	first := oneFrame(t, 5)
	second := oneFrame(t, 3)
	reader := bytes.NewReader(append(append([]byte{}, first...), second...))

	got, err := wire.ReadFrame(reader)
	if err != nil {
		t.Fatalf("the first frame: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("the first frame is %d bytes, want %d", len(got), len(first))
	}
	got2, err := wire.ReadFrame(reader)
	if err != nil {
		t.Fatalf("the second frame: %v", err)
	}
	if !bytes.Equal(got2, second) {
		t.Fatalf("the second frame is %d bytes, want %d", len(got2), len(second))
	}
	if _, err := wire.ReadFrame(reader); err != io.EOF {
		t.Fatalf("the end of the stream: %v", err)
	}
}

// TestATruncatedFrameIsAnError: the sender stopped in the middle, and a reader
// that returned the bytes it had would hand a short body to the AEAD.
func TestATruncatedFrameIsAnError(t *testing.T) {
	frame := oneFrame(t, 32)
	for _, cut := range []int{wire.PreludeLen, wire.PreludeLen + wire.NonceLen, len(frame) - 1} {
		if _, err := wire.ReadFrame(bytes.NewReader(frame[:cut])); err == nil {
			t.Errorf("a frame cut at %d was read", cut)
		}
	}
	// And a frame with a bad prelude is refused before the body is read.
	bad := append([]byte{}, frame...)
	bad[0] = 'X'
	if _, err := wire.ReadFrame(bytes.NewReader(bad)); !errors.Is(err, wire.ErrBadMagic) {
		t.Fatalf("a frame with a bad magic: %v", err)
	}
}

// TestFrameLenIsTheOnWireSize, because three packages compute a buffer from it.
func TestFrameLenIsTheOnWireSize(t *testing.T) {
	for _, body := range []int{0, 1, 1024, wire.MaxBody} {
		frame := oneFrame(t, body)
		if len(frame) != wire.FrameLen(body) {
			t.Errorf("a %d-byte body makes %d bytes, FrameLen says %d",
				body, len(frame), wire.FrameLen(body))
		}
	}
	if wire.MaxFrame != wire.FrameLen(wire.MaxBody) {
		t.Fatalf("MaxFrame is %d, the largest frame is %d",
			wire.MaxFrame, wire.FrameLen(wire.MaxBody))
	}
}

// TestANonceIsTheDirectionAndACounter.
//
// The nonce of a frame is the four-byte prefix of the direction and a counter;
// the same counter with another prefix is another nonce, and a nonce made from a
// prefix of the wrong size is refused rather than padded -- an AEAD key used
// twice with one nonce is broken, and the size check is the only thing standing
// between a caller and that.
func TestANonceIsTheDirectionAndACounter(t *testing.T) {
	n, err := wire.MakeNonce([]byte{1, 2, 3, 4}, 0)
	if err != nil {
		t.Fatalf("a good prefix: %v", err)
	}
	if !bytes.Equal(n[:4], []byte{1, 2, 3, 4}) {
		t.Errorf("the prefix: %x", n[:4])
	}
	if binary.BigEndian.Uint64(n[4:]) != 0 {
		t.Errorf("the counter: %d", binary.BigEndian.Uint64(n[4:]))
	}
	last, err := wire.MakeNonce([]byte{1, 2, 3, 4}, 1<<64-1)
	if err != nil {
		t.Fatalf("the last counter: %v", err)
	}
	if !bytes.Equal(last[4:], bytes.Repeat([]byte{0xff}, 8)) {
		t.Errorf("the last counter: %x", last[4:])
	}
	other, _ := wire.MakeNonce([]byte{9, 2, 3, 4}, 0)
	if bytes.Equal(n[:], other[:]) {
		t.Error("two directions with the same counter make one nonce")
	}
	second, _ := wire.MakeNonce([]byte{1, 2, 3, 4}, 1)
	if bytes.Equal(n[:], second[:]) {
		t.Error("two counters make one nonce")
	}
	for _, prefix := range [][]byte{nil, {}, {1}, {1, 2, 3}, {1, 2, 3, 4, 5}} {
		if _, err := wire.MakeNonce(prefix, 0); err == nil {
			t.Errorf("a %d-byte prefix was accepted", len(prefix))
		}
	}
}

// TestTheTypeIsNamedForTheLog.  An operator reads the log of a protocol, and a
// message type that prints as a number is a line nobody can act on.  The names
// are the ones in docs/PROTOCOL.md and are not renumbered.
func TestTheTypeIsNamedForTheLog(t *testing.T) {
	names := map[byte]string{
		wire.MsgHello: "HELLO", wire.MsgHelloAck: "HELLO_ACK",
		wire.MsgCheckin: "CHECKIN", wire.MsgTaskBatch: "TASK_BATCH",
		wire.MsgResult: "RESULT", wire.MsgConfig: "CONFIG",
		wire.MsgPing: "PING", wire.MsgPong: "PONG",
		wire.MsgRekey: "REKEY", wire.MsgKill: "KILL",
		wire.MsgTaskCancel: "TASK_CANCEL", wire.MsgBye: "BYE",
		wire.MsgHeartbeat: "HEARTBEAT", wire.MsgTunnelOpen: "TUNNEL_OPEN",
		wire.MsgTunnelData: "TUNNEL_DATA", wire.MsgTunnelClose: "TUNNEL_CLOSE",
		wire.MsgPadding: "PADDING", wire.MsgError: "ERROR",
		wire.MsgOpRequest: "OP_REQUEST", wire.MsgOpResponse: "OP_RESPONSE",
		wire.MsgOpEvent: "OP_EVENT",
	}
	for id, want := range names {
		if got := wire.TypeName(id); got != want {
			t.Errorf("TypeName(%#x) = %q, want %q", id, got, want)
		}
	}
	// A type nobody has is printed in hex, so a capture of another protocol
	// is readable in the log.
	unknown := wire.TypeName(0xee)
	if !strings.Contains(unknown, "ee") && !strings.Contains(unknown, "0xee") {
		t.Errorf("an unknown type: %q", unknown)
	}
}

// TestTheSuiteIsNamed, and a suite nobody has is not silently "aes".
func TestTheSuiteIsNamed(t *testing.T) {
	if got := wire.SuiteName(wire.SuiteAES256GCM); got != "aes-256-gcm" {
		t.Errorf("the AES suite: %q", got)
	}
	if got := wire.SuiteName(wire.SuiteChaCha20Poly1305); got != "chacha20-poly1305" {
		t.Errorf("the ChaCha suite: %q", got)
	}
	if got := wire.SuiteName(9); !strings.Contains(got, "9") {
		t.Errorf("an unknown suite: %q", got)
	}
}

// TestTheWireConstantsAreTheProtocol.  These numbers are in docs/PROTOCOL.md and
// in three implants; a change here is a change to every build that is already on
// a host.
func TestTheWireConstantsAreTheProtocol(t *testing.T) {
	if wire.Version != 1 {
		t.Errorf("the wire version: %d", wire.Version)
	}
	if wire.PreludeLen != 12 || wire.NonceLen != 12 || wire.TagLen != 16 {
		t.Errorf("the sizes: prelude %d, nonce %d, tag %d",
			wire.PreludeLen, wire.NonceLen, wire.TagLen)
	}
	if wire.HeaderLen != wire.PreludeLen+wire.NonceLen {
		t.Errorf("the header: %d", wire.HeaderLen)
	}
	if wire.SuiteAES256GCM != 1 || wire.SuiteChaCha20Poly1305 != 2 {
		t.Errorf("the suites: %d %d", wire.SuiteAES256GCM, wire.SuiteChaCha20Poly1305)
	}
	if wire.Magic != [2]byte{0x55, 0x43} {
		t.Errorf("the magic: %v", wire.Magic)
	}
	// The types are grouped, and the groups are the ones in
	// docs/PROTOCOL.md: the handshake below 0x10, the session from 0x10 to
	// 0x1f, and the operator API from 0x20.  A type that moved between the
	// groups is a frame two builds read differently.
	if wire.MsgHello >= 0x10 {
		t.Errorf("a handshake type is in the session group: %#x", wire.MsgHello)
	}
	for _, id := range []byte{wire.MsgCheckin, wire.MsgTaskBatch, wire.MsgResult,
		wire.MsgConfig, wire.MsgPing, wire.MsgPong, wire.MsgRekey, wire.MsgKill,
		wire.MsgBye, wire.MsgHeartbeat, wire.MsgTunnelOpen, wire.MsgTunnelData,
		wire.MsgTunnelClose, wire.MsgPadding, wire.MsgError} {
		if id < 0x10 || id >= 0x20 {
			t.Errorf("a session type is outside 0x10..0x1f: %#x", id)
		}
	}
	for _, id := range []byte{wire.MsgOpRequest, wire.MsgOpResponse, wire.MsgOpEvent} {
		if id < 0x20 {
			t.Errorf("an operator type is below 0x20: %#x", id)
		}
	}
	// And the numbers are the document's: a change here renumbers a protocol
	// three implants already speak.
	if wire.MsgHello != 0x01 || wire.MsgCheckin != 0x10 || wire.MsgOpRequest != 0x20 {
		t.Errorf("the numbers moved: hello %#x, checkin %#x, op %#x",
			wire.MsgHello, wire.MsgCheckin, wire.MsgOpRequest)
	}
}

// TestBuildHeaderRoundTrips, at the edges of the length.
func TestBuildHeaderRoundTrips(t *testing.T) {
	for _, length := range []int{0, 1, 4, 65535, wire.MaxBody} {
		p := wire.BuildHeader(wire.FlagBootstrap, wire.MsgTunnelData,
			wire.SuiteChaCha20Poly1305, length)
		h, err := wire.ParsePrelude(p[:])
		if err != nil {
			t.Fatalf("length %d: %v", length, err)
		}
		if h.Length != uint32(length) || h.Type != wire.MsgTunnelData ||
			h.Suite != wire.SuiteChaCha20Poly1305 || h.Flags != wire.FlagBootstrap {
			t.Fatalf("length %d came back as %+v", length, h)
		}
	}
}
