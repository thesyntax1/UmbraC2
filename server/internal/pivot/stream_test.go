package pivot

// The frame framing between two beacons.
//
// The pivot package cannot import the link package -- the link imports this
// one -- so it reads and writes umbra frames itself, in the twelve bytes of
// prelude and the body behind them.  That duplication is the risk: a reader
// here that disagrees with the writer there by one byte turns every chained
// pivot into a stream of garbage, and no test covered it.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// aFrame builds one complete frame with a body of the given size.
func aFrame(t *testing.T, body int) []byte {
	t.Helper()
	frame := make([]byte, wire.FrameLen(body))
	header := wire.BuildHeader(0, wire.MsgTunnelData, wire.SuiteAES256GCM, body)
	copy(frame, header[:])
	for i := wire.PreludeLen + wire.NonceLen; i < len(frame); i++ {
		frame[i] = byte(i)
	}
	return frame
}

// TestAFrameSurvivesTheStreamWhole proves the round trip: what the writer put
// in is what the reader takes out, byte for byte, and in the order it was
// written.
//
// The stream is one connection and the frames are back to back in it.  A
// reader that stopped one byte early would start the next frame on the tag of
// the one before, and the bytes would never line up again.
func TestAFrameSurvivesTheStreamWhole(t *testing.T) {
	var buf bytes.Buffer
	stream := newWireStream(&buf)
	frames := [][]byte{aFrame(t, 0), aFrame(t, 1), aFrame(t, 4096), aFrame(t, 64<<10)}
	for _, frame := range frames {
		if err := stream.WriteFrame(frame); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	if buf.Len() != len(bytes.Join(frames, nil)) {
		t.Fatalf("the stream holds %d bytes, the frames have %d", buf.Len(), len(bytes.Join(frames, nil)))
	}
	for i, want := range frames {
		got, err := stream.ReadFrame()
		if err != nil {
			t.Fatalf("frame %d: %v", i, err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("frame %d came back %d bytes, want %d", i, len(got), len(want))
		}
	}
	// The end of the stream is io.EOF and not a frame of garbage.
	if _, err := stream.ReadFrame(); err != io.EOF {
		t.Fatalf("the end of the stream answered %v", err)
	}
}

// TestAPartialFrameIsAReadErrorAndNotAFrame proves the difference between "the
// link died in the middle of a frame" and "the link is idle".
//
// The reader blocks until it has a whole frame; a connection that closes
// half-way through gives io.ErrUnexpectedEOF, which is the signal a pivot
// turns into "the tunnel is gone".  A reader that returned the bytes it had
// would hand the session a frame without its tag, and the session would fail
// to open it with a message about the wrong thing.
func TestAPartialFrameIsAReadErrorAndNotAFrame(t *testing.T) {
	frame := aFrame(t, 256)
	for _, cut := range []int{1, wire.PreludeLen - 1, wire.PreludeLen, wire.PreludeLen + wire.NonceLen, len(frame) - 1} {
		stream := newWireStream(newAReader(frame[:cut]))
		got, err := stream.ReadFrame()
		if err == nil {
			t.Fatalf("a frame cut at %d bytes was read whole", cut)
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) && !errors.Is(err, io.EOF) {
			t.Fatalf("a frame cut at %d bytes answered %v", cut, err)
		}
		if got != nil {
			t.Fatalf("a frame cut at %d bytes returned %d bytes with its error", cut, len(got))
		}
	}
}

// TestAFrameWithTheWrongMagicIsRefused proves the first field the reader
// checks.
//
// The magic is what tells an umbra frame from anything else that arrives on a
// port -- a TLS hello, a scan, the answer of the wrong service.  A reader that
// read the length out of such bytes would allocate a buffer the size of a
// number somebody typed.
func TestAFrameWithTheWrongMagicIsRefused(t *testing.T) {
	frame := aFrame(t, 16)
	frame[0] ^= 0xff
	stream := newWireStream(newAReader(frame))
	if _, err := stream.ReadFrame(); !errors.Is(err, wire.ErrBadMagic) {
		t.Fatalf("a frame with the wrong magic answered %v", err)
	}
	// The second byte of the magic matters as well.
	frame = aFrame(t, 16)
	frame[1] ^= 0xff
	stream = newWireStream(newAReader(frame))
	if _, err := stream.ReadFrame(); !errors.Is(err, wire.ErrBadMagic) {
		t.Fatalf("a frame with half the magic answered %v", err)
	}
}

// TestAFrameThatClaimsToBeTooLargeIsRefusedBeforeItIsAllocated proves the
// bound, which is the one number in the prelude a stranger controls.
//
// The length in the prelude decides how much the reader allocates.  A frame
// that claims MaxBody+1 is refused from the twelve bytes of prelude alone --
// the reader does not wait for the body and does not reserve room for it.
func TestAFrameThatClaimsToBeTooLargeIsRefusedBeforeItIsAllocated(t *testing.T) {
	prelude := make([]byte, wire.PreludeLen)
	header := wire.BuildHeader(0, wire.MsgTunnelData, wire.SuiteAES256GCM, 0)
	copy(prelude, header[:])
	binary.BigEndian.PutUint32(prelude[8:12], uint32(wire.MaxBody)+1)
	// No body follows: a reader that waited for one would block for ever,
	// and the test would time out instead of failing.
	stream := newWireStream(newAReader(prelude))
	_, err := stream.ReadFrame()
	if err == nil {
		t.Fatal("a frame over the bound was accepted")
	}
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("the reader waited for a body it should have refused: %v", err)
	}
	if !strings.Contains(err.Error(), "too large") {
		t.Fatalf("the refusal does not say the frame is too large: %v", err)
	}
	// Exactly the bound is a frame and not a refusal: the bound is
	// inclusive, and a body of MaxBody is a legal frame.
	frame := aFrame(t, wire.MaxBody)
	stream = newWireStream(newAReader(frame))
	got, err := stream.ReadFrame()
	if err != nil {
		t.Fatalf("a frame of exactly the bound was refused: %v", err)
	}
	if len(got) != len(frame) {
		t.Fatalf("the frame at the bound came back %d bytes, want %d", len(got), len(frame))
	}
}

// TestTwoWritersDoNotShareAFrame proves the one lock the writer has.
//
// Several streams of one tunnel write into the same connection -- every
// operator command, every response -- and two frames interleaved in one write
// are two frames nobody can read.  The test writes from several goroutines and
// reads the result back frame by frame: every frame has to be one of the
// frames that were written, and all of them have to come back.
func TestTwoWritersDoNotShareAFrame(t *testing.T) {
	var buf safeBuffer
	stream := newWireStream(&buf)
	const writers, each = 8, 25
	frames := make([][]byte, writers)
	for i := range frames {
		frames[i] = aFrame(t, 32+i)
		// The frames differ in length so that an interleaving would be
		// a length that does not match any of them.
		frames[i][wire.PreludeLen+wire.NonceLen] = byte(i)
	}
	done := make(chan struct{})
	for w := 0; w < writers; w++ {
		go func(w int) {
			defer func() { done <- struct{}{} }()
			for i := 0; i < each; i++ {
				if err := stream.WriteFrame(frames[w]); err != nil {
					return
				}
			}
		}(w)
	}
	for w := 0; w < writers; w++ {
		<-done
	}
	reader := newWireStream(newAReader(buf.Bytes()))
	seen := map[string]int{}
	for {
		got, err := reader.ReadFrame()
		if err != nil {
			break
		}
		key := string(got)
		matched := false
		for _, want := range frames {
			if bytes.Equal(got, want) {
				matched = true
				break
			}
		}
		if !matched {
			t.Fatalf("a frame of %d bytes is not one that was written", len(got))
		}
		seen[key]++
	}
	if len(seen) != writers {
		t.Fatalf("%d of %d writers lost every frame", writers-len(seen), writers)
	}
	total := 0
	for _, n := range seen {
		total += n
		if n != each {
			t.Fatalf("a writer has %d frames, want %d", n, each)
		}
	}
	if total != writers*each {
		t.Fatalf("the stream holds %d frames, want %d", total, writers*each)
	}
}

// aReader is a read-only source with a writer that refuses: the reader of a
// stream never writes, and newWireStream wants both halves.
type aReader struct{ r *bytes.Reader }

func newAReader(raw []byte) *aReader           { return &aReader{r: bytes.NewReader(raw)} }
func (a *aReader) Read(p []byte) (int, error)  { return a.r.Read(p) }
func (a *aReader) Write(p []byte) (int, error) { return 0, errors.New("read only") }

// safeBuffer is a bytes.Buffer two goroutines may write and the test may read.
type safeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *safeBuffer) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Read(p)
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *safeBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]byte(nil), b.buf.Bytes()...)
}

// TestThePeerConstantsAreTheProtocol proves the numbers the peer link shares
// with the rest of the protocol.
//
// The frame format is duplicated here because the dependency cannot point the
// other way.  A change to the prelude in wire that is not made here would make
// the server and a chained beacon speak two formats; the test reads the
// numbers out of wire, so the duplication is checked and not assumed.
func TestThePeerConstantsAreTheProtocol(t *testing.T) {
	if PeerMaxFrame != 4096 {
		t.Fatalf("the handshake frame bound is %d", PeerMaxFrame)
	}
	if PeerID != "umbra-server" {
		t.Fatalf("the identity of the server on a peer link is %q", PeerID)
	}
	// A hello over the bound is refused before it is read, so the bound
	// has to be at least what a hello is: an identity, two keys, a nonce
	// and a tag.
	hello := PeerHello{ID: PeerID, Pub: make([]byte, 32), Nonce: make([]byte, 24), MAC: make([]byte, 32)}
	if got := len(hello.ID) + len(hello.Pub) + len(hello.Nonce) + len(hello.MAC); got >= PeerMaxFrame {
		t.Fatalf("a hello of %d bytes does not fit the bound of %d", got, PeerMaxFrame)
	}
	// And the prelude is the one this file reads: twelve bytes, a length at
	// the eighth, and the sizes of the nonce and the tag behind it.
	if wire.PreludeLen != 12 || wire.NonceLen != 12 || wire.TagLen != 16 {
		t.Fatalf("the prelude is %d+%d+%d bytes", wire.PreludeLen, wire.NonceLen, wire.TagLen)
	}
	if got := wire.FrameLen(0); got != wire.PreludeLen+wire.NonceLen+wire.TagLen {
		t.Fatalf("the length of an empty frame is %d", got)
	}
}

// aSlowWriter is a writer that can be held: the test stops it inside a write
// and watches whether the next frame waits.
type aSlowWriter struct {
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	buf     bytes.Buffer
}

func newASlowWriter() *aSlowWriter {
	return &aSlowWriter{entered: make(chan struct{}), release: make(chan struct{})}
}

func (w *aSlowWriter) Write(p []byte) (int, error) {
	first := false
	w.once.Do(func() { first = true })
	if first {
		close(w.entered)
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *aSlowWriter) Read(p []byte) (int, error) { return 0, io.EOF }

// TestASecondFrameWaitsForTheFirst proves that WriteFrame is one critical
// section, from the outside.
//
// Two goroutines of one tunnel write into one connection: an operator's
// command and a response of the beacon.  If the two writes were allowed to
// interleave, the connection would hold two half-frames and the peer would
// never line up again -- and the race detector cannot see it, because the
// interleaving is legal for the writer and fatal for the format.
//
// The test holds the first write inside the writer and asks whether the second
// one has entered: with the lock it has not, without it the writer is entered
// twice.
func TestASecondFrameWaitsForTheFirst(t *testing.T) {
	slow := newASlowWriter()
	stream := newWireStream(slow)
	first := aFrame(t, 8)
	second := aFrame(t, 16)

	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = stream.WriteFrame(first)
	}()
	select {
	case <-slow.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write never reached the writer")
	}

	// The first write is now inside the writer and cannot finish.  A
	// second one must not get there.
	secondDone := make(chan struct{})
	go func() {
		defer close(secondDone)
		_ = stream.WriteFrame(second)
	}()
	select {
	case <-secondDone:
		t.Fatal("a second frame was written while the first one was still in the writer")
	case <-time.After(100 * time.Millisecond):
		// It waited, which is what the lock is for.
	}
	close(slow.release)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the first write did not finish after it was released")
	}
	select {
	case <-secondDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the second write never finished")
	}
	// And the stream holds both frames, whole and in one order.
	reader := newWireStream(newAReader(slow.buf.Bytes()))
	gotFirst, err := reader.ReadFrame()
	if err != nil {
		t.Fatalf("the first frame: %v", err)
	}
	gotSecond, err := reader.ReadFrame()
	if err != nil {
		t.Fatalf("the second frame: %v", err)
	}
	if len(gotFirst) != len(first) || len(gotSecond) != len(second) {
		t.Fatalf("the frames came back as %d and %d bytes", len(gotFirst), len(gotSecond))
	}
}
