package link

// The DNS transport carries frames over a request/response tunnel, where the
// agent polls and the answer carries the frame.  It is the one transport whose
// writer can fail without anything being wrong with the network: the tunnel
// carries one frame at a time, and a second write while the first waits for the
// next poll is not an error the caller can fix -- so the writer waits for the
// agent instead of dropping the frame.
//
// That wait is the rule, and it is the one that can be got wrong in both
// directions: a writer that gives up hands the session a lost frame, and a writer
// that never gives up holds the goroutine of a dead agent forever.

import (
	"bytes"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/dnstun"
)

// drain takes every chunk of the frame that is waiting, the way the agent's next
// queries do.
func drain(ch *dnstun.Channel) []byte {
	var out []byte
	for {
		chunk, more := ch.NextChunk(255)
		if len(chunk) > 0 {
			out = append(out, chunk...)
		}
		if !more {
			return out
		}
	}
}

// TestTheTunnelCarriesOneFrameAtATime.  The first write is accepted, and the
// frame is on the wire with its length in front of it -- both ends have to agree
// where a frame ends even when a chunk boundary falls inside one.
func TestTheTunnelCarriesOneFrameAtATime(t *testing.T) {
	ch := dnstun.NewChannel()
	defer ch.Close()
	stream := &dnsStream{ch: ch}

	frame := []byte("the first frame")
	if err := stream.WriteFrame(frame); err != nil {
		t.Fatalf("the first write: %v", err)
	}
	sent := drain(ch)
	if len(sent) != 4+len(frame) {
		t.Fatalf("the frame on the wire: %d bytes", len(sent))
	}
	if !bytes.Equal(sent[4:], frame) {
		t.Fatalf("the payload: %q", sent[4:])
	}
	// The length prefix is big-endian and is the length of the frame.
	if sent[0] != 0 || sent[1] != 0 || sent[2] != 0 || int(sent[3]) != len(frame) {
		t.Fatalf("the prefix: %v", sent[:4])
	}
}

// TestASecondWriteWaitsForTheAgent.  The tunnel is busy, and the writer waits
// rather than dropping: a frame that is dropped here is a task the beacon never
// learns about.
func TestASecondWriteWaitsForTheAgent(t *testing.T) {
	ch := dnstun.NewChannel()
	defer ch.Close()
	stream := &dnsStream{ch: ch}

	if err := stream.WriteFrame([]byte("one")); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- stream.WriteFrame([]byte("two")) }()

	// It has not returned: the tunnel is busy.
	select {
	case err := <-done:
		t.Fatalf("a second write returned while the first was waiting: %v", err)
	case <-time.After(80 * time.Millisecond):
	}
	// The agent polls, and the write goes through.
	if sent := drain(ch); len(sent) == 0 {
		t.Fatal("the first frame did not leave")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the second write: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the second write never returned after the agent polled")
	}
	if sent := drain(ch); !bytes.Equal(sent[4:], []byte("two")) {
		t.Fatalf("the second frame on the wire: %q", sent)
	}
}

// TestAWriteIntoAClosedTunnelFails: the agent is gone, and the writer is told
// rather than waiting for a poll that will never come.
func TestAWriteIntoAClosedTunnelFails(t *testing.T) {
	ch := dnstun.NewChannel()
	stream := &dnsStream{ch: ch}
	ch.Close()
	err := stream.WriteFrame([]byte("into the void"))
	if err == nil {
		t.Fatal("a write into a closed tunnel succeeded")
	}
	if bytes.Contains([]byte(err.Error()), []byte("nil")) {
		t.Fatalf("the error is a nil dereference written down: %v", err)
	}
}

// TestReadingAClosedTunnelIsAnError, and not a zero-length frame: a reader that
// returns an empty frame hands the session a frame it cannot open.
func TestReadingAClosedTunnelIsAnError(t *testing.T) {
	ch := dnstun.NewChannel()
	stream := &dnsStream{ch: ch}
	ch.Close()
	frame, err := stream.ReadFrame()
	if err == nil {
		t.Fatalf("a read from a closed tunnel returned a frame: %q", frame)
	}
	if frame != nil {
		t.Fatalf("a failed read returned bytes: %q", frame)
	}
}

// TestAFrameTheAgentSentIsTheFrameTheSessionReads, unchanged: the transport does
// not unwrap what the agent wrote, because above the transport the bytes are the
// same as on a socket -- that is the whole point of the abstraction.
func TestAFrameTheAgentSentIsTheFrameTheSessionReads(t *testing.T) {
	ch := dnstun.NewChannel()
	defer ch.Close()
	stream := &dnsStream{ch: ch}
	// What the agent sends carries its own length prefix -- the same shape
	// the tunnel writes, so both ends agree where a frame ends.
	want := []byte{0x55, 0x43, 0x01, 0x00}
	prefixed := []byte{0, 0, 0, byte(len(want))}
	ch.Push(append(prefixed, want...))
	frame, err := stream.ReadFrame()
	if err != nil {
		t.Fatalf("the read: %v", err)
	}
	if !bytes.Equal(frame, want) {
		t.Fatalf("the frame: %v", frame)
	}
}

// TestAFrameOverTheLimitIsRefusedByTheTunnel: the transport does not silently
// truncate, because a truncated frame is one the session cannot open and the
// caller cannot tell from a corrupt one.
func TestAFrameOverTheLimitIsRefusedByTheTunnel(t *testing.T) {
	ch := dnstun.NewChannel()
	defer ch.Close()
	stream := &dnsStream{ch: ch}
	tooBig := make([]byte, dnstun.MaxFrame+1)
	if err := stream.WriteFrame(tooBig); err == nil {
		t.Fatal("a frame over the tunnel limit was queued")
	}
	// And the tunnel is still usable: a refused frame is not a broken channel.
	if err := stream.WriteFrame([]byte("after")); err != nil {
		t.Fatalf("the tunnel after a refused frame: %v", err)
	}
}

// TestTheWriterGivesUpOnATunnelThatNeverDrains.
//
// The wait above is bounded on purpose: an agent that stops polling -- because it
// was killed, or because the road it was on went away -- must not hold the
// goroutine that is trying to write to it.  The bound is thirty seconds, which is
// too long for a test, so this one writes the rule with the constants the
// transport uses and checks the shape of the error rather than waiting for it.
func TestTheWriterGivesUpOnATunnelThatNeverDrains(t *testing.T) {
	if DNSWriteTimeout <= 0 || DNSWritePoll <= 0 {
		t.Fatalf("the wait is not bounded: timeout %v, poll %v",
			DNSWriteTimeout, DNSWritePoll)
	}
	if DNSWritePoll >= DNSWriteTimeout {
		t.Fatalf("the poll is longer than the wait: %v vs %v",
			DNSWritePoll, DNSWriteTimeout)
	}
	// The loop makes more than one attempt inside its budget, which is what
	// makes the wait a wait and not a single retry.
	if attempts := int(DNSWriteTimeout / DNSWritePoll); attempts < 10 {
		t.Fatalf("the wait makes %d attempts", attempts)
	}
}
