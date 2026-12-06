package pivot

// The peer link had no test at all, and it is the part of the pivot that carries
// other people's traffic between two machines.
//
// It is a handshake and then a session: two beacons, or the server and a beacon,
// prove to each other that they hold the pre-shared key, exchange X25519 halves,
// mix the shared secret with that key, and then speak the normal umbra frames
// over the same stream.  None of that needs a network: a net.Pipe is two
// io.ReadWriter ends, and the handshake takes an io.ReadWriter.

import (
	"bytes"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/session"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

var pskForTest = []byte("0123456789abcdef0123456789abcdef")

// handshake runs the two sides of a peer link over one pipe.
func handshake(t *testing.T, clientPSK, serverPSK []byte) (*session.Session, *session.Session, error) {
	t.Helper()
	c, s := net.Pipe()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_ = s.SetDeadline(time.Now().Add(5 * time.Second))
	type result struct {
		sess *session.Session
		err  error
	}
	done := make(chan result, 1)
	go func() {
		sess, err := peerAccept(s, serverPSK, "the-responder")
		done <- result{sess, err}
	}()
	clientSess, clientErr := peerDial(c, clientPSK, "the-initiator")
	answer := <-done
	if clientErr != nil {
		return nil, nil, clientErr
	}
	if answer.err != nil {
		return nil, nil, answer.err
	}
	return clientSess, answer.sess, nil
}

// TestTheTwoSidesOfAPeerLinkAgree is the whole point: two ends that hold the same
// key come out of the handshake with sessions that can read each other, in both
// directions.  A link that only worked one way would pass half of this test.
func TestTheTwoSidesOfAPeerLinkAgree(t *testing.T) {
	client, server, err := handshake(t, pskForTest, pskForTest)
	if err != nil {
		t.Fatalf("the handshake: %v", err)
	}
	for _, dir := range []struct {
		name    string
		from    *session.Session
		to      *session.Session
		payload string
	}{
		{"the initiator", client, server, "hello"},
		{"the responder", server, client, "back"},
	} {
		frame, err := dir.from.Encrypt(wire.MsgTunnelData,
			upk.Map{"stream": "s-1", "data": []byte(dir.payload)})
		if err != nil {
			t.Fatalf("%s could not seal: %v", dir.name, err)
		}
		msgType, body, err := dir.to.OpenMessage(frame)
		if err != nil {
			t.Fatalf("%s's frame does not open: %v", dir.name, err)
		}
		if msgType != wire.MsgTunnelData {
			t.Fatalf("the frame type: %d", msgType)
		}
		if got, _ := body["data"].([]byte); string(got) != dir.payload {
			t.Fatalf("the payload: %q", got)
		}
	}
}

// TestADifferentKeyDoesNotHandshake: the link is only as good as the key both
// sides already hold, and a wrong key has to fail before any traffic moves.
func TestADifferentKeyDoesNotHandshake(t *testing.T) {
	other := []byte("ffffffffffffffffffffffffffffffff")
	_, _, err := handshake(t, pskForTest, other)
	if err == nil {
		t.Fatal("two different keys made a link")
	}
	// The responder refuses the hello's tag; the initiator sees the stream
	// close.  Either message is a refusal, and neither may be silence.
	if !strings.Contains(err.Error(), "authenticate") &&
		!strings.Contains(err.Error(), "EOF") &&
		!strings.Contains(err.Error(), "closed") {
		t.Fatalf("the error does not say the peer was refused: %v", err)
	}
}

// TestTheTagIsOverTheFields, not only over the key.
//
// PeerHelloMAC binds the identity, the public half and the nonce.  A tag that
// left one of them out would let an attacker take a hello it had seen and put its
// own public half in it: the responder would answer the attacker's key, and the
// attacker would be the peer.  This test changes one field at a time.
func TestTheTagIsOverTheFields(t *testing.T) {
	pub := bytes.Repeat([]byte{1}, 32)
	nonce := bytes.Repeat([]byte{2}, 16)
	base := PeerHelloMAC(pskForTest, "beacon-1", pub, nonce)
	if len(base) != 32 {
		t.Fatalf("the tag is %d bytes", len(base))
	}
	changed := []struct {
		name string
		tag  []byte
	}{
		{"another id", PeerHelloMAC(pskForTest, "beacon-2", pub, nonce)},
		{"another public half", PeerHelloMAC(pskForTest, "beacon-1", bytes.Repeat([]byte{9}, 32), nonce)},
		{"another nonce", PeerHelloMAC(pskForTest, "beacon-1", pub, bytes.Repeat([]byte{7}, 16))},
		{"another key", PeerHelloMAC([]byte("ffffffffffffffffffffffffffffffff"), "beacon-1", pub, nonce)},
	}
	for _, c := range changed {
		if bytes.Equal(base, c.tag) {
			t.Errorf("%s gives the same tag", c.name)
		}
	}
	if !bytes.Equal(base, PeerHelloMAC(pskForTest, "beacon-1", pub, nonce)) {
		t.Fatal("the tag is not deterministic")
	}
}

// TestTheAckCoversBothHellos: the answer's tag binds the whole transcript, so a
// recorded answer cannot be replayed into another link.
func TestTheAckCoversBothHellos(t *testing.T) {
	hello := PeerHello{ID: "beacon-1", Pub: bytes.Repeat([]byte{1}, 32),
		Nonce: bytes.Repeat([]byte{2}, 16)}
	ack := PeerHello{ID: PeerID, Pub: bytes.Repeat([]byte{3}, 32),
		Nonce: bytes.Repeat([]byte{4}, 16)}
	base := PeerAckMAC(pskForTest, hello, ack)

	if bytes.Equal(base, PeerAckMAC(pskForTest,
		PeerHello{ID: "beacon-2", Pub: hello.Pub, Nonce: hello.Nonce}, ack)) {
		t.Error("the ack does not bind the hello it answers")
	}
	if bytes.Equal(base, PeerAckMAC(pskForTest, hello,
		PeerHello{ID: PeerID, Pub: bytes.Repeat([]byte{5}, 32), Nonce: ack.Nonce})) {
		t.Error("the ack does not bind the answer's public half")
	}
	if bytes.Equal(base, PeerAckMAC(pskForTest, hello,
		PeerHello{ID: PeerID, Pub: ack.Pub, Nonce: bytes.Repeat([]byte{6}, 16)})) {
		t.Error("the ack does not bind the answer's nonce")
	}
	// And the hello and the ack carry different labels, so a hello tag is
	// never a valid ack tag.
	if bytes.Equal(PeerHelloMAC(pskForTest, hello.ID, hello.Pub, hello.Nonce), base) {
		t.Error("the hello and the ack share one label")
	}
}

// TestAMalformedHelloIsRefused, field by field.
func TestAMalformedHelloIsRefused(t *testing.T) {
	pub := bytes.Repeat([]byte{1}, 32)
	nonce := bytes.Repeat([]byte{2}, 16)
	mac := bytes.Repeat([]byte{3}, 32)
	good := upk.Map{"id": "beacon-1", "pub": pub, "nonce": nonce, "mac": mac}
	if _, err := peerHello(good); err != nil {
		t.Fatalf("a good hello was refused: %v", err)
	}
	broken := []upk.Map{
		{"id": "", "pub": pub, "nonce": nonce, "mac": mac},
		{"id": "beacon-1", "pub": []byte{1}, "nonce": nonce, "mac": mac},
		{"id": "beacon-1", "pub": pub, "nonce": []byte{2}, "mac": mac},
		{"id": "beacon-1", "pub": pub, "nonce": nonce, "mac": []byte{3}},
		{"id": "beacon-1", "pub": pub, "nonce": nonce},
		{"pub": pub, "nonce": nonce, "mac": mac},
		{"id": 7, "pub": pub, "nonce": nonce, "mac": mac},
	}
	for i, m := range broken {
		if _, err := peerHello(m); err == nil {
			t.Errorf("a malformed hello was accepted: %d %v", i, m)
		}
	}
}

// TestAHandshakeMessageHasABound.  The size in the prelude is a number the other
// side chose; a peer that says "four gigabytes" makes the reader allocate them
// before it has authenticated anything.
func TestAHandshakeMessageHasABound(t *testing.T) {
	for _, size := range []uint32{0, PeerMaxFrame + 1, 0xffffffff} {
		head := []byte{byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}
		if _, err := peerRead(bytes.NewReader(head)); err == nil {
			t.Errorf("a %d-byte hello was accepted", size)
		}
	}
	// A real one is read back whole.
	var buf bytes.Buffer
	want := upk.Map{"id": "b-1", "pub": bytes.Repeat([]byte{1}, 32),
		"nonce": bytes.Repeat([]byte{2}, 16), "mac": bytes.Repeat([]byte{3}, 32)}
	if err := peerWrite(&buf, want); err != nil {
		t.Fatalf("writing a hello: %v", err)
	}
	got, err := peerRead(&buf)
	if err != nil {
		t.Fatalf("reading a hello: %v", err)
	}
	if got["id"] != "b-1" {
		t.Fatalf("the hello that came back: %v", got)
	}
	// A message that is not a map is not a hello.
	payload, err := upk.Encode([]any{"not", "a", "map"})
	if err != nil {
		t.Fatal(err)
	}
	var notAMap bytes.Buffer
	notAMap.Write([]byte{byte(len(payload) >> 24), byte(len(payload) >> 16),
		byte(len(payload) >> 8), byte(len(payload))})
	notAMap.Write(payload)
	if _, err := peerRead(&notAMap); err == nil {
		t.Fatal("a list was accepted as a hello")
	}
}

// TestTheHandshakeEndsWhenTheStreamEnds: a peer that hangs up in the middle is an
// error and not a wait.
func TestTheHandshakeEndsWhenTheStreamEnds(t *testing.T) {
	r, w := net.Pipe()
	_ = r.SetDeadline(time.Now().Add(2 * time.Second))
	done := make(chan error, 1)
	go func() {
		_, err := peerAccept(r, pskForTest, "the-responder")
		done <- err
	}()
	w.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a closed stream was a successful handshake")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the responder is waiting on a stream the other side closed")
	}
}

// TestThePeerSessionStopsOnABadRekey.  A seed of the wrong size is not a rekey,
// it is a peer that is confused, and the link is dropped rather than kept on a
// key the other side no longer uses.  Building a peerSession needs a stream and a
// goroutine, so the rule is read from the source: it is one branch, and a change
// that relaxed it would be a change to the threat model.
func TestThePeerSessionStopsOnABadRekey(t *testing.T) {
	src := readPivotSource(t, "peer.go")
	if !strings.Contains(src, "len(seed) != 32") {
		t.Fatal("the rekey no longer checks the length of the seed")
	}
	if !strings.Contains(src, "ps.shutdown()") {
		t.Fatal("a bad rekey no longer drops the link")
	}
}

// TestTheFramesOfTheWireStream are the umbra frames the handshake leaves behind.
// The pivot package writes them by hand because it cannot import the link
// package, so the format is worth pinning.
func TestTheFramesOfTheWireStream(t *testing.T) {
	prk, km, err := crypt.DeriveSession(bytes.Repeat([]byte{5}, 32),
		bytes.Repeat([]byte{3}, 16), bytes.Repeat([]byte{4}, 16))
	if err != nil {
		t.Fatal(err)
	}
	_, kmOther, err := crypt.DeriveSession(bytes.Repeat([]byte{5}, 32),
		bytes.Repeat([]byte{3}, 16), bytes.Repeat([]byte{4}, 16))
	if err != nil {
		t.Fatal(err)
	}
	sender, err := session.New(wire.SuiteAES256GCM, km, false, false, prk)
	if err != nil {
		t.Fatal(err)
	}
	receiver, err := session.New(wire.SuiteAES256GCM, kmOther, true, false, prk)
	if err != nil {
		t.Fatal(err)
	}
	frame, err := sender.Encrypt(wire.MsgTunnelData, upk.Map{"stream": "s-1"})
	if err != nil {
		t.Fatal(err)
	}
	msgType, body, err := receiver.OpenMessage(frame)
	if err != nil {
		t.Fatalf("the frame does not open on the other side: %v", err)
	}
	if msgType != wire.MsgTunnelData || body["stream"] != "s-1" {
		t.Fatalf("the frame came back as %d %v", msgType, body)
	}
	// A frame that is sent twice is refused the second time: a relayed frame
	// is not a new message.
	if _, _, err := receiver.OpenMessage(frame); err == nil {
		t.Fatal("the same frame opened twice")
	}
}

// readPivotSource reads one file of the package, for the rules that need a live
// stream to exercise.
func readPivotSource(t *testing.T, name string) string {
	t.Helper()
	content, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("reading %s: %v", name, err)
	}
	return string(content)
}
