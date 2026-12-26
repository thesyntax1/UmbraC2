package beacon

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The tunnel connection is a byte stream over DNS queries, and these
// tests pin the stream contract the handshake above it relies on: what
// is Written goes out in queries, what the answers carry comes back from
// Read, and a tunnel that never answers fails on the deadline instead of
// holding the cycle open.

type fakeCarrier struct {
	answers [][]byte
	queries [][]byte
	err     error
}

func (f *fakeCarrier) exchange(query []byte) ([]byte, error) {
	f.queries = append(f.queries, append([]byte(nil), query...))
	if f.err != nil {
		return nil, f.err
	}
	if len(f.answers) == 0 {
		return emptyDNSAnswer(), nil
	}
	answer := f.answers[0]
	f.answers = f.answers[1:]
	return answer, nil
}

// dohAnswerWire builds a TXT answer carrying the given texts, one record
// each, the way the tunnel server builds it.
func dohAnswerWire(texts ...string) []byte {
	out := make([]byte, 0, 64)
	var word [2]byte
	put := func(v uint16) {
		binary.BigEndian.PutUint16(word[:], v)
		out = append(out, word[:]...)
	}
	put(0)
	put(0x8180)
	put(1)
	put(uint16(len(texts)))
	put(0)
	put(0)
	for _, label := range []string{"00000000", "-", "x", "tunnel", "example"} {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0)
	put(16)
	put(1)
	for _, text := range texts {
		out = append(out, 0xc0, 0x0c)
		put(16)
		put(1)
		// TTL is four bytes in a resource record, not two.
		out = append(out, 0, 0, 0, 60)
		put(uint16(len(text) + 1))
		out = append(out, byte(len(text)))
		out = append(out, text...)
	}
	return out
}

func emptyDNSAnswer() []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[4:6], 1) // one question, no answers
	for _, label := range []string{"00000000", "-", "x", "tunnel", "example"} {
		out = append(out, byte(len(label)))
		out = append(out, label...)
	}
	out = append(out, 0, 0, 16, 0, 1)
	return out
}

func TestTunnelConnCarriesAStream(t *testing.T) {
	serverFrame := []byte{0, 0, 0, 3, 'b', 'y', 'e'}
	fake := &fakeCarrier{answers: [][]byte{
		dohAnswerWire(strings.ToLower(dohB32.EncodeToString(serverFrame))),
	}}
	conn := newDoHConn(fake, "tunnel.example.com", "agent-doh-1", time.Second)
	conn.pollDelay = time.Millisecond
	// a deadline, so a broken answer fails the test instead of
	// hanging it: the loop would otherwise poll the empty answers
	// forever
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	// what a socket Write would carry: a length-prefixed frame
	if _, err := conn.Write([]byte{0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'}); err != nil {
		t.Fatalf("write: %v", err)
	}

	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !bytes.Equal(buf[:n], serverFrame) {
		t.Fatalf("read back %v, want the server's frame bytes %v", buf[:n], serverFrame)
	}

	// the query that went out carried the written bytes as its chunk,
	// under the agent's label and the tunnel domain
	if len(fake.queries) != 1 {
		t.Fatalf("%d queries went out, want 1", len(fake.queries))
	}
	chunkLabel := strings.ToLower(dohB32.EncodeToString([]byte{0, 0, 0, 5, 'h', 'e', 'l', 'l', 'o'}))
	if !bytes.Contains(fake.queries[0], []byte(chunkLabel)) {
		t.Fatal("the query does not carry the written chunk")
	}
	if !bytes.Contains(fake.queries[0], []byte("tunnel.example.com"[0:6])) {
		t.Fatal("the query is not under the tunnel domain")
	}
}

func TestTunnelConnReadHonoursTheDeadline(t *testing.T) {
	fake := &fakeCarrier{} // every answer is empty: the tunnel says nothing
	conn := newDoHConn(fake, "tunnel.example.com", "agent-doh-1", time.Second)
	conn.pollDelay = time.Millisecond
	if err := conn.SetDeadline(time.Now().Add(90 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	_, err := conn.Read(make([]byte, 8))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read error %v, want a deadline expiry", err)
	}
}

func TestTunnelConnPollFailureFailsTheRead(t *testing.T) {
	fake := &fakeCarrier{err: errors.New("resolver unreachable")}
	conn := newDoHConn(fake, "tunnel.example.com", "agent-doh-1", time.Second)
	_, err := conn.Read(make([]byte, 8))
	if err == nil {
		t.Fatal("a failed exchange read without an error")
	}
}

func TestParseTXTTxtsReadsEveryRecord(t *testing.T) {
	wire := dohAnswerWire("AAAA", "BBBB")
	texts := parseTXTTxts(wire)
	if len(texts) != 2 || texts[0] != "AAAA" || texts[1] != "BBBB" {
		t.Fatalf("texts %v, want [AAAA BBBB]", texts)
	}
	if got := parseTXTTxts(emptyDNSAnswer()); len(got) != 0 {
		t.Fatalf("an empty answer carried %v", got)
	}
	if got := parseTXTTxts([]byte{1, 2, 3}); len(got) != 0 {
		t.Fatalf("a truncated answer carried %v", got)
	}
}

func TestBuildDNSQueryShape(t *testing.T) {
	query := buildDNSQuery(0x1234, "0000000a.abc.x.tunnel.example.com")
	if binary.BigEndian.Uint16(query[0:2]) != 0x1234 {
		t.Fatalf("id %04x, want 1234", binary.BigEndian.Uint16(query[0:2]))
	}
	if binary.BigEndian.Uint16(query[4:6]) != 1 {
		t.Fatal("QDCOUNT is not 1")
	}
	if !bytes.Contains(query, []byte("tunnel")) {
		t.Fatal("the name is missing from the query")
	}
	// the last four bytes are qtype TXT, qclass IN
	if binary.BigEndian.Uint16(query[len(query)-4:len(query)-2]) != 16 ||
		binary.BigEndian.Uint16(query[len(query)-2:]) != 1 {
		t.Fatal("the question is not TXT/IN")
	}
}

// TestTunnelConnIsANetConn pins the interface the beacon cycle consumes:
// a tunnel connection must satisfy net.Conn like a socket does.
func TestTunnelConnIsANetConn(t *testing.T) {
	var _ net.Conn = newDoHConn(&fakeCarrier{}, "tunnel.example.com", "a", time.Second)
	var _ io.Reader = newDoHConn(&fakeCarrier{}, "tunnel.example.com", "a", time.Second)
}
