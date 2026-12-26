package dnstun

// The DNS tunnel had no test.  It is the one transport that is supposed to
// work when every port is closed, so it is also the one whose faults are
// hardest to notice from the outside: a tunnel that loses frames still looks
// like a tunnel that is quiet.
//
// These tests are built on one idea: **the tunnel is a stream, and a stream
// that loses a chunk is wrong even when every individual step "succeeds".**
// The reassembly buffer, the frame boundary, the one-frame-at-a-time rule and
// the query grammar are the four places a chunk can go missing, and each has
// a test below.
//
// The wire is checked against a second implementation.  `operator/umbra_cli/
// dns.py` is the reference the Python suite round-trips, `implant/rust/src/
// dns.rs` is what a beacon actually sends, and this file builds its queries
// byte by byte against the same table in the package comment.  The round trip
// below is what keeps the three from drifting apart quietly.

import (
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

// -- helpers -----------------------------------------------------------------

func testServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.Domain == "" {
		cfg.Domain = "tunnel.example.com"
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	return New(cfg, log)
}

// queryName builds the name an agent would ask for.
func queryName(seq uint64, chunk []byte, agent string, domain string) string {
	label := EmptyLabel
	if len(chunk) > 0 {
		label = strings.ToLower(encoding.EncodeToString(chunk))
	}
	return fmt.Sprintf("%08x.%s.%s.%s", seq, label,
		strings.ToLower(encoding.EncodeToString([]byte(agent))), domain)
}

// buildQuery builds a raw DNS query for a name: one question, TXT.
func buildQuery(id uint16, name string) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], id)
	binary.BigEndian.PutUint16(out[4:6], 1) // one question
	out = append(out, encodeName(name)...)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], TypeTXT)
	binary.BigEndian.PutUint16(tail[2:4], classIN)
	return append(out, tail...)
}

// buildQueryEDNS is buildQuery with an EDNS OPT record advertising size.
func buildQueryEDNS(id uint16, name string, size uint16) []byte {
	out := buildQuery(id, name)
	binary.BigEndian.PutUint16(out[10:12], 1) // one additional
	out = append(out, 0)
	tail := make([]byte, 10)
	binary.BigEndian.PutUint16(tail[0:2], 41)
	binary.BigEndian.PutUint16(tail[2:4], size)
	return append(out, tail...)
}

// txts reads the TXT payloads back out of a response, refusing anything the
// server must not have written.
func txts(t *testing.T, response []byte) []string {
	t.Helper()
	if len(response) < 12 {
		t.Fatalf("the response is %d bytes, shorter than a header", len(response))
	}
	if binary.BigEndian.Uint16(response[2:4])&0x8000 == 0 {
		t.Fatal("the response does not set QR")
	}
	count := int(binary.BigEndian.Uint16(response[6:8]))
	// Skip the question: a name ending in a zero byte, then type and class.
	offset := 12
	for {
		if offset >= len(response) {
			t.Fatal("the question name runs past the response")
		}
		length := int(response[offset])
		offset++
		if length == 0 {
			break
		}
		offset += length
	}
	offset += 4
	var out []string
	for i := 0; i < count; i++ {
		// The owner name of every answer is a compression pointer to the
		// question, two bytes; the fixed part after it is type, class,
		// ttl and rdlength.
		if offset+2 > len(response) || response[offset] != 0xC0 {
			t.Fatalf("answer %d does not start at the question's name", i)
		}
		offset += 2
		if offset+10 > len(response) {
			t.Fatalf("answer %d runs past the response", i)
		}
		typ := binary.BigEndian.Uint16(response[offset : offset+2])
		if typ != TypeTXT {
			t.Errorf("answer %d has type %d, want TXT", i, typ)
		}
		offset += 8
		rdlen := int(binary.BigEndian.Uint16(response[offset : offset+2]))
		offset += 2
		if offset+rdlen > len(response) {
			t.Fatalf("answer %d has a length the response cannot hold", i)
		}
		if rdlen < 1 {
			t.Fatalf("answer %d has an empty rdata", i)
		}
		inner := int(response[offset])
		if inner+1 != rdlen {
			t.Fatalf("answer %d: the TXT string says %d bytes, rdata is %d", i, inner, rdlen)
		}
		out = append(out, string(response[offset+1:offset+rdlen]))
		offset += rdlen
	}
	return out
}

// decoding is the test-side decoder: the package's `encoding` is upper case
// and a label travels lower case.
func decoding(t *testing.T, labels []string) []byte {
	t.Helper()
	var out []byte
	for _, label := range labels {
		raw, err := base32.StdEncoding.WithPadding(base32.NoPadding).
			DecodeString(strings.ToUpper(label))
		if err != nil {
			t.Fatalf("a TXT payload is not base32: %q: %v", label, err)
		}
		out = append(out, raw...)
	}
	return out
}

// -- the reassembly buffer ---------------------------------------------------

// TestAFrameReassemblesAcrossChunks is the floor of the inbound path: the
// agent's bytes arrive in pieces of whatever size the tunnel carries and have
// to come back out as the frame that was written.
func TestAFrameReassemblesAcrossChunks(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	payload := []byte("the frame the agent sent, longer than one label")
	prefixed := make([]byte, 4+len(payload))
	binary.BigEndian.PutUint32(prefixed[:4], uint32(len(payload)))
	copy(prefixed[4:], payload)

	for i := 0; i < len(prefixed); i += 7 {
		end := i + 7
		if end > len(prefixed) {
			end = len(prefixed)
		}
		ch.Push(prefixed[i:end])
	}
	frame, ok := ch.NextTimeout(time.Second)
	if !ok {
		t.Fatal("the frame never came out of the buffer")
	}
	if string(frame) != string(payload) {
		t.Fatalf("frame %q, want %q", frame, payload)
	}
}

// TestTwoFramesInOneChunkBothComeOut.  A query can carry the tail of one frame
// and the head of the next; dropping either is a lost task.
func TestTwoFramesInOneChunkBothComeOut(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	var blob []byte
	for _, payload := range [][]byte{[]byte("first"), []byte("second")} {
		head := make([]byte, 4)
		binary.BigEndian.PutUint32(head, uint32(len(payload)))
		blob = append(blob, head...)
		blob = append(blob, payload...)
	}
	ch.Push(blob)
	first, ok := ch.NextTimeout(time.Second)
	if !ok || string(first) != "first" {
		t.Fatalf("first frame: %q, found=%v", first, ok)
	}
	second, ok := ch.NextTimeout(time.Second)
	if !ok || string(second) != "second" {
		t.Fatalf("second frame: %q, found=%v", second, ok)
	}
}

// TestAnEmptyFrameIsNotAFrame.  A zero length prefix is either a stream that
// lost its place or a probe; both mean the buffer must be dropped, not
// carried into the next frame's length.
func TestAnEmptyFrameIsNotAFrame(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	ch.Push([]byte{0, 0, 0, 0, 'x', 'y'})
	if frame, ok := ch.NextTimeout(50 * time.Millisecond); ok {
		t.Fatalf("a zero length prefix produced the frame %q", frame)
	}
	// The buffer is dropped rather than left holding the tail: a stream that
	// is out of position cannot be repaired by waiting.
	ch.Push([]byte{0, 0, 0, 3, 'a', 'b', 'c'})
	frame, ok := ch.NextTimeout(time.Second)
	if !ok || string(frame) != "abc" {
		t.Fatalf("after the drop: %q, found=%v", frame, ok)
	}
}

// TestAFrameOverTheCapIsRefusedBeforeItIsAllocated.  The length is four bytes
// the agent chooses, so `make([]byte, size)` on it is an allocation an agent
// can ask for.  The cap has to be checked first.
func TestAFrameOverTheCapIsRefusedBeforeItIsAllocated(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, MaxFrame+1)
	ch.Push(head)
	if frame, ok := ch.NextTimeout(50 * time.Millisecond); ok {
		t.Fatalf("a frame over the cap came out: %d bytes", len(frame))
	}
}

// TestTheInboundBufferCannotGrowWithoutBound.
//
// The length prefix says how big the *next* frame is, so a frame is bounded by
// MaxFrame -- but only once four bytes are in.  Bytes that never complete a
// length prefix are appended to the buffer on every query, and nothing in the
// old code looked at their total: an agent could append three bytes per query
// forever, and the server's memory would grow at the agent's rate.  The bound
// now is the largest frame plus its prefix; past it the stream is dropped,
// because a stream that has announced a frame it never finished cannot be
// read correctly by waiting.
func TestTheInboundBufferCannotGrowWithoutBound(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	// Three bytes at a time never completes a length prefix, so the buffer
	// only ever grows.
	const pushes = 100_000 // 300 kB, past the 256 kB + 4 cap
	worst := 0
	for i := 0; i < pushes; i++ {
		ch.Push([]byte{0x00, 0x00, 0x01})
		ch.mu.Lock()
		if len(ch.inBuf) > worst {
			worst = len(ch.inBuf)
		}
		ch.mu.Unlock()
	}
	if worst > 4+MaxFrame {
		t.Fatalf("the reassembly buffer reached %d bytes, past the %d cap", worst, 4+MaxFrame)
	}
	ch.mu.Lock()
	held := len(ch.inBuf)
	ch.mu.Unlock()
	if held > 3*(pushes/2) {
		t.Fatalf("the buffer never dropped: %d bytes after %d pushes", held, pushes)
	}
}

// TestAChunkLargerThanALabelIsRefusedBeforeItIsBuffered.  One query carries
// one label, so a chunk larger than MaxChunk is not something an agent sent.
func TestAChunkLargerThanALabelIsRefusedBeforeItIsBuffered(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	ch.Push(make([]byte, MaxChunk+1))
	ch.mu.Lock()
	held := len(ch.inBuf)
	ch.mu.Unlock()
	if held != 0 {
		t.Fatalf("a chunk of %d bytes was buffered", held)
	}
}

// TestAChannelThatIsClosedDropsWhatArrives.  Push after Close must not write
// to a closed channel and must not panic.
func TestAChannelThatIsClosedDropsWhatArrives(t *testing.T) {
	ch := NewChannel()
	ch.Close()
	ch.Push([]byte{0, 0, 0, 1, 'x'})
	if _, ok := ch.NextTimeout(20 * time.Millisecond); ok {
		t.Fatal("a closed channel produced a frame")
	}
	if err := ch.Send([]byte("x")); err == nil {
		t.Fatal("Send on a closed channel returned nil")
	}
}

// -- the one frame at a time rule --------------------------------------------

// TestSendIsRefusedWhileAFrameWaits.  The tunnel carries one frame at a time;
// the second Send has to say so rather than overwrite the first, which would
// be a frame lost without an error anywhere.
func TestSendIsRefusedWhileAFrameWaits(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	if err := ch.Send([]byte("first")); err != nil {
		t.Fatalf("first send: %v", err)
	}
	if err := ch.Send([]byte("second")); err != ErrBusy {
		t.Fatalf("second send: %v, want ErrBusy", err)
	}
	// Drain the first, and the second is accepted.
	for {
		if _, ok := ch.NextChunk(MaxChunk); !ok {
			break
		}
	}
	if err := ch.Send([]byte("second")); err != nil {
		t.Fatalf("send after drain: %v", err)
	}
}

// TestAFrameOverTheCapIsRefusedBySend.
func TestAFrameOverTheCapIsRefusedBySend(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	if err := ch.Send(make([]byte, MaxFrame+1)); err == nil {
		t.Fatal("a frame over the cap was queued")
	}
}

// TestTheFrameComesOutInOrderAndExactlyOnce.  The length prefix is the part
// that has to survive chunking: a reader that gets the payload without it
// cannot find the frame boundary on the other side.
func TestTheFrameComesOutInOrderAndExactlyOnce(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	payload := []byte(strings.Repeat("umbra", 100))
	if err := ch.Send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	var got []byte
	for {
		chunk, ok := ch.NextChunk(32)
		if !ok {
			break
		}
		if len(chunk) > 32 {
			t.Fatalf("a chunk of %d bytes for a size of 32", len(chunk))
		}
		got = append(got, chunk...)
	}
	if len(got) != 4+len(payload) {
		t.Fatalf("the frame came out as %d bytes, want %d", len(got), 4+len(payload))
	}
	if binary.BigEndian.Uint32(got[:4]) != uint32(len(payload)) {
		t.Errorf("the length prefix is %d, want %d", binary.BigEndian.Uint32(got[:4]), len(payload))
	}
	if string(got[4:]) != string(payload) {
		t.Error("the payload did not survive the chunking")
	}
	if ch.Pending() {
		t.Error("the channel still says a frame is pending after it was drained")
	}
	// Nothing left: a further NextChunk has to say so, not return empty bytes
	// that a caller would encode as a chunk.
	if chunk, ok := ch.NextChunk(32); ok || len(chunk) != 0 {
		t.Fatalf("NextChunk on an empty channel: %q, %v", chunk, ok)
	}
}

// TestAChunkSizeIsClampedToTheLabelLimit.  A label is 63 bytes and base32
// grows by 8/5, so a chunk larger than MaxChunk cannot fit in one.
func TestAChunkSizeIsClampedToTheLabelLimit(t *testing.T) {
	ch := NewChannel()
	defer ch.Close()
	if err := ch.Send(make([]byte, 100)); err != nil {
		t.Fatalf("send: %v", err)
	}
	chunk, ok := ch.NextChunk(1000)
	if !ok {
		t.Fatal("no chunk")
	}
	if len(chunk) > MaxChunk {
		t.Fatalf("a chunk of %d bytes for a label limit of %d", len(chunk), MaxChunk)
	}
}

// -- the query grammar -------------------------------------------------------

// TestTheGrammarInThePackageCommentIsTheGrammarTheCodeAccepts.
//
// The format is written down three times -- in the package comment, in the
// beacon and in the Python reference -- and a server that reads a different
// field than the clients write is a tunnel that connects and then carries the
// wrong bytes.  This test builds the name from the comment and checks every
// field comes back.
func TestTheGrammarInThePackageCommentIsTheGrammarTheCodeAccepts(t *testing.T) {
	s := testServer(t, Config{})
	chunk := []byte("payload bytes")
	name := queryName(0x1234, chunk, "AG-1", "tunnel.example.com")
	agent, seq, gotChunk, ok := s.parseName(name)
	if !ok {
		t.Fatalf("the name from the package comment was refused: %q", name)
	}
	if agent != "AG-1" {
		t.Errorf("agent: want AG-1, got %q", agent)
	}
	if seq != 0x1234 {
		t.Errorf("seq: want 0x1234, got 0x%x", seq)
	}
	if string(gotChunk) != string(chunk) {
		t.Errorf("chunk: want %q, got %q", chunk, gotChunk)
	}
}

// TestAPollCarriesNoPayload.
func TestAPollCarriesNoPayload(t *testing.T) {
	s := testServer(t, Config{})
	_, _, chunk, ok := s.parseName(queryName(1, nil, "AG-1", "tunnel.example.com"))
	if !ok {
		t.Fatal("a poll was refused")
	}
	if len(chunk) != 0 {
		t.Fatalf("a poll carried %d bytes", len(chunk))
	}
}

// TestANameOutsideTheDomainIsNotForUs: the server is a resolver and other
// names on the same socket are not its business.  Answering them would make
// the tunnel a DNS cache it is not.
func TestANameOutsideTheDomainIsNotForUs(t *testing.T) {
	s := testServer(t, Config{Domain: "tunnel.example.com"})
	cases := []string{
		"example.com",
		"nottunnel.example.com",
		"tunnel.example.com.evil.example",
		"",
	}
	for _, name := range cases {
		if s.inDomain(name) {
			t.Errorf("%q was claimed as part of the tunnel domain", name)
		}
	}
	for _, name := range []string{"tunnel.example.com", "a.tunnel.example.com", "TUNNEL.Example.COM."} {
		if !s.inDomain(name) {
			t.Errorf("%q was not claimed as part of the tunnel domain", name)
		}
	}
}

// TestAnOversizedQueryNameIsRefused covers MaxName, which was declared and
// never read: a name is 255 bytes on the wire and a query that says otherwise
// is malformed, not merely large.
func TestAnOversizedQueryNameIsRefused(t *testing.T) {
	if _, _, _, err := parseQuery(buildQuery(1, strings.Repeat("aaaaaaaa.", 40)+"tunnel.example.com")); err == nil {
		t.Fatal("a 335-byte name was accepted")
	}
}

// TestALabelLongerThanTheFormatAllowsIsRefused covers MaxLabel.  The name is
// written by hand: the encoder refuses to produce a label this long, so a
// query that carries one has to be built byte by byte.
func TestALabelLongerThanTheFormatAllowsIsRefused(t *testing.T) {
	query := make([]byte, 12)
	binary.BigEndian.PutUint16(query[4:6], 1)
	query = append(query, 64) // a length of 64 sets the 0x40 bit
	query = append(query, bytesOf('a', 64)...)
	query = append(query, 0)
	query = append(query, 0, byte(TypeTXT), 0, byte(classIN))
	if _, _, _, err := parseQuery(query); err == nil {
		t.Fatal("a 64-byte label was accepted")
	}
}

// bytesOf is strings.Repeat for a byte, so the query above reads as bytes.
func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// TestAMalformedQueryIsRefusedNotAnswered.  The parser is the first thing a
// packet from the internet touches, so every one of these has to come back as
// an error and not as a panic or an answer.
func TestAMalformedQueryIsRefusedNotAnswered(t *testing.T) {
	valid := buildQuery(0x1234, "1.-.ag.tunnel.example.com")
	cases := map[string][]byte{
		"empty":            {},
		"short header":     valid[:11],
		"a response":       func() []byte { q := append([]byte(nil), valid...); q[2] |= 0x80; return q }(),
		"no question":      {0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0},
		"two questions":    {0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0},
		"compressed name":  {0, 1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0, 0x0C, 0, 16, 0, 1},
		"truncated label":  append(append([]byte{}, valid[:12]...), 63),
		"truncated name":   valid[:len(valid)-4],
		"no question tail": valid[:len(valid)-6],
	}
	for name, query := range cases {
		if _, _, _, err := parseQuery(query); err == nil {
			t.Errorf("%s: a malformed query was accepted", name)
		}
	}
}

// TestNoQueryMakesTheParserPanic.
func TestNoQueryMakesTheParserPanic(t *testing.T) {
	valid := buildQuery(0x1234, "1.-.ag.tunnel.example.com")
	check := func(query []byte, what string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s panicked: %v", what, r)
			}
		}()
		_, _, _, _ = parseQuery(query)
	}
	for i := 0; i < len(valid); i++ {
		for _, mask := range []byte{0x01, 0x80, 0xFF} {
			mutated := append([]byte(nil), valid...)
			mutated[i] ^= mask
			check(mutated, "a mutated query")
		}
	}
	for cut := 0; cut < len(valid); cut += 3 {
		check(valid[:cut], "a truncated query")
	}
}

// -- the question the answers have to satisfy --------------------------------

// TestTheAnswerEchoesTheQuestion.  An operator's resolver rejects an answer
// whose question is not the one that was asked, and an id that does not match
// is dropped before it is read -- so a tunnel whose answers are "valid DNS"
// but not this query's gets no traffic through.
func TestTheAnswerEchoesTheQuestion(t *testing.T) {
	s := testServer(t, Config{})
	name := queryName(7, []byte("hello"), "AG-7", "tunnel.example.com")
	query := buildQuery(0xBEEF, name)
	response := s.Handle(query)
	if response == nil {
		t.Fatal("a query for the tunnel was not answered")
	}
	if binary.BigEndian.Uint16(response[0:2]) != 0xBEEF {
		t.Errorf("the answer has id %d, want %d", binary.BigEndian.Uint16(response[0:2]), 0xBEEF)
	}
	if binary.BigEndian.Uint16(response[4:6]) != 1 {
		t.Errorf("the answer does not echo one question")
	}
	// The question name has to come back byte for byte.
	var gotName []byte
	offset := 12
	for {
		length := int(response[offset])
		gotName = append(gotName, response[offset:offset+1+length]...)
		offset += 1 + length
		if length == 0 {
			break
		}
	}
	want := encodeName(name)
	if string(gotName) != string(want) {
		t.Errorf("the question name is %q, want %q", gotName, want)
	}
	if qtype := binary.BigEndian.Uint16(response[offset : offset+2]); qtype != TypeTXT {
		t.Errorf("the question type is %d, want TXT", qtype)
	}
}

// TestTheAnswerCarriesTheQueuedFrame is the round trip through the server: a
// frame queued on the agent's channel comes back out of the next query, with
// its length prefix intact and split the way the labels say.
func TestTheAnswerCarriesTheQueuedFrame(t *testing.T) {
	s := testServer(t, Config{})
	payload := []byte(strings.Repeat("frame", 60))
	ch := s.Channel("AG-1")
	if err := ch.Send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	// One query carries at most MaxRecords chunks; a frame this size needs
	// several queries to drain.
	var got []byte
	for i := 0; i < 20 && len(got) < 4+len(payload); i++ {
		response := s.Handle(buildQuery(uint16(i), queryName(uint64(i), nil, "AG-1", "tunnel.example.com")))
		if response == nil {
			t.Fatal("a poll of a known agent was not answered")
		}
		got = append(got, decoding(t, txts(t, response))...)
	}
	if len(got) != 4+len(payload) {
		t.Fatalf("the frame came back as %d bytes, want %d", len(got), 4+len(payload))
	}
	if binary.BigEndian.Uint32(got[:4]) != uint32(len(payload)) {
		t.Errorf("length prefix %d, want %d", binary.BigEndian.Uint32(got[:4]), len(payload))
	}
	if string(got[4:]) != string(payload) {
		t.Error("the payload did not survive the round trip")
	}
}

// TestAnAnswerIsBoundedByMaxRecordsAndTheLabelSize.  Both are wire limits:
// eight TXT records of 32 bytes each is what a resolver will carry back, and
// every label has to stay inside 63 bytes.
func TestAnAnswerIsBoundedByMaxRecordsAndTheLabelSize(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")
	if err := ch.Send(make([]byte, 4000)); err != nil {
		t.Fatalf("send: %v", err)
	}
	response := s.Handle(buildQuery(1, queryName(1, nil, "AG-1", "tunnel.example.com")))
	records := txts(t, response)
	if len(records) > MaxRecords {
		t.Fatalf("%d TXT records for a limit of %d", len(records), MaxRecords)
	}
	for _, record := range records {
		if len(record) > MaxLabel {
			t.Errorf("a TXT record of %d bytes exceeds a label (%d)", len(record), MaxLabel)
		}
	}
	if len(response) > 512 {
		// A UDP answer that does not fit 512 bytes is truncated by the
		// resolver for every non-EDNS client, and the agent then decodes a
		// short answer as a short frame.
		t.Errorf("the answer is %d bytes; 512 is the limit for a UDP answer", len(response))
	}
}

// TestAQueryForAnotherDomainIsLeftToTheResolver.
func TestAQueryForAnotherDomainIsLeftToTheResolver(t *testing.T) {
	s := testServer(t, Config{Domain: "tunnel.example.com"})
	if response := s.Handle(buildQuery(1, "www.example.com")); response != nil {
		t.Fatalf("a query outside the tunnel domain was answered with %d bytes", len(response))
	}
}

// TestANameWithTooFewLabelsIsNotAnswered: <seq>.<chunk>.<agent> needs three
// labels under the domain, and a bare domain query is a probe.
func TestANameWithTooFewLabelsIsNotAnswered(t *testing.T) {
	s := testServer(t, Config{Domain: "tunnel.example.com"})
	for _, name := range []string{"tunnel.example.com", "x.tunnel.example.com"} {
		if response := s.Handle(buildQuery(1, name)); response != nil {
			t.Errorf("%q was answered with %d bytes", name, len(response))
		}
	}
}

// TestTheFirstQueryOfAnAgentStartsASession, once, and the hook is not called
// again for the same agent.
func TestTheFirstQueryOfAnAgentStartsASession(t *testing.T) {
	s := testServer(t, Config{})
	var mu sync.Mutex
	calls := map[string]int{}
	s.SetOnChannel(func(agentID string, ch *Channel) {
		mu.Lock()
		calls[agentID]++
		mu.Unlock()
	})
	for i := 0; i < 5; i++ {
		s.Handle(buildQuery(uint16(i), queryName(uint64(i), nil, "AG-1", "tunnel.example.com")))
	}
	// The hook runs in its own goroutine, so wait for it rather than reading
	// the map immediately.
	deadline := time.Now().Add(2 * time.Second)
	for {
		mu.Lock()
		n := calls["AG-1"]
		mu.Unlock()
		if n > 0 || time.Now().After(deadline) {
			if n != 1 {
				t.Fatalf("the first-query hook ran %d times for one agent", n)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	if s.Channels() != 1 {
		t.Fatalf("%d channels for one agent", s.Channels())
	}
}

// TestCloseReleasesTheSessionsThatWaitForAFrame.  A session blocked in
// ReadFrame has to come back, or the server leaks a goroutine per agent on
// every restart.
func TestCloseReleasesTheSessionsThatWaitForAFrame(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")
	done := make(chan struct{})
	go func() {
		_, _ = ch.Next()
		close(done)
	}()
	if err := s.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a session blocked in Next() did not come back after Close")
	}
	if s.Channels() != 0 {
		t.Fatalf("%d channels after Close", s.Channels())
	}
}

// TestTheChunkSizeOfTheConfigIsHonouredAndClamped: a config that asks for a
// label that cannot exist gets the largest one that can.
func TestTheChunkSizeOfTheConfigIsHonouredAndClamped(t *testing.T) {
	for _, tc := range []struct {
		in   int
		want int
	}{{0, MaxChunk}, {-1, MaxChunk}, {1000, MaxChunk}, {16, 16}} {
		s := testServer(t, Config{ChunkSize: tc.in})
		if s.cfg.ChunkSize != tc.want {
			t.Errorf("ChunkSize %d became %d, want %d", tc.in, s.cfg.ChunkSize, tc.want)
		}
	}
}

// TestTheDomainIsNormalisedOnce: the comparison is on lower case without the
// trailing dot, so the config has to be stored that way or every query is
// outside the domain.
func TestTheDomainIsNormalisedOnce(t *testing.T) {
	s := testServer(t, Config{Domain: "Tunnel.Example.COM."})
	if s.cfg.Domain != "tunnel.example.com" {
		t.Fatalf("the domain is stored as %q", s.cfg.Domain)
	}
	if !s.inDomain("a.tunnel.example.com.") {
		t.Fatal("a query in the normalised domain was not claimed")
	}
}

// -- the round trip against the reference ------------------------------------

// TestAFrameRoundTripsThroughTheServerAsASequenceOfQueries is the test the
// other three implementations are written against: what the beacon puts on
// the wire is what the server reads, and what the server answers is what the
// reference client decodes.  Both directions, several frames, both poll and
// payload queries.
func TestAFrameRoundTripsThroughTheServerAsASequenceOfQueries(t *testing.T) {
	s := testServer(t, Config{})
	// A zero length frame is not part of the round trip: both ends treat a
	// zero length prefix as a stream that lost its place and drop the
	// buffer, which is the safe reading of a frame that says it is nothing.
	frames := [][]byte{
		[]byte("a short frame"),
		[]byte(strings.Repeat("long ", 200)),
	}
	var wire []byte
	for _, frame := range frames {
		head := make([]byte, 4)
		binary.BigEndian.PutUint32(head, uint32(len(frame)))
		wire = append(wire, head...)
		wire = append(wire, frame...)
	}
	// The agent sends the stream in 32-byte chunks, one per query, the way
	// the beacon and the Python client do.
	var seq uint64
	for i := 0; i < len(wire); i += MaxChunk {
		end := i + MaxChunk
		if end > len(wire) {
			end = len(wire)
		}
		response := s.Handle(buildQuery(uint16(seq), queryName(seq, wire[i:end], "AG-9", "tunnel.example.com")))
		if response == nil {
			t.Fatalf("query %d for a live agent was not answered", seq)
		}
		seq++
	}
	ch := s.Channel("AG-9")
	for _, want := range frames {
		got, ok := ch.NextTimeout(2 * time.Second)
		if !ok {
			t.Fatalf("the frame %q never came out", want)
		}
		if string(got) != string(want) {
			t.Fatalf("frame %q, want %q", got, want)
		}
	}
	if _, ok := ch.NextTimeout(20 * time.Millisecond); ok {
		t.Fatal("more frames came out than went in")
	}
}

// TestAClosedChannelIsReplacedSoTheAgentCanComeBack.
//
// A channel is closed when its session ends: a handshake that failed, a task
// queue that overflowed, the server shutting down.  The map kept the closed
// channel, so every later query from that agent pushed into a closed channel
// and was answered with nothing -- Push returns silently on a closed channel
// -- and the tunnel was dead for that agent until the server restarted.  An
// agent that reconnects is the ordinary case for a transport whose job is to
// survive a bad network.
func TestAClosedChannelIsReplacedSoTheAgentCanComeBack(t *testing.T) {
	s := testServer(t, Config{})
	first := s.Channel("AG-1")
	first.Close()
	second := s.Channel("AG-1")
	if second == first {
		t.Fatal("the closed channel was handed out again")
	}
	// And the replacement carries traffic: a query for this agent is read.
	payload := []byte("after the reconnect")
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, uint32(len(payload)))
	blob := append(head, payload...)
	if response := s.Handle(buildQuery(1, queryName(1, blob, "AG-1", "tunnel.example.com"))); response == nil {
		t.Fatal("the query after a reconnect was not answered")
	}
	frame, ok := second.NextTimeout(2 * time.Second)
	if !ok || string(frame) != string(payload) {
		t.Fatalf("after the reconnect: %q, found=%v", frame, ok)
	}
}

// TestAQeryForTheBareTunnelDomainIsNotAnAgent.
//
// The label before the domain is the agent id, base32 encoded.  For a query
// for the domain itself the trimming leaves "example.com", of which the last
// three labels are "com", "example" and "tunnel" -- all valid base32, and
// "com" decodes to nothing at all.  So the query created a channel for the
// empty agent id and was answered: a probe for the tunnel domain got a
// tunnel answer, and the map grew an entry that no session would ever take.
func TestAQeryForTheBareTunnelDomainIsNotAnAgent(t *testing.T) {
	s := testServer(t, Config{Domain: "tunnel.example.com"})
	for _, name := range []string{"tunnel.example.com", "a.tunnel.example.com"} {
		if response := s.Handle(buildQuery(1, name)); response != nil {
			t.Errorf("%q was answered with %d bytes", name, len(response))
		}
	}
	if s.Channels() != 0 {
		t.Fatalf("%d channels were created for queries that name no agent", s.Channels())
	}
}

// TestTheAnswerFitsInAUDPPacketForALongName.
//
// 512 bytes is the limit a resolver enforces on the answer to a query that
// carries no EDNS, and every query this tunnel sends is that small.  An answer
// over it is the worst kind of failure: the resolver may answer with the
// truncated flag and no records at all, so the bytes are silently gone and the
// frame that was read out of the channel is gone with them.
//
// The old loop took eight chunks before it looked at the size, which for a
// long question name is 575 bytes.
func TestTheAnswerFitsInAUDPPacketForALongName(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")
	if err := ch.Send(make([]byte, MaxFrame)); err != nil {
		t.Fatalf("send: %v", err)
	}
	// A long but legal name: three labels, the middle one at the label
	// limit, so the echoed question costs the most it can.
	chunk := strings.Repeat("a", MaxChunk)
	name := fmt.Sprintf("%08x.%s.%s.tunnel.example.com", 1,
		strings.ToLower(encoding.EncodeToString([]byte(chunk))),
		strings.ToLower(encoding.EncodeToString([]byte("AG-1"))))
	response := s.Handle(buildQuery(1, name))
	if response == nil {
		t.Fatal("the query was not answered")
	}
	if len(response) > 512 {
		t.Fatalf("the answer is %d bytes, past the 512 a resolver will carry", len(response))
	}
}

// TestAnEDNSAnswerMayUseTheAdvertisedSize.
//
// A query that advertises a larger UDP payload gets an answer that uses
// it: more records per answer, a full frame in fewer queries.  The size
// is still honoured as a ceiling, and a query that advertises less than
// 512 is answered at 512, the floor.
func TestAnEDNSAnswerMayUseTheAdvertisedSize(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")
	payload := make([]byte, 4000)
	if err := ch.Send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	response := s.Handle(buildQueryEDNS(1, queryName(1, nil, "AG-1", "tunnel.example.com"), 1232))
	if len(response) <= 512 {
		t.Fatalf("the EDNS answer is %d bytes, want more than 512", len(response))
	}
	if len(response) > 1232 {
		t.Fatalf("the EDNS answer is %d bytes, past the advertised 1232", len(response))
	}
	if records := txts(t, response); len(records) <= 8 {
		t.Fatalf("%d TXT records, want more than the old eight", len(records))
	}

	// The same frame comes back whole through EDNS queries.
	ch2 := s.Channel("AG-2")
	if err := ch2.Send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	var got []byte
	for i := 0; i < 20 && len(got) < 4+len(payload); i++ {
		r := s.Handle(buildQueryEDNS(uint16(i), queryName(uint64(i), nil, "AG-2", "tunnel.example.com"), 1232))
		if r == nil {
			t.Fatal("an EDNS poll was not answered")
		}
		got = append(got, decoding(t, txts(t, r))...)
	}
	if len(got) != 4+len(payload) {
		t.Fatalf("the frame came back as %d bytes, want %d", len(got), 4+len(payload))
	}
}

// TestAQueryThatIsSentAgainIsNotSentThroughTheTunnelTwice.
//
// `seq` is the sequence number of the query, and every client in the tree --
// the beacon in `implant/rust/src/dns.rs` and the reference in
// `operator/umbra_cli/dns.py` -- writes it and this server parsed it and threw
// it away.  That is safe on a perfect network and wrong on a DNS one: a
// client that times out sends the query again, because in DNS that is free and
// the alternative is losing the frame, and every copy of the query carried the
// same chunk.  Appended twice, one chunk inserts bytes in the middle of a
// frame -- which is not a lost frame but a corrupt stream, and the session
// fails on a frame the agent never sent.
func TestAQueryThatIsSentAgainIsNotSentThroughTheTunnelTwice(t *testing.T) {
	s := testServer(t, Config{})
	payload := []byte("sent once")
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, uint32(len(payload)))
	blob := append(head, payload...)
	name := queryName(42, blob, "AG-1", "tunnel.example.com")
	query := buildQuery(0x4242, name)

	// The query goes out, the answer is lost, the agent asks again with the
	// same sequence number.
	for i := 0; i < 3; i++ {
		if response := s.Handle(query); response == nil {
			t.Fatalf("attempt %d was not answered", i)
		}
	}
	ch := s.Channel("AG-1")
	frame, ok := ch.NextTimeout(time.Second)
	if !ok {
		t.Fatal("the frame never arrived")
	}
	if string(frame) != string(payload) {
		t.Fatalf("frame %q, want %q", frame, payload)
	}
	// The duplicate bytes are what the old server appended: a second length
	// prefix and a second copy of the payload, which the next frame would be
	// read out of.
	if extra, ok := ch.NextTimeout(100 * time.Millisecond); ok {
		t.Fatalf("the retried query was appended again: %d extra bytes", len(extra))
	}
}

// TestTheSequenceNumberOfADifferentQueryIsStillRead: the deduplication is of
// one query repeated, not of the agent's next query.
func TestTheSequenceNumberOfADifferentQueryIsStillRead(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-2")
	for seq := uint64(1); seq <= 3; seq++ {
		payload := []byte{byte(seq)}
		head := make([]byte, 4)
		binary.BigEndian.PutUint32(head, 1)
		blob := append(head, payload...)
		s.Handle(buildQuery(uint16(seq), queryName(seq, blob, "AG-2", "tunnel.example.com")))
		frame, ok := ch.NextTimeout(time.Second)
		if !ok {
			t.Fatalf("query %d was dropped as a repeat", seq)
		}
		if len(frame) != 1 || frame[0] != byte(seq) {
			t.Fatalf("query %d produced %v", seq, frame)
		}
	}
}

// TestAQueryThatIsSentAgainGetsTheSameAnswer.
//
// This is the half of retransmission that is easy to miss, and it is the half
// that loses bytes.  The chunk in an answer was taken out of the frame when it
// was handed out; if the answer does not arrive, the agent asks again, and an
// answer rebuilt from the frame's *current* position carries the next chunk.
// The bytes of the lost one are then gone, and the stream on the other side
// has a hole in the middle of a frame -- which reads as a length prefix that
// is the tail of the previous frame.
//
// A repeated query has to be answered with the bytes it was answered with the
// first time, and the frame must not move when it is.
func TestAQueryThatIsSentAgainGetsTheSameAnswer(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")
	// A frame large enough that one answer cannot carry it, so a second
	// query would take the next chunk if the channel moved.
	payload := make([]byte, 2000)
	for i := range payload {
		payload[i] = byte(i)
	}
	if err := ch.Send(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	name := queryName(1, nil, "AG-1", "tunnel.example.com")
	query := buildQuery(1, name)
	first := s.Handle(query)
	if first == nil {
		t.Fatal("the query was not answered")
	}
	got := append([]byte(nil), decoding(t, txts(t, first))...)
	if len(got) == 0 {
		t.Fatal("the first answer carried nothing")
	}
	for i := 0; i < 3; i++ {
		again := s.Handle(query)
		if again == nil {
			t.Fatalf("repeat %d was not answered", i)
		}
		if string(again) != string(first) {
			t.Fatalf("repeat %d was answered differently:\n first: % x\n again: % x", i, first, again)
		}
	}
	if moved := ch.Remaining(); moved != len(payload)+4-len(got) {
		t.Fatalf("the frame moved on a repeated query: %d bytes left, want %d",
			moved, len(payload)+4-len(got))
	}
}

// An agent that restarts numbers its queries from zero again.  Its first
// fresh query can therefore carry the sequence number the old process
// ended on, with different bytes: the dedup must not swallow those bytes,
// or the frames that followed them are never the ones the agent sent.
func TestARestartedAgentsFreshChunkIsNotSwallowedByTheDedup(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-1")

	fresh := []byte("the-new-process-speaks")
	head := make([]byte, 4)
	binary.BigEndian.PutUint32(head, uint32(len(fresh)))
	blob := append(head, fresh...)

	// The agent's last query before it died, then the same query again
	// (the answer was lost): same number, same chunk, taken once.
	s.Handle(buildQuery(1, queryName(0, blob, "AG-1", "tunnel.example.com")))
	s.Handle(buildQuery(2, queryName(0, blob, "AG-1", "tunnel.example.com")))
	frame, ok := ch.NextTimeout(time.Second)
	if !ok || string(frame) != string(fresh) {
		t.Fatalf("first frame %q, ok=%v, want %q", frame, ok, fresh)
	}

	// The restarted agent numbers from zero again, and its fresh bytes
	// land on the sequence number the old process last used.
	again := []byte("after-the-restart")
	head2 := make([]byte, 4)
	binary.BigEndian.PutUint32(head2, uint32(len(again)))
	blob2 := append(head2, again...)
	s.Handle(buildQuery(3, queryName(0, blob2, "AG-1", "tunnel.example.com")))
	frame, ok = ch.NextTimeout(time.Second)
	if !ok {
		t.Fatal("the fresh chunk after a restart was swallowed by the dedup")
	}
	if string(frame) != string(again) {
		t.Fatalf("frame after restart %q, want %q", frame, again)
	}
}

// Soak: a long stream through a lossy resolver and two agent
// restarts.  Answers are "lost" deterministically (every thirteenth
// query, retried once; every twenty-ninth, twice), and at two points
// the agent's sequence numbering resets to zero while the byte
// stream continues — the property the dedup fix exists for,
// exercised at stream scale rather than in a single query.
func TestTunnelSoakThroughLossesRetriesAndRestarts(t *testing.T) {
	s := testServer(t, Config{})
	ch := s.Channel("AG-SOAK")

	sizes := []int{1, 7, 31, 32, 33, 64, 100, 255, 1000}
	var frames [][]byte
	var wire []byte
	var boundaries []int
	for round := 0; round < 4; round++ {
		for _, size := range sizes {
			frame := make([]byte, size)
			for i := range frame {
				frame[i] = byte(round*13 + size + i)
			}
			frames = append(frames, frame)
			head := make([]byte, 4)
			binary.BigEndian.PutUint32(head, uint32(size))
			wire = append(wire, head...)
			wire = append(wire, frame...)
			boundaries = append(boundaries, len(wire))
		}
	}
	// Restart targets: the frame boundaries nearest a third and two
	// thirds of the way through the stream.
	restartAt := []int{-1, -1}
	for i, at := range boundaries {
		if restartAt[0] < 0 && at >= len(wire)/3 {
			restartAt[0] = at
		}
		if restartAt[1] < 0 && at >= 2*len(wire)/3 {
			restartAt[1] = at
		}
		_ = i
	}
	if restartAt[0] < 0 || restartAt[1] < 0 {
		t.Fatal("no frame boundary to restart at")
	}

	var seq uint64
	restarts := 0
	lost := 0
	for at := 0; at < len(wire); {
		if restarts < len(restartAt) && at >= restartAt[restarts] {
			// The agent restarts: its numbering starts over at zero,
			// its byte stream does not.
			seq = 0
			restarts++
		}
		end := at + MaxChunk
		if end > len(wire) {
			end = len(wire)
		}
		chunk := wire[at:end]
		ask := func() {
			resp := s.Handle(buildQuery(uint16(seq), queryName(seq, chunk, "AG-SOAK", "tunnel.example.com")))
			if resp == nil {
				t.Fatalf("query %d (offset %d) was not answered", seq, at)
			}
		}
		ask()
		if seq%13 == 5 {
			lost++
			ask() // the same query again: the answer was lost
		}
		if seq%29 == 11 {
			lost++
			ask()
			ask()
		}
		seq++
		at = end
	}
	if restarts != 2 {
		t.Fatalf("the soak restarted %d times, want 2", restarts)
	}
	if lost == 0 {
		t.Fatal("no answer was ever lost; the retry path was not exercised")
	}

	for i, want := range frames {
		got, ok := ch.NextTimeout(2 * time.Second)
		if !ok {
			t.Fatalf("frame %d never came out", i)
		}
		if string(got) != string(want) {
			t.Fatalf("frame %d corrupted under loss and restart", i)
		}
	}
	if _, ok := ch.NextTimeout(50 * time.Millisecond); ok {
		t.Fatal("more frames came out than went in")
	}
	t.Logf("soak: %d frames, %d lost answers retried, %d restarts", len(frames), lost, restarts)
}
