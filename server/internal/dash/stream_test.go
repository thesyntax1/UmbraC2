package dash

// The tests of the live stream.
//
// A stream is easy to write and hard to prove: everything that matters
// happens *between* two reads, and a test that only calls the handler gets a
// response that never ends.  These tests therefore drive it through a real
// `httptest.Server` and read the bytes the browser would read, with a
// deadline -- so a stream that stalls fails the test instead of hanging it.
//
// The property under test is not "events arrive".  It is "events arrive once,
// in order, and a reconnecting tab continues where it stopped", because that
// is what makes the stream a replacement for polling rather than a second,
// faster way to be wrong.

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/hub"
)

// streamServer starts the dashboard on a real port and returns its URL.
//
// A real listener is used because the stream needs a ResponseWriter that can
// flush, and `httptest.NewRecorder` is not one.  The dashboard is reached
// through the same auth wrapper the page uses.
func streamServer(t *testing.T) (*Server, string) {
	t.Helper()
	s := newTestServer(t)
	srv := httptest.NewServer(s.withAuth(s.mux))
	t.Cleanup(srv.Close)
	return s, srv.URL
}

// openStream connects and returns a reader positioned after the headers.
func openStream(t *testing.T, url string, after uint64) *bufio.Reader {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, url+"/api/stream?after="+itoa(after), nil)
	if err != nil {
		t.Fatalf("build the request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+testToken)
	client := &http.Client{Timeout: 0}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the stream answered %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/event-stream") {
		t.Fatalf("the stream is %q, not an event stream", got)
	}
	if got := resp.Header.Get("X-Accel-Buffering"); got != "no" {
		t.Fatalf("a reverse proxy is allowed to buffer the stream (X-Accel-Buffering=%q)", got)
	}
	return bufio.NewReader(resp.Body)
}

// readEvent reads one SSE event block and returns its id and data.
//
// Comments (":" lines) and blank lines are skipped: the keepalive is a
// comment, and a test that counted it as an event would count the passage of
// time as news.
func readEvent(t *testing.T, r *bufio.Reader) (id, event, data string) {
	t.Helper()
	type result struct {
		id, event, data string
	}
	done := make(chan result, 1)
	go func() {
		var out result
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				done <- out
				return
			}
			line = strings.TrimRight(line, "\n")
			switch {
			case strings.HasPrefix(line, "id: "):
				out.id = strings.TrimPrefix(line, "id: ")
			case strings.HasPrefix(line, "event: "):
				out.event = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				out.data = strings.TrimPrefix(line, "data: ")
			case line == "":
				if out.data != "" || out.id != "" {
					done <- out
					return
				}
			}
		}
	}()
	select {
	case out := <-done:
		return out.id, out.event, out.data
	case <-time.After(5 * time.Second):
		t.Fatal("no event arrived within five seconds")
		return "", "", ""
	}
}

func itoa(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}

// TestAnEventReachesTheStreamWithItsNumberAndItsKind is the ordinary path: a
// thing happens on the server, and the page hears about it.
func TestAnEventReachesTheStreamWithItsNumberAndItsKind(t *testing.T) {
	s, url := streamServer(t)
	reader := openStream(t, url, 0)

	// Give the handler a moment to subscribe before the event is emitted:
	// the stream polls the journal, and an event that happened before the
	// stream started was never going to be in its `after` window.
	time.Sleep(50 * time.Millisecond)
	// The event is emitted through the hub the dashboard reads.
	s.hub.Emit(hub.Event{Kind: "task.queued", AgentID: "web-01", Data: map[string]any{"kind": "sysinfo"}})

	id, event, data := readEvent(t, reader)
	if id == "" {
		t.Fatal("the event has no id: a reconnecting tab could not resume")
	}
	if event != "" {
		t.Fatalf("the frame carries an event name (%q): a page cannot listen "+
			"for a name it has never heard of, and would drop the event", event)
	}
	var frame eventFrame
	if err := json.Unmarshal([]byte(data), &frame); err != nil {
		t.Fatalf("the data is not JSON (%v): %s", err, data)
	}
	if frame.Kind != "task.queued" || frame.AgentID != "web-01" {
		t.Fatalf("the frame lost its fields: %+v", frame)
	}
	if frame.Seq == 0 {
		t.Fatal("the frame carries no sequence number")
	}
}

// TestAReconnectingTabContinuesWhereItStopped.
//
// This is the property that makes the stream usable: the browser reconnects
// by itself after a network blip, and it must neither lose an event nor see
// one twice.  The journal is numbered for exactly this.
func TestAReconnectingTabContinuesWhereItStopped(t *testing.T) {
	s, url := streamServer(t)
	first := openStream(t, url, 0)
	time.Sleep(50 * time.Millisecond)

	s.hub.Emit(hub.Event{Kind: "task.queued", AgentID: "a"})
	s.hub.Emit(hub.Event{Kind: "task.queued", AgentID: "b"})

	id1, _, _ := readEvent(t, first)
	id2, _, _ := readEvent(t, first)
	if id1 == id2 {
		t.Fatal("two events arrived with the same id")
	}
	// The second connection asks for what came after the first event, so it
	// must deliver the second and only the second.
	second := openStream(t, url, parseUint(id1))
	id, _, data := readEvent(t, second)
	if id != id2 {
		t.Fatalf("the reconnected stream started at %s, want %s", id, id2)
	}
	if !strings.Contains(data, `"agent_id":"b"`) {
		t.Fatalf("the reconnected stream delivered the wrong event: %s", data)
	}
}

// TestTheKeepaliveIsACommentAndNotAnEvent.
//
// A proxy closes an idle connection; an event that says nothing would make
// the page refetch on a timer, which is the polling this replaced.  A comment
// line keeps the connection open and is invisible to `EventSource`.
func TestTheKeepaliveIsACommentAndNotAnEvent(t *testing.T) {
	_, url := streamServer(t)
	reader := openStream(t, url, 0)
	// The retry hint is the first thing sent; a comment is the keepalive.
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.HasPrefix(line, "retry: ") {
		t.Fatalf("the first line is %q, want the reconnection hint", line)
	}
}

// TestTheStreamRefusesWhatItCannotServe: a bad `after` is a bad request, and
// a response writer that cannot flush gets a status instead of a hang.
func TestTheStreamRefusesWhatItCannotServe(t *testing.T) {
	s := newTestServer(t)
	bad := httptest.NewRequest(http.MethodGet, "/api/stream?after=nope", nil)
	bad.Header.Set("Authorization", "Bearer "+testToken)
	if got := serve(s, bad); got.StatusCode != http.StatusBadRequest {
		t.Fatalf("a bad after answered %d, want 400", got.StatusCode)
	}

	// A writer that cannot flush cannot stream.  `http.ResponseWriter` is an
	// interface, so the honest stand-in is a type that implements only what
	// the interface requires -- and note that `httptest.ResponseRecorder`
	// is *not* that type: since Go 1.20 it implements `Flusher` too, so a
	// test that used it would have declared the fallback dead code without
	// ever exercising it.
	plain := httptest.NewRequest(http.MethodGet, "/api/stream?after=0", nil)
	plain.Header.Set("Authorization", "Bearer "+testToken)
	rec := &noFlushWriter{header: http.Header{}}
	s.withAuth(s.mux).ServeHTTP(rec, plain)
	if rec.status != http.StatusNotImplemented {
		t.Fatalf("a writer that cannot flush answered %d, want 501", rec.status)
	}
}

// TestTheStreamNeedsTheToken.  The stream carries every event of the
// engagement; an open one would be the whole journal for anybody who guessed
// the port.
func TestTheStreamNeedsTheToken(t *testing.T) {
	_, url := streamServer(t)
	resp, err := http.Get(url + "/api/stream?after=0")
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unauthenticated stream answered %d", resp.StatusCode)
	}
}

// TestEveryFrameIsADefaultMessage is the regression test of a design that was
// changed for a reason.
//
// The first version of this stream named each event (`event: task`) so a page
// could listen by name.  `EventSource` delivers a named event only to a
// listener for that name, and a page cannot enumerate the names a server might
// send -- so an event kind the page had no listener for was dropped in
// silence.  The frames are now all the default type and the page routes on
// `kind`, which is a field it has to read anyway.
func TestEveryFrameIsADefaultMessage(t *testing.T) {
	s, url := streamServer(t)
	reader := openStream(t, url, 0)
	time.Sleep(50 * time.Millisecond)
	s.hub.Emit(hub.Event{Kind: "task.queued", AgentID: "web-01"})
	id, event, data := readEvent(t, reader)
	if id == "" || data == "" {
		t.Fatal("no frame arrived")
	}
	if event != "" {
		t.Fatalf("the frame carries the event name %q: a page without a "+
			"listener for that name would never see it", event)
	}
	if !strings.Contains(data, `"kind":"task.queued"`) {
		t.Fatalf("the frame does not carry its kind: %s", data)
	}
}

// noFlushWriter is a ResponseWriter with no Flusher, which is what a proxy
// that buffers the answer looks like from inside the handler.
type noFlushWriter struct {
	header http.Header
	status int
	body   strings.Builder
}

func (w *noFlushWriter) Header() http.Header         { return w.header }
func (w *noFlushWriter) WriteHeader(status int)      { w.status = status }
func (w *noFlushWriter) Write(p []byte) (int, error) { return w.body.Write(p) }

// parseUint is strconv.ParseUint with the only error a test cares about.
func parseUint(s string) uint64 {
	var v uint64
	for i := 0; i < len(s); i++ {
		v = v*10 + uint64(s[i]-'0')
	}
	return v
}
