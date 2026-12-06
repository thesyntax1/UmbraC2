package dash

// The live stream.
//
// The dashboard had one way to learn that something had happened: fetch
// twenty-two endpoints and look at the answer.  Every three seconds, for as
// long as the tab was open.  On a quiet engagement that is 26 400 requests an
// hour asking "anything new?" and getting "no", and the operator still waits
// up to three seconds to see a beacon check in.
//
// The server already keeps a journal of every event, numbered, in a ring
// buffer of two thousand entries (`hub.journal`).  This file turns it into an
// HTTP stream: Server-Sent Events, which is one long response the browser
// reads as it arrives, reconnects on its own when it drops, and needs no
// library on either side.
//
// Why SSE and not a WebSocket: the page has no build step and no framework,
// and `EventSource` is in every browser.  A WebSocket here would be a hundred
// lines of JavaScript to do what a browser does by itself.
//
// The stream is a *convenience*, never a decision.  Every message it carries
// names an event kind; the page decides what to refetch.  A browser that does
// not support it, an old reverse proxy that buffers it, a network that drops
// it -- all of them fall back to the polling the page already had.  Nothing
// is lost to the operator when the stream is not there, which is why it is
// safe to add it to a product that is frozen.

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"
)

const (
	// ssePoll is how often the stream looks at the journal.  The journal is
	// in memory and the lookup is a slice scan over at most two thousand
	// entries, so this is cheap; it is a tick, not a query.
	ssePoll = 250 * time.Millisecond
	// sseBatch is how many events one message may carry.
	sseBatch = 200
	// sseIdle is how often a comment is sent on a quiet engagement.  A
	// comment is not an event: it keeps the connection alive through a
	// proxy that would otherwise close an idle one after a minute.
	sseIdle = 20 * time.Second
	// sseMaxStream bounds one connection.  A browser reconnects on its own
	// and asks for what it missed, so the cap costs nothing but keeps a
	// forgotten tab from holding a connection forever.
	sseMaxStream = 30 * time.Minute
)

// eventFrame is what the page receives for each event.
//
// It is the same Event the console's `watch` prints, with the fields the page
// uses to decide what to refresh. The whole event is sent rather than a
// summary because the page already has the code that renders one, and a
// second, narrower shape would be a second place to keep in step.
//
// `kind` is the field the page routes on: `task.queued` refreshes the task
// list, `agent.online` refreshes the inventory and the reach.  The stream does
// not decide that -- see the note at the end of this file for why the frames
// carry no event name.
type eventFrame struct {
	Seq       uint64         `json:"seq"`
	Kind      string         `json:"kind"`
	AgentID   string         `json:"agent_id,omitempty"`
	TaskID    string         `json:"task_id,omitempty"`
	At        time.Time      `json:"at"`
	Data      map[string]any `json:"data,omitempty"`
	KeepAlive bool           `json:"keepalive,omitempty"`
}

// handleStream serves the journal as Server-Sent Events.
//
// The client says where it got to with `?after=N`; the stream starts after
// that number, so a reconnecting tab loses nothing and repeats nothing.  A
// tab that has never connected passes no number and starts at the next event
// -- it does not get the whole journal, because the page fetches its initial
// state over the endpoints it already had, and the stream is for what happens
// from here on.
func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		// A response writer that cannot flush cannot stream.  Say so once;
		// the page reads the status and keeps polling.
		http.Error(w, "the stream is not available on this connection",
			http.StatusNotImplemented)
		return
	}
	// The type assertion above happened before the status was written, so a
	// 501 has already gone out by the time this point is reached only when
	// the writer can flush.  `Flush` on a writer that wraps a buffer which
	// cannot take any more is not an error the responder reports, so the
	// handler owns the check: a writer that answers has to actually deliver
	// the first bytes before the page waits on them.
	if r.Context().Err() != nil {
		// The client went away between the request and here; there is
		// nothing to stream to and the loop below would wait out its
		// deadline for nobody.
		return
	}
	after, err := strconv.ParseUint(r.URL.Query().Get("after"), 10, 64)
	if err != nil {
		http.Error(w, "after must be a number", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	// A reverse proxy must not buffer this: nginx buffers a proxied response
	// by default, and a buffered event stream is a request that never ends
	// and never arrives.
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "retry: 3000\n\n")
	flusher.Flush()

	// A last event id lets a browser that reconnects with a header rather
	// than a query string resume in the same place.
	if given := r.Header.Get("Last-Event-ID"); given != "" && after == 0 {
		if v, err := strconv.ParseUint(given, 10, 64); err == nil {
			after = v
		}
	}

	deadline := time.Now().Add(sseMaxStream)
	tick := time.NewTicker(ssePoll)
	defer tick.Stop()
	idle := time.NewTicker(sseIdle)
	defer idle.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-tick.C:
			events := s.hub.Journal(after, sseBatch)
			if len(events) == 0 {
				continue
			}
			for _, ev := range events {
				frame := eventFrame{
					Seq:     ev.Seq,
					Kind:    ev.Kind,
					AgentID: ev.AgentID,
					TaskID:  ev.TaskID,
					At:      ev.At,
					Data:    ev.Data,
				}
				raw, err := json.Marshal(frame)
				if err != nil {
					// An event that cannot be encoded is skipped rather
					// than ending the stream: the next event may be the
					// one the operator is waiting for.
					continue
				}
				fmt.Fprintf(w, "id: %d\ndata: %s\n\n", ev.Seq, raw)
				after = ev.Seq
			}
			flusher.Flush()
			if time.Now().After(deadline) {
				return
			}
			if r.Context().Err() != nil {
				return
			}
		case <-idle.C:
			// A comment, not an event: the browser ignores it and a proxy
			// sees traffic.
			fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
			if time.Now().After(deadline) {
				return
			}
		}
	}
}

// Why the frames carry no `event:` name.
//
// The obvious design names each event -- `event: task` -- so a page can listen
// by name.  It was written that way and then removed, for a reason worth
// recording: `EventSource` delivers a *named* event only to a listener
// registered under that exact name, and a page cannot enumerate the names a
// server might send.  So the first event kind the page had no listener for
// would be dropped in silence -- the one failure mode a live view cannot have.
//
// Every frame is therefore the default `message` type.  The page listens once
// and routes on the `kind` inside the data, which it already has to read, and
// a kind it does not recognise falls through to a refresh of the cheap panels
// instead of into a hole.
