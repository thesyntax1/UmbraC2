package hub_test

// The life of a task: it is queued, it is handed to a beacon, it is answered,
// and it is either done or it stops being run.  Each of those is a state the
// operator reads and a promise the server makes, and none of them had a test.
//
// The rules pinned here are the ones that lose work when they are wrong: a
// task is delivered once and not twice; a quiet server hands out nothing but
// keeps what was queued; a hold stops the queue and not the submission; a
// cancellation reaches a beacon that already has the task; and a task that
// keeps failing ends in the dead letter queue instead of running again.

import (
	"strings"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// aWorkingAgent puts an agent in the store with the capabilities the tests
// submit, so the gate is not what a test is measuring.
func aWorkingAgent(t *testing.T, h *hub.Hub, caps ...string) {
	t.Helper()
	if len(caps) == 0 {
		caps = []string{"shell", "triage"}
	}
	h.Store().UpsertAgent(&store.Agent{
		ID: "a-1", Host: "db-01", OS: "linux", Arch: "amd64",
		State: store.StateOnline, Caps: caps,
	})
}

// queued returns the task that was submitted last, or fails.
func queuedTask(t *testing.T, h *hub.Hub, id string) *store.Task {
	t.Helper()
	task, ok := h.Store().Task(id)
	if !ok {
		t.Fatalf("the task %s is not in the store", id)
	}
	return task
}

// TestATaskIsDeliveredOnceAndOnlyOnce proves the promise the whole queue rests
// on: a beacon that asks for work is handed a task that no other beacon will
// be handed.
//
// The queue marks the tasks as delivered in one step for exactly this reason.
// A second beacon asking a moment later must not see the same work, or two
// hosts run one command and the operator sees two results for one order.
func TestATaskIsDeliveredOnceAndOnlyOnce(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", map[string]any{"cmd": "id"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	first := h.NextTasks("a-1", 5)
	if len(first) != 1 || first[0].ID != task.ID {
		t.Fatalf("the first check-in got %d tasks", len(first))
	}
	if first[0].State != store.TaskDelivered {
		t.Fatalf("the task was handed over in the state %q", first[0].State)
	}
	second := h.NextTasks("a-1", 5)
	if len(second) != 0 {
		t.Fatalf("a second check-in got the task again: %v", second[0].ID)
	}
}

// TestTheQueueIsAsDeepAsTheCheckInAsks proves the limit of one beacon cycle.
//
// max is how many tasks the server hands out at once.  A negative or zero
// value is one and not none: a beacon that asks for work and is given
// nothing because of a zero would look like a server with nothing to do.
func TestTheQueueIsAsDeepAsTheCheckInAsks(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	for i := 0; i < 4; i++ {
		if _, err := h.SubmitTask("a-1", "shell", nil); err != nil {
			t.Fatalf("submit %d: %v", i, err)
		}
	}
	if got := h.NextTasks("a-1", 2); len(got) != 2 {
		t.Fatalf("a check-in for two got %d", len(got))
	}
	// Zero is one, and the remaining work is still there afterwards.
	if got := h.NextTasks("a-1", 0); len(got) != 1 {
		t.Fatalf("a check-in for zero got %d tasks, want one", len(got))
	}
	if got := h.NextTasks("a-1", 10); len(got) != 1 {
		t.Fatalf("the third check-in got %d tasks, want the one that is left", len(got))
	}
	if got := h.NextTasks("a-1", 10); len(got) != 0 {
		t.Fatalf("a check-in with nothing left got %d tasks", len(got))
	}
}

// TestAQuietServerHandsOutNothingButKeepsWhatWasQueued proves that the
// maintenance window stops the traffic and not the work.
//
// "Quiet" is what the operator says when a scan is about to run over the
// network and they want the beacons still.  A quiet server that also threw
// away the queue would make the window a way to lose tasks; a quiet server
// that still handed work out would make the window a lie.
func TestAQuietServerHandsOutNothingButKeepsWhatWasQueued(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	h.SetQuiet(true, time.Time{})
	if quiet, _ := h.Quiet(); !quiet {
		t.Fatal("the server is not quiet after SetQuiet(true)")
	}
	if got := h.NextTasks("a-1", 5); len(got) != 0 {
		t.Fatalf("a quiet server handed out %d tasks", len(got))
	}
	// The work is still queued, and submitting is refused with the reason.
	if _, err := h.SubmitTask("a-1", "shell", nil); err == nil {
		t.Fatal("a quiet server accepted a submission")
	} else if !strings.Contains(err.Error(), "quiet") {
		t.Fatalf("the refusal does not say the server is quiet: %v", err)
	}
	// Loud again: the task that was queued before the window is there.
	h.SetQuiet(false, time.Time{})
	got := h.NextTasks("a-1", 5)
	if len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("the task queued before the window was lost: %v", got)
	}
}

// TestAQuietWindowEndsByItself proves that a window with an end is a window
// with an end, without a sweep and without a second call.
//
// The operator who says "quiet for an hour" and goes home must not leave the
// fleet silent because nothing swept the flag.
func TestAQuietWindowEndsByItself(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	h.SetQuiet(true, time.Now().Add(-time.Second))
	quiet, until := h.Quiet()
	if quiet {
		t.Fatalf("a window that ended %v ago is still open (until %v)", time.Second, until)
	}
	if !until.IsZero() {
		t.Fatalf("the window that ended still carries its end: %v", until)
	}
	if _, err := h.SubmitTask("a-1", "shell", nil); err != nil {
		t.Fatalf("a window that ended still refuses work: %v", err)
	}
}

// TestAHoldStopsTheQueueAndNotTheSubmission proves the difference between the
// two refusals in front of a task.
//
// The hold is the operator's hand on the queue of one host: they are working
// on that machine and do not want a second command landing in the middle of
// it.  The work is still queued -- the operator may be reasoning about it --
// and it is handed out the moment the hand lifts.
func TestAHoldStopsTheQueueAndNotTheSubmission(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	hold := h.SetHold("a-1", "alice", "running a session", time.Time{})
	if hold.By != "alice" || hold.Reason != "running a session" {
		t.Fatalf("the hold is %+v", hold)
	}
	if !h.Held("a-1") {
		t.Fatal("the host is not held after the hold was set")
	}
	if got := h.NextTasks("a-1", 5); len(got) != 0 {
		t.Fatalf("a held host was handed %d tasks", len(got))
	}
	if holds := h.Holds(); len(holds) != 1 || holds[0].AgentID != "a-1" {
		t.Fatalf("the holds of the fleet are %v", holds)
	}
	lifted, ok := h.ReleaseHold("a-1")
	if !ok || lifted.By != "alice" {
		t.Fatalf("the lifted hold is %+v (found %v)", lifted, ok)
	}
	if _, ok := h.ReleaseHold("a-1"); ok {
		t.Fatal("a hold was lifted twice")
	}
	if h.Held("a-1") {
		t.Fatal("the host is still held after the hold was lifted")
	}
	if got := h.NextTasks("a-1", 5); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("the work was not there when the hand lifted: %v", got)
	}
}

// TestAHoldWithAnEndLiftsItself proves that a hold is a window like a quiet
// server is.
//
// The operator who holds a host "for ten minutes" and then closes the laptop
// must not leave the host of a scan stuck: the hold expires, and the queue of
// the host resumes without a sweep.
func TestAHoldWithAnEndLiftsItself(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	if _, err := h.SubmitTask("a-1", "shell", nil); err != nil {
		t.Fatalf("submit: %v", err)
	}
	h.SetHold("a-1", "alice", "", time.Now().Add(-time.Second))
	if h.Held("a-1") {
		t.Fatal("a hold whose end has passed still holds the queue")
	}
	if got := h.NextTasks("a-1", 5); len(got) != 1 {
		t.Fatalf("the queue did not resume when the hold ended: %d tasks", len(got))
	}
	// The hold is still in the list until a sweep lifts it: the team is
	// told, and the queue does not wait for the telling.
	if holds := h.Holds(); len(holds) != 1 {
		t.Fatalf("the expired hold was swept without a sweep: %v", holds)
	}
	swept := h.SweepHolds(time.Now())
	if len(swept) != 1 || swept[0].AgentID != "a-1" {
		t.Fatalf("the sweep lifted %v", swept)
	}
	if holds := h.Holds(); len(holds) != 0 {
		t.Fatalf("the swept hold is still in the list: %v", holds)
	}
}

// TestAnOpenBreakerHandsOutNoWork proves the second gate on the queue.
//
// A host whose tasks keep failing is not answering any more.  The breaker is
// the server's own decision to stop handing it work, and it has to hold
// before the task is marked as delivered -- otherwise the work disappears
// into a host that is gone, and the dead letter queue never sees it.
func TestAnOpenBreakerHandsOutNoWork(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	if _, err := h.SubmitTask("a-1", "shell", nil); err != nil {
		t.Fatalf("submit: %v", err)
	}
	policy := h.QueuePolicy()
	if policy.BreakerThreshold <= 0 {
		t.Fatalf("the default policy has no breaker threshold: %+v", policy)
	}
	for i := 0; i < policy.BreakerThreshold; i++ {
		h.NoteFailure("a-1")
	}
	open, failures := h.BreakerState("a-1")
	if !open || failures != policy.BreakerThreshold {
		t.Fatalf("the breaker is open=%v after %d failures (threshold %d)", open, failures, policy.BreakerThreshold)
	}
	if got := h.NextTasks("a-1", 5); len(got) != 0 {
		t.Fatalf("an agent with an open breaker was handed %d tasks", len(got))
	}
	// One success closes it: the host answered, so it works.
	h.NoteSuccess("a-1")
	if open, failures := h.BreakerState("a-1"); open || failures != 0 {
		t.Fatalf("the breaker is open=%v with %d failures after a success", open, failures)
	}
	if got := h.NextTasks("a-1", 5); len(got) != 1 {
		t.Fatalf("the queue did not resume after the breaker closed: %d tasks", len(got))
	}
}

// TestAnAnsweredTaskIsFinishedAndTheBeaconIsToldSo proves the end of the
// happy path, including the event the dashboard and the console read.
//
// The result is the answer to a question the operator asked: it is stored, it
// is announced with the kind and the trace of the task, and the agent's
// successes are counted.
func TestAnAnsweredTaskIsFinishedAndTheBeaconIsToldSo(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", map[string]any{"cmd": "id"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if task.TraceID == "" {
		t.Fatal("the task has no trace id: the operator cannot grep for it")
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatalf("the check-in got %d tasks", len(got))
	}
	h.CompleteTask("a-1", task.ID, 0, []byte("uid=0(root)"), "", nil)
	done := queuedTask(t, h, task.ID)
	if done.State != store.TaskDone {
		t.Fatalf("the answered task is in the state %q", done.State)
	}
	if string(done.Output) != "uid=0(root)" {
		t.Fatalf("the output is %q", done.Output)
	}
	// The event carries the trace and the kind, so a console that only
	// watches the stream can still place the result.
	var seen bool
	for _, ev := range h.Journal(0, 100) {
		if ev.Kind == "task.result" && ev.TaskID == task.ID {
			seen = true
			if ev.Data["kind"] != "shell" {
				t.Fatalf("the result event names the kind %v", ev.Data["kind"])
			}
			if ev.Data["trace"] != task.TraceID {
				t.Fatalf("the result event carries the trace %v, want %s", ev.Data["trace"], task.TraceID)
			}
			if ev.Data["output"] != "uid=0(root)" {
				t.Fatalf("the result event carries the output %v", ev.Data["output"])
			}
		}
	}
	if !seen {
		t.Fatal("no task.result event was emitted")
	}
	if open, failures := h.BreakerState("a-1"); open || failures != 0 {
		t.Fatalf("an answered task left the breaker at open=%v, failures=%d", open, failures)
	}
}

// TestATaskNoBeaconAnswersIsFailedAndParked proves the one path to the dead
// letter queue that the server itself walks.
//
// A task that was handed to a beacon and never answered is not running any
// more, and waiting for it for ever fills the queue of the host with work
// that will never move.  The sweep fails it once its bound has passed and
// parks it -- but only when the failure count has reached the policy, so a
// single lost answer among many good ones is a failure and not a park.
func TestATaskNoBeaconAnswersIsFailedAndParked(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	policy := h.QueuePolicy()
	if policy.MaxAttempts <= 0 {
		t.Fatalf("the default policy lets a task fail for ever: %+v", policy)
	}
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	// The beacon never answers.  The sweep fails the task and counts the
	// failure against the host's breaker.
	if n := h.SweepTasks(time.Nanosecond); n != 1 {
		t.Fatalf("the sweep found %d tasks and the one delivered was stale", n)
	}
	timedOut := queuedTask(t, h, task.ID)
	if timedOut.State == store.TaskDead {
		t.Fatalf("one unanswered task was parked at once (attempts %d, policy %d)",
			timedOut.Attempts, policy.MaxAttempts)
	}
	if timedOut.Err == "" {
		t.Fatal("the failed task carries no reason")
	}
	if _, failures := h.BreakerState("a-1"); failures != timedOut.Attempts {
		t.Fatalf("the breaker counts %d failures and the task has %d attempts",
			failures, timedOut.Attempts)
	}
}

// TestTheDeadLetterQueueKeepsWhatWasParked proves that parking a task is a
// state and not a deletion.
//
// The operator's question about a parked task is "why did it stop", and the
// answer has to survive the call: the task keeps its kind, its attempts and
// the reason, it is in the list the dashboard and the console read, and it is
// never handed out again.
func TestTheDeadLetterQueueKeepsWhatWasParked(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", map[string]any{"cmd": "id"})
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	if !h.ParkTask(task, "the operator gave up on it") {
		t.Fatal("a delivered task could not be parked")
	}
	parked := queuedTask(t, h, task.ID)
	if parked.State != store.TaskDead {
		t.Fatalf("the parked task is in the state %q", parked.State)
	}
	if parked.Err != "the operator gave up on it" {
		t.Fatalf("the parked task carries the reason %q", parked.Err)
	}
	if parked.Kind != "shell" || parked.AgentID != "a-1" {
		t.Fatalf("the parked task lost its identity: %+v", parked)
	}
	found := false
	for _, dead := range h.Store().DeadTasks(50) {
		if dead.ID == task.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("the parked task is not in the dead letter queue of the store")
	}
	var announced bool
	for _, ev := range h.Journal(0, 100) {
		if ev.Kind == "task.dead" && ev.TaskID == task.ID {
			announced = true
			if ev.Data["reason"] != "the operator gave up on it" {
				t.Fatalf("the dead event carries the reason %v", ev.Data["reason"])
			}
		}
	}
	if !announced {
		t.Fatal("parking a task emitted no event")
	}
	// And it is not handed out again.
	if got := h.NextTasks("a-1", 5); len(got) != 0 {
		t.Fatalf("a parked task was handed out again: %v", got[0].ID)
	}
	// Parking nothing is not an error and not a panic.
	if h.ParkTask(nil, "nothing") {
		t.Fatal("parking nil answered true")
	}
}

// TestCancellingADeliveredTaskReachesTheBeacon proves the one cancellation
// that has to travel.
//
// A task that was already handed to a beacon is running, or about to: the
// server cannot take it back, so it queues a cancel frame that the beacon
// reads at its next check-in and drops.  A cancel that only changed the
// record would leave the command running on the host while the console says
// it was cancelled -- the worst of the two.
func TestCancellingADeliveredTaskReachesTheBeacon(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	if !h.CancelTask(task.ID) {
		t.Fatal("a delivered task could not be cancelled")
	}
	if cancels := h.TakeCancels("a-1"); len(cancels) != 1 || cancels[0] != task.ID {
		t.Fatalf("the beacon is told to cancel %v", cancels)
	}
	// The frames are taken once: the next check-in has nothing to cancel.
	if cancels := h.TakeCancels("a-1"); len(cancels) != 0 {
		t.Fatalf("the cancels were handed out twice: %v", cancels)
	}
	cancelled := queuedTask(t, h, task.ID)
	if cancelled.State != store.TaskCancelled {
		t.Fatalf("the cancelled task is in the state %q", cancelled.State)
	}
	// A cancellation of a task that was never delivered is not a frame:
	// the beacon never saw it, so there is nothing to stop.
	second, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit the second task: %v", err)
	}
	if !h.CancelTask(second.ID) {
		t.Fatal("a queued task could not be cancelled")
	}
	if cancels := h.TakeCancels("a-1"); len(cancels) != 0 {
		t.Fatalf("a cancel frame was queued for a task that was never delivered: %v", cancels)
	}
}

// TestATaskThatWasNeverThereIsNotCancelled proves the answer of a cancel for
// an id nobody knows.
//
// The console prints either "cancelled" or "there is no such task"; a cancel
// that returned true for an id that does not exist would make a typo look
// like a cancelled task.
func TestATaskThatWasNeverThereIsNotCancelled(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	if h.CancelTask("task-that-never-was") {
		t.Fatal("a cancel of an unknown task answered true")
	}
	if cancels := h.TakeCancels("a-1"); len(cancels) != 0 {
		t.Fatalf("a cancel of an unknown task queued a frame: %v", cancels)
	}
}

// TestAnAnswerForATaskNobodyKnowsIsDropped proves that a result with an
// unknown id does not invent a task.
//
// A beacon that misbehaves -- a bug, a replay from another engagement -- can
// send a result for an id the server never queued.  The store refuses, and
// the hub must not fall over: the whole fleet is behind this call.
func TestAnAnswerForATaskNobodyKnowsIsDropped(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	h.CompleteTask("a-1", "task-that-never-was", 0, []byte("output"), "", nil)
	if _, ok := h.Store().Task("task-that-never-was"); ok {
		t.Fatal("a result for an unknown task became a task")
	}
	h.AppendTaskOutput("a-1", "task-that-never-was", []byte("chunk"), nil)
	// And the hub still works afterwards.
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("the hub stopped accepting work after a stray result: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 || got[0].ID != task.ID {
		t.Fatalf("the hub stopped handing out work after a stray result: %v", got)
	}
}

// TestAStreamingAnswerIsKeptInOrder proves that the pieces of a session
// arrive as the session wrote them.
//
// A streamed result is appended, not replaced: the shell of a session writes
// "a", then "b", and the operator reads "ab".  The event of each piece carries
// a bounded preview and the size so far, which is what the live panel shows.
func TestAStreamingAnswerIsKeptInOrder(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	var sizes []any
	for _, chunk := range []string{"one ", "two ", "three"} {
		h.AppendTaskOutput("a-1", task.ID, []byte(chunk), nil)
		sizes = append(sizes, nil)
	}
	streamed := queuedTask(t, h, task.ID)
	if string(streamed.Output) != "one two three" {
		t.Fatalf("the stream is %q, want the three pieces in order", streamed.Output)
	}
	// Each piece is announced with the size of the whole output so far.
	var sizesSeen []int
	for _, ev := range h.Journal(0, 100) {
		if ev.Kind == "task.output" && ev.TaskID == task.ID {
			if size, ok := ev.Data["size"].(int); ok {
				sizesSeen = append(sizesSeen, size)
			}
			if out, ok := ev.Data["output"].(string); !ok || out == "" {
				t.Fatalf("the output event carries no preview: %v", ev.Data)
			}
		}
	}
	if len(sizesSeen) != 3 || sizesSeen[0] != 4 || sizesSeen[1] != 8 || sizesSeen[2] != 13 {
		t.Fatalf("the sizes of the stream are %v", sizesSeen)
	}
	_ = sizes
}

// TestABinaryChunkIsNotPrintedAsText proves that a chunk which is not UTF-8
// is flagged and not mangled into the event.
//
// The output of a session may be a file transfer or a binary the beacon ran.
// Encoding that as a string puts replacement characters into every console
// that is watching; the flag says "binary", and the bytes stay in the task.
func TestABinaryChunkIsNotPrintedAsText(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	aWorkingAgent(t, h, "shell", "triage", "download")
	task, err := h.SubmitTask("a-1", "download", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	binary := []byte{0xff, 0xfe, 0x00, 0x01}
	h.AppendTaskOutput("a-1", task.ID, binary, nil)
	if string(queuedTask(t, h, task.ID).Output) != string(binary) {
		t.Fatal("the binary chunk was changed in the store")
	}
	for _, ev := range h.Journal(0, 100) {
		if ev.Kind != "task.output" || ev.TaskID != task.ID {
			continue
		}
		if _, ok := ev.Data["output"]; ok {
			t.Fatalf("a binary chunk was sent as text: %v", ev.Data)
		}
		if flag, _ := ev.Data["binary"].(bool); !flag {
			t.Fatalf("a binary chunk is neither text nor flagged: %v", ev.Data)
		}
	}
}

// TestACadenceOutOfRangeIsRefused proves the bounds of the two numbers a
// beacon reads from the server.
//
// Sleep and jitter are configured by the operator and read by every implant.
// A sleep of zero is a fleet that hammers the server and a jitter over 90 is a
// beacon that may arrive late enough to look dead; both are refused rather
// than passed on.
func TestACadenceOutOfRangeIsRefused(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	cases := []struct{ sleep, jitter int }{
		{0, 20}, {-1, 20}, {86401, 20}, {5, -1}, {5, 91},
	}
	for _, c := range cases {
		if err := h.SetPolicy("a-1", c.sleep, c.jitter); err == nil {
			t.Fatalf("the cadence sleep=%d jitter=%d was accepted", c.sleep, c.jitter)
		}
	}
	if err := h.SetPolicy("a-1", 30, 10); err != nil {
		t.Fatalf("a valid cadence was refused: %v", err)
	}
	agent, ok := h.Store().Agent("a-1")
	if !ok || agent.Sleep != 30 || agent.Jitter != 10 {
		t.Fatalf("the cadence was not stored: %+v", agent)
	}
	// A host that is not in the inventory is a different refusal, and it
	// has its own error: the operator cannot fix a host that is not there.
	if err := h.SetPolicy("agent-nobody", 30, 10); err == nil {
		t.Fatal("a cadence for an unknown host was accepted")
	}
}

// TestAFailureThatHasSpentItsAttemptsIsParkedAtOnce proves the branch of
// CompleteTask that parks the task as the answer arrives.
//
// It fires only when the answer that failed arrives after the task has been
// delivered as many times as the policy allows: with the default of three
// that never happens for a task that is delivered once, and with a policy of
// one it happens at once.  A deployment that says "no task of mine runs
// twice" sets exactly that, and the task then has to stop where it failed
// instead of sitting in the list as a failure somebody has to notice.
func TestAFailureThatHasSpentItsAttemptsIsParkedAtOnce(t *testing.T) {
	h := newHub(t)
	aWorkingAgent(t, h)
	policy := h.QueuePolicy()
	policy.MaxAttempts = 1
	h.SetQueuePolicy(policy)

	task, err := h.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit: %v", err)
	}
	if got := h.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the task was not delivered")
	}
	h.CompleteTask("a-1", task.ID, 1, nil, "the command failed", nil)
	parked := queuedTask(t, h, task.ID)
	if parked.State != store.TaskDead {
		t.Fatalf("a failure that spent its one attempt is in the state %q, want the dead letter queue",
			parked.State)
	}
	if !strings.Contains(parked.Err, "failed") {
		t.Fatalf("the parked task carries the reason %q, want the failure of the task", parked.Err)
	}
	// The same answer under the default policy is a failure and not a
	// park: one bad answer is not a task that keeps failing.
	h2 := newHub(t)
	aWorkingAgent(t, h2)
	second, err := h2.SubmitTask("a-1", "shell", nil)
	if err != nil {
		t.Fatalf("submit the second task: %v", err)
	}
	if got := h2.NextTasks("a-1", 1); len(got) != 1 {
		t.Fatal("the second task was not delivered")
	}
	h2.CompleteTask("a-1", second.ID, 1, nil, "the command failed", nil)
	if failed := queuedTask(t, h2, second.ID); failed.State != store.TaskFailed {
		t.Fatalf("one failure under the default policy is in the state %q", failed.State)
	}
}
