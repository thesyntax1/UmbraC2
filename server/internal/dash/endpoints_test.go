package dash

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
)

// aDashboard builds a dashboard over a hub that holds one agent, so the
// reading endpoints have something to read.
func aDashboard(t *testing.T, cfg Config) *Server {
	t.Helper()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open("")
	if err != nil {
		t.Fatalf("open the store: %v", err)
	}
	st.UpsertAgent(&store.Agent{ID: "agent-one", Host: "workstation", OS: "linux", User: "alice"})
	h := hub.New(config.Default(), st, log)
	cfg.Token = testToken
	if cfg.Role == "" {
		cfg.Role = "viewer"
	}
	return New(cfg, h, log)
}

// aDispatch is a dispatcher that accepts everything, for the tests that are
// about the endpoint and not about the command.
func aDispatch(role, cmd string, args map[string]any) (any, error) {
	return map[string]any{"cmd": cmd, "role": role}, nil
}

// get asks the dashboard for a path with the token and decodes the answer.
//
// It fails the test on a status other than 200, because every endpoint it is
// used for is a reading: a reading that fails on an empty engagement is a
// panel that is blank for reasons the operator cannot see.
func get(t *testing.T, s *Server, path string) map[string]any {
	t.Helper()
	sep := "?"
	if strings.Contains(path, "?") {
		sep = "&"
	}
	req := httptest.NewRequest(http.MethodGet, path+sep+"token="+testToken, nil)
	resp := serve(s, req)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s answered %d: %s", path, resp.StatusCode, body)
	}
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("GET %s did not answer JSON: %v (%s)", path, err, body)
	}
	return out
}

// TestEveryPanelAnswersOnAnEmptyEngagement proves that the reading endpoints
// of the dashboard answer, and answer with the shape the page reads.
//
// A panel that answers a 200 with a nil slice where the page expects a list
// fails in the browser, not here: the page calls .map on it.  The rows are
// therefore checked to be arrays even when there is nothing in them.
func TestEveryPanelAnswersOnAnEmptyEngagement(t *testing.T) {
	s := aDashboard(t, Config{})
	lists := map[string]string{
		"/api/agents":      "agents",
		"/api/tasks":       "tasks",
		"/api/events":      "events",
		"/api/queue":       "dead_letter",
		"/api/persistence": "hosts",
		"/api/credentials": "credentials",
		"/api/workflows":   "workflows",
		"/api/alerts":      "rules",
		"/api/operators":   "operators",
		"/api/output":      "tasks",
		"/api/pivot":       "nodes",
	}
	for path, key := range lists {
		t.Run(path, func(t *testing.T) {
			answer := get(t, s, path)
			rows, ok := answer[key]
			if !ok {
				t.Fatalf("%s has no %q: %v", path, key, answer)
			}
			if _, ok := rows.([]any); !ok {
				t.Fatalf("%s %q is %T, want a list", path, key, rows)
			}
			// Every list comes with its count, and the count is the length.
			if count, ok := answer["count"].(float64); ok {
				if int(count) != len(rows.([]any)) {
					t.Fatalf("%s counts %v but lists %d", path, count, len(rows.([]any)))
				}
			}
		})
	}
	// The two answers that are not a list are still JSON objects.
	if stats := get(t, s, "/api/stats"); len(stats) == 0 {
		t.Fatal("the stats panel is empty")
	}
	// The inventory holds the one agent the fixture added.
	agents := get(t, s, "/api/agents")
	if count := agents["count"].(float64); int(count) != 1 {
		t.Fatalf("the inventory counts %v, want one", count)
	}
}

// TestAReadOnlyDashboardStillReads proves that read-only is a limit on the
// writes and not on the page.
//
// The point of a dashboard on a wall is that it shows the engagement; the
// flag exists so that nobody walks past it and runs a command.  A read-only
// dashboard that also refused the readings would be a black screen, which is
// the one thing the flag does not mean.
func TestAReadOnlyDashboardStillReads(t *testing.T) {
	s := aDashboard(t, Config{ReadOnly: true, Dispatch: aDispatch})
	for _, path := range []string{"/", "/api/agents", "/api/tasks", "/api/stats", "/api/queue", "/metrics"} {
		resp := serve(s, httptest.NewRequest(http.MethodGet, path+"?token="+testToken, nil))
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("a read-only dashboard refused the reading %s with %d", path, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	// Every write is refused, and refused as forbidden and not as a bad
	// request: the operator is allowed to know why.
	writes := []struct{ path, body string }{
		{"/api/task", `{"id":"agent-one","kind":"shell"}`},
		{"/api/workflow", `{"name":"recon"}`},
		{"/api/alerts", `{"rules":[]}`},
		{"/api/rpc", `{"cmd":"agents.list"}`},
	}
	for _, w := range writes {
		req := httptest.NewRequest(http.MethodPost, w.path+"?token="+testToken, strings.NewReader(w.body))
		resp := serve(s, req)
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("a read-only dashboard accepted %s with %d", w.path, resp.StatusCode)
		}
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "read-only") {
			t.Fatalf("the refusal of %s does not say why: %s", w.path, body)
		}
	}
}

// TestAWriteMustBeAPost proves that the page cannot change the engagement
// with a link.
//
// A GET that queued a task would be a URL that an image tag, a prefetch or a
// chat client can fire on behalf of a browser that holds the token in its
// history.  The method check comes before the body is read, so a GET with a
// body does nothing at all.
func TestAWriteMustBeAPost(t *testing.T) {
	s := aDashboard(t, Config{Dispatch: aDispatch})
	for _, path := range []string{"/api/task", "/api/workflow", "/api/rpc"} {
		req := httptest.NewRequest(http.MethodGet, path+"?token="+testToken, nil)
		resp := serve(s, req)
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("GET %s answered %d, want 405", path, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	// The alert rule endpoint reads with GET and writes with POST; a method
	// that is neither is refused, and not silently treated as a read.
	req := httptest.NewRequest(http.MethodDelete, "/api/alerts?token="+testToken, nil)
	if resp := serve(s, req); resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE /api/alerts answered %d", resp.StatusCode)
	}
}

// TestABadBodyIsRefusedBeforeItIsUsed proves that the three writing
// endpoints refuse a body they cannot read, and say which field is missing.
//
// The dashboard is the endpoint a browser reaches; a half-read body is a
// task queued with an empty kind or a workflow started with no name.  Both
// are accepted by a JSON decoder that is not checked.
func TestABadBodyIsRefusedBeforeItIsUsed(t *testing.T) {
	s := aDashboard(t, Config{Dispatch: aDispatch})
	cases := []struct {
		path string
		body string
		code int
		want string
	}{
		{"/api/task", `{"id":`, http.StatusBadRequest, "not valid JSON"},
		{"/api/task", `{"id":"agent-one"}`, http.StatusBadRequest, "needs an agent and a kind"},
		{"/api/workflow", `not json`, http.StatusBadRequest, "not valid JSON"},
		{"/api/workflow", `{"name":""}`, http.StatusBadRequest, "needs a workflow"},
		{"/api/rpc", `[`, http.StatusBadRequest, "not valid JSON"},
		{"/api/rpc", `{"cmd":"   "}`, http.StatusBadRequest, "needs a command"},
	}
	for _, c := range cases {
		t.Run(c.path+" "+c.want, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, c.path+"?token="+testToken, strings.NewReader(c.body))
			resp := serve(s, req)
			if resp.StatusCode != c.code {
				t.Fatalf("%s with %q answered %d, want %d", c.path, c.body, resp.StatusCode, c.code)
			}
			body, _ := io.ReadAll(resp.Body)
			if !strings.Contains(string(body), c.want) {
				t.Fatalf("the refusal of %q does not say %q: %s", c.body, c.want, body)
			}
		})
	}
}

// TestTheBodyHasALid proves that the two endpoints that a browser can post to
// refuse a body larger than they promise to read.
//
// Without the limit, the dashboard is a way to make the server hold a
// hundred megabytes in a buffer for every request an authenticated browser
// makes.  The limit is a number the page never reaches and an attacker
// reaches at once.
func TestTheBodyHasALid(t *testing.T) {
	s := aDashboard(t, Config{Dispatch: aDispatch})
	big := `{"cmd":"` + strings.Repeat("a", 300<<10) + `"}`
	req := httptest.NewRequest(http.MethodPost, "/api/rpc?token="+testToken, strings.NewReader(big))
	resp := serve(s, req)
	if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("a 300 KiB command body answered %d", resp.StatusCode)
	}
	_ = resp.Body.Close()
}

// TestTheCommandRunsWithTheRoleOfTheDashboard proves that the dashboard is a
// console with a role, and not a way around the role table.
//
// The command goes to the same dispatcher a console uses, with the role the
// dashboard was built with.  A dashboard that passed an empty role, or a
// hard-coded admin, would be the whole authorisation model with a web page
// in front of it.
func TestTheCommandRunsWithTheRoleOfTheDashboard(t *testing.T) {
	var gotRole, gotCmd string
	var gotArgs map[string]any
	s := aDashboard(t, Config{
		Role: "viewer",
		Dispatch: func(role, cmd string, args map[string]any) (any, error) {
			gotRole, gotCmd, gotArgs = role, cmd, args
			return map[string]any{"rows": 1}, nil
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/rpc?token="+testToken,
		strings.NewReader(`{"cmd":" agents.list ","args":null}`))
	resp := serve(s, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the command answered %d", resp.StatusCode)
	}
	if gotRole != "viewer" {
		t.Fatalf("the command ran as %q, want the role of the dashboard", gotRole)
	}
	if gotCmd != "agents.list" {
		t.Fatalf("the command is %q, so the whitespace was not trimmed", gotCmd)
	}
	if gotArgs == nil {
		t.Fatal("a null argument map reached the dispatcher as nil")
	}
	var answer map[string]any
	body, _ := io.ReadAll(resp.Body)
	_ = json.Unmarshal(body, &answer)
	if ok, _ := answer["ok"].(bool); !ok {
		t.Fatalf("the answer does not say ok: %s", body)
	}
	if _, ok := answer["data"]; !ok {
		t.Fatalf("the answer does not carry the data: %s", body)
	}
}

// TestTheRefusalOfTheCommandReachesThePage proves that a command the role
// table refuses is reported with the reason the server gave.
//
// The console prints that reason; a dashboard that answered "error" would
// make the operator look in the server's log for the command they can read
// in the page.
func TestTheRefusalOfTheCommandReachesThePage(t *testing.T) {
	s := aDashboard(t, Config{
		Dispatch: func(role, cmd string, args map[string]any) (any, error) {
			return nil, errors.New("permission denied: agents.kill needs operator")
		},
	})
	req := httptest.NewRequest(http.MethodPost, "/api/rpc?token="+testToken,
		strings.NewReader(`{"cmd":"agents.kill"}`))
	resp := serve(s, req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("the refusal answered %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), "permission denied") || !strings.Contains(string(body), "needs operator") {
		t.Fatalf("the refusal lost the reason: %s", body)
	}
	// A dashboard without a dispatcher does not run commands at all, and
	// says so with a code that is not a refusal: the endpoint exists and
	// is not wired, which is a deployment and not a policy.
	s = aDashboard(t, Config{})
	req = httptest.NewRequest(http.MethodPost, "/api/rpc?token="+testToken, strings.NewReader(`{"cmd":"agents.list"}`))
	if resp := serve(s, req); resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("a dashboard with no dispatcher answered %d", resp.StatusCode)
	}
}

// TestTheSubmissionQueuesTheTaskAndSaysWhichOne proves the one write the
// dashboard exists for.
//
// The page prints the id of the task it queued, so the answer carries the
// task, the agent and the kind; a 202 with no body would leave the operator
// with a spinner.
func TestTheSubmissionQueuesTheTaskAndSaysWhichOne(t *testing.T) {
	s := aDashboard(t, Config{})
	req := httptest.NewRequest(http.MethodPost, "/api/task?token="+testToken,
		strings.NewReader(`{"id":"agent-one","kind":"shell","args":{"cmd":"id"}}`))
	resp := serve(s, req)
	if resp.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("a valid submission answered %d: %s", resp.StatusCode, body)
	}
	var answer map[string]any
	body, _ := io.ReadAll(resp.Body)
	if err := json.Unmarshal(body, &answer); err != nil {
		t.Fatalf("the answer is not JSON: %v (%s)", err, body)
	}
	for _, key := range []string{"task_id", "agent_id", "kind"} {
		if v, _ := answer[key].(string); v == "" {
			t.Fatalf("the answer has no %s: %s", key, body)
		}
	}
	if answer["agent_id"] != "agent-one" || answer["kind"] != "shell" {
		t.Fatalf("the answer names another task: %s", body)
	}
	// And the task is really there: the panel that lists tasks shows it.
	tasks := get(t, s, "/api/tasks")
	if count := tasks["count"].(float64); int(count) != 1 {
		t.Fatalf("the queue holds %v tasks after one submission", count)
	}
}

// TestAnUnknownAgentIsRefusedByTheSubmit proves that the dashboard does not
// queue work for a host that is not in the inventory.
//
// The hub is the gate, and the dashboard passes its refusal through with the
// code of a bad request: the page asked for something that cannot be done,
// and the reason is the one the hub gave.
func TestAnUnknownAgentIsRefusedByTheSubmit(t *testing.T) {
	s := aDashboard(t, Config{})
	req := httptest.NewRequest(http.MethodPost, "/api/task?token="+testToken,
		strings.NewReader(`{"id":"agent-nobody","kind":"shell"}`))
	resp := serve(s, req)
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("a task for an unknown agent answered %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	if len(strings.TrimSpace(string(body))) == 0 {
		t.Fatal("the refusal has no reason")
	}
}

// TestTheMetricsAreThePrometheusFormat proves the metrics endpoint is what a
// scraper reads.
//
// A scraper is unforgiving: every family needs its HELP and TYPE lines, and a
// value has to be a number, not Go's formatting of one.  The test reads the
// body line by line and checks the shape, which is the only thing a scraper
// checks too.
func TestTheMetricsAreThePrometheusFormat(t *testing.T) {
	s := aDashboard(t, Config{})
	req := httptest.NewRequest(http.MethodGet, "/metrics?token="+testToken, nil)
	resp := serve(s, req)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the metrics answered %d", resp.StatusCode)
	}
	if got := resp.Header.Get("Content-Type"); !strings.HasPrefix(got, "text/plain") {
		t.Fatalf("the metrics are served as %q", got)
	}
	if got := resp.Header.Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("the metrics may be cached: %q", got)
	}
	body, _ := io.ReadAll(resp.Body)
	lines := strings.Split(strings.TrimSpace(string(body)), "\n")
	if len(lines) < 10 {
		t.Fatalf("the metrics are %d lines: %s", len(lines), body)
	}
	families := map[string]bool{}
	var open []string
	for _, ln := range lines {
		switch {
		case strings.HasPrefix(ln, "# HELP "):
			name := strings.Fields(ln)[2]
			families[name] = true
		case strings.HasPrefix(ln, "# TYPE "):
			fields := strings.Fields(ln)
			if len(fields) != 4 {
				t.Fatalf("a TYPE line is not four words: %q", ln)
			}
			open = append(open, fields[2])
		case strings.HasPrefix(ln, "#"):
			// Any other comment is the scraper's business.
		default:
			fields := strings.Fields(ln)
			if len(fields) != 2 {
				t.Fatalf("a value line is not two words: %q", ln)
			}
			// The value parses as a number: a NaN or an infinity is
			// still a number to a scraper, but Go's %v of a duration
			// is not.
			if _, err := strconv.ParseFloat(fields[1], 64); err != nil {
				t.Fatalf("the value of %s is not a number: %q", fields[0], fields[1])
			}
		}
	}
	// Every family that ended up in the body was declared, and the ones
	// the page reads are there by name.
	for _, want := range []string{"umbra_uptime_seconds", "umbra_quiet"} {
		if !families[want] {
			t.Fatalf("the metrics have no %s: %s", want, body)
		}
	}
}

// TestThePageIsNotTheNumberOfTheEngagement proves the boundary the dashboard
// draws: /healthz and the page are public, and the numbers are not.
//
// /healthz is the one address a load balancer needs; the page is a shell with
// no data in it.  Everything that carries a fact about the engagement asks
// for the token, and the test walks a list of them so that a new endpoint
// added without the wrapper is caught here.
func TestThePageIsNotTheNumberOfTheEngagement(t *testing.T) {
	s := aDashboard(t, Config{})
	for _, path := range []string{
		"/api/agents", "/api/tasks", "/api/events", "/api/stats", "/api/queue",
		"/api/pivot", "/api/persistence", "/api/credentials", "/api/workflows",
		"/api/alerts", "/api/operators", "/api/output", "/metrics", "/api/stream",
	} {
		resp := serve(s, httptest.NewRequest(http.MethodGet, path, nil))
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("%s answered %d without a token", path, resp.StatusCode)
		}
		_ = resp.Body.Close()
	}
	// A path that does not exist is still refused without the token: the
	// dashboard does not tell a stranger which endpoints it has.
	resp := serve(s, httptest.NewRequest(http.MethodGet, "/api/nothing", nil))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("an unknown path answered %d without a token", resp.StatusCode)
	}
	// With the token it is a 404 and not a 200.
	resp = serve(s, httptest.NewRequest(http.MethodGet, "/api/nothing?token="+testToken, nil))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("an unknown path answered %d with the token", resp.StatusCode)
	}
	// The page itself is only the page: anything that is not the root is
	// not turned into the page by the catch-all handler.
	resp = serve(s, httptest.NewRequest(http.MethodGet, "/index.html?token="+testToken, nil))
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a second path answered %d, want 404", resp.StatusCode)
	}
}

// TestTheDashboardRefusesToListenWithoutAToken proves the one guard that is
// in Serve and not in the wrapper.
//
// Every request is checked against the token, so an empty token is not a
// dashboard with a weak token: it is a dashboard whose comparison is against
// the empty string, and equalSecret("", "") is true.  The comparison is not
// allowed to degenerate, and Serve refuses to start before it can.
func TestTheDashboardRefusesToListenWithoutAToken(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, _ := store.Open("")
	s := New(Config{Listen: "127.0.0.1:0"}, hub.New(config.Default(), st, log), log)
	if err := s.Serve(contextForTest()); err == nil {
		t.Fatal("the dashboard listened without a token")
	} else if !strings.Contains(err.Error(), "token") {
		t.Fatalf("the refusal does not say the token is the reason: %v", err)
	}
	// No listener is no dashboard, and it is not an error: a server that
	// does not use the dashboard starts without one.
	quiet := New(Config{}, hub.New(config.Default(), st, log), log)
	if err := quiet.Serve(contextForTest()); err != nil {
		t.Fatalf("a dashboard with no address was an error: %v", err)
	}
}

// TestTheDashboardServesUntilTheContextEnds proves that Serve is a listener
// and a shutdown, in that order.
//
// It binds a loopback address the kernel picks, asks for the page with the
// token, and cancels the context: the call has to return without an error and
// without the socket.  The port is read from the log line, which is the only
// place the chosen port is written; the alternative is a fixed port that the
// test would sometimes have to share.
func TestTheDashboardServesUntilTheContextEnds(t *testing.T) {
	logged := &aSafeBuffer{}
	log := slog.New(slog.NewTextHandler(logged, nil))
	st, _ := store.Open("")
	s := New(Config{Listen: "127.0.0.1:0", Token: testToken}, hub.New(config.Default(), st, log), log)

	ctx, cancel := contextForTestChosen()
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()

	addr := waitForListenAddress(t, logged)
	req, _ := http.NewRequest(http.MethodGet, "http://"+addr+"/api/agents", nil)
	req.Header.Set("Authorization", "Bearer "+testToken)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("the dashboard did not answer: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the listening dashboard answered %d", resp.StatusCode)
	}
	// A second request without the token is refused by the same listener.
	bare, err := http.Get("http://" + addr + "/api/agents")
	if err != nil {
		t.Fatalf("the dashboard did not answer a bare request: %v", err)
	}
	_ = bare.Body.Close()
	if bare.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the listener answered %d without a token", bare.StatusCode)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the dashboard returned an error after its context ended: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the dashboard did not stop when its context ended")
	}
	// The socket is gone: a second dashboard may take it, which is the
	// observable meaning of "the shutdown finished".
	c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond)
	if err == nil {
		_ = c.Close()
		t.Fatalf("the listener still accepts connections at %s", addr)
	}
}

// waitForListenAddress reads the address Serve logged, which is the only
// place the chosen port appears.
func waitForListenAddress(t *testing.T, logged *aSafeBuffer) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, line := range strings.Split(logged.String(), "\n") {
			if i := strings.Index(line, "addr="); i >= 0 {
				addr := line[i+len("addr="):]
				if j := strings.IndexAny(addr, " \t"); j >= 0 {
					addr = addr[:j]
				}
				if addr != "" {
					return addr
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the dashboard never said where it listens: %s", logged.String())
	return ""
}

// TestAnAddressAlreadyTakenIsAnError proves that a dashboard that cannot
// bind says so instead of pretending.
//
// The operator starts the server once, then a second copy takes the port:
// the second copy's dashboard would otherwise be a log line that says it is
// listening and an operator who cannot find out why the page does not change.
func TestAnAddressAlreadyTakenIsAnError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("take a port: %v", err)
	}
	defer func() { _ = ln.Close() }()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, _ := store.Open("")
	s := New(Config{Listen: ln.Addr().String(), Token: testToken}, hub.New(config.Default(), st, log), log)
	if err := s.Serve(contextForTest()); err == nil {
		t.Fatal("the dashboard bound a port that was already taken")
	} else if !strings.Contains(err.Error(), "dash:") {
		t.Fatalf("the refusal does not name the dashboard: %v", err)
	}
}

// aSafeBuffer is a write buffer two goroutines may share: Serve logs from
// its own goroutine while the test reads the address it logged.  The mutex is
// the test's, and it is here because the race detector is right about the
// alternative -- a plain bytes.Buffer between two goroutines is a data race,
// and the first version of this test had one.
type aSafeBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *aSafeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *aSafeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// contextForTest is a context that is already done: the calls it guards
// return at once, which is what a test of a refusal wants.
func contextForTest() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

// contextForTestChosen is a context and its cancel, for the test that has to
// let the listener run and then stop it.
func contextForTestChosen() (context.Context, context.CancelFunc) {
	return context.WithCancel(context.Background())
}
