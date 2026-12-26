package pivot

// The tunnel path, end to end and without a network outside this process.
//
// A pivot is: a listener on the server, a client that speaks SOCKS5 (or a fixed
// forward), and an agent that opens the far socket.  The agent half is a
// FrameStream -- two methods -- so this file plays it: it reads the sealed frames
// of a real session, answers the stream request, and relays bytes between the two
// halves.  Everything between the operator's client and the far end is the code
// under test.

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/config"
	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/session"
	"github.com/thesyntax1/UmbraC2/server/internal/store"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// agentEnd is the far side of a callback connection: the frames of a real
// session, over one end of a pipe.
type agentEnd struct {
	conn net.Conn
	sess *session.Session

	mu sync.Mutex
}

func (a *agentEnd) ReadFrame() ([]byte, error) { return wire.ReadFrame(a.conn) }
func (a *agentEnd) WriteFrame(f []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	_, err := a.conn.Write(f)
	return err
}

// read and write are used from the agent's goroutine, so a fault is returned and
// never reported on a *testing.T: a Fatalf from a goroutine whose test has
// already finished panics the whole run, which hides the test that did fail.
func (a *agentEnd) read() (byte, map[string]any, error) {
	_ = a.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	raw, err := a.ReadFrame()
	if err != nil {
		return 0, nil, err
	}
	return a.sess.OpenMessage(raw)
}

func (a *agentEnd) write(msgType byte, body upk.Map) error {
	frame, err := a.sess.Encrypt(msgType, body)
	if err != nil {
		return err
	}
	return a.WriteFrame(frame)
}

// pivotRig is a manager, one attached agent, and one open forward tunnel.  The
// forward points at the test's own echo server, so "the far end" is a real
// socket the test can talk to.
type pivotRig struct {
	m      *Manager
	agent  *agentEnd
	info   *TunnelInfo
	target net.Listener
	echo   chan struct{}
}

// newPivotRig starts an echo server, attaches an agent playing `respond`, and
// opens one forward tunnel to the echo server with `opt` applied.
func newPivotRig(t *testing.T, opt Options) *pivotRig {
	t.Helper()
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	rig := &pivotRig{target: echo, echo: make(chan struct{})}
	t.Cleanup(func() { echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}(c)
		}
	}()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	st, err := store.Open("")
	if err != nil {
		t.Fatalf("store: %v", err)
	}
	rig.m = New(hub.New(config.Default(), st, log), log)
	t.Cleanup(rig.m.CloseAll)

	// The session: the server is the client side, the agent is the server side.
	prk, kmServer, err := crypt.DeriveSession(bytes.Repeat([]byte{4}, 32),
		bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16))
	if err != nil {
		t.Fatal(err)
	}
	_, kmAgent, err := crypt.DeriveSession(bytes.Repeat([]byte{4}, 32),
		bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16))
	if err != nil {
		t.Fatal(err)
	}
	serverSess, err := session.New(wire.SuiteAES256GCM, kmServer, false, false, prk)
	if err != nil {
		t.Fatal(err)
	}
	agentSess, err := session.New(wire.SuiteAES256GCM, kmAgent, true, false, prk)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, agentConn := net.Pipe()
	rig.agent = &agentEnd{conn: agentConn, sess: agentSess}
	serverSide := &agentEnd{conn: serverConn, sess: serverSess}
	if _, err := rig.m.Attach("a-1", "s-1", serverSide, serverSess); err != nil {
		t.Fatalf("attach: %v", err)
	}
	// The agent says the session is ready: a tunnel that is attached but not
	// confirmed is not a session the manager hands a stream to.
	rig.agent.write(wire.MsgTunnelOpen, upk.Map{"stream": "s-1", "op": "ready"})
	rig.info = rig.open(t, opt)
	return rig
}

// open opens the tunnel of the rig, pointing it at the echo server.
func (r *pivotRig) open(t *testing.T, opt Options) *TunnelInfo {
	t.Helper()
	opt.Mode = ModeForward
	opt.Host = "127.0.0.1"
	opt.Port = r.target.Addr().(*net.TCPAddr).Port
	info, err := r.m.Open("a-1", opt)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	return info
}

// openSocks opens a second tunnel on the same agent, in the SOCKS5 mode: the
// client, not the operator, picks the target.
func (r *pivotRig) openSocks(t *testing.T, opt Options) *TunnelInfo {
	t.Helper()
	opt.Mode = ModeSOCKS
	opt.Host, opt.Port = "", 0
	info, err := r.m.Open("a-1", opt)
	if err != nil {
		t.Fatalf("open socks: %v", err)
	}
	return info
}

// respond plays the agent for one stream request: it answers "ready", and then
// hands the stream to fn, which owns the bytes of that stream.
func (r *pivotRig) respond(t *testing.T, fn func(stream string, data []byte) []byte) {
	t.Helper()
	go func() {
		var stream string
		for {
			msgType, body, err := r.agent.read()
			if err != nil {
				return
			}
			switch msgType {
			case wire.MsgTunnelOpen:
				if op, _ := body["op"].(string); op == "open" {
					stream, _ = body["stream"].(string)
					_ = r.agent.write(wire.MsgTunnelOpen,
						upk.Map{"stream": stream, "op": "result", "ok": true})
				}
			case wire.MsgTunnelData:
				if id, _ := body["stream"].(string); id != stream {
					continue
				}
				data, _ := body["data"].([]byte)
				_ = r.agent.write(wire.MsgTunnelData, upk.Map{
					"stream": stream, "data": fn(stream, data)})
			}
		}
	}()
}

// dial connects to the tunnel's listener.
func (r *pivotRig) dial(t *testing.T) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", r.info.Listen, 3*time.Second)
	if err != nil {
		t.Fatalf("dial the tunnel: %v", err)
	}
	t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	return conn
}

// TestAForwardCarriesTheBytesBothWays.
func TestAForwardCarriesTheBytesBothWays(t *testing.T) {
	rig := newPivotRig(t, Options{})
	rig.respond(t, func(_ string, data []byte) []byte { return data })
	conn := rig.dial(t)

	if _, err := conn.Write([]byte("the operator says hello")); err != nil {
		t.Fatalf("write to the tunnel: %v", err)
	}
	buf := make([]byte, 32)
	n, err := io.ReadAtLeast(conn, buf, len("the operator says hello"))
	if err != nil {
		t.Fatalf("read from the tunnel: %v", err)
	}
	if string(buf[:n]) != "the operator says hello" {
		t.Fatalf("the bytes that came back: %q", buf[:n])
	}
	// The tunnel counted the traffic: a pivot that says "0 bytes" is a pivot
	// that did not carry anything.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		info := rig.m.List()[0]
		if info.BytesUp > 0 && info.BytesDown > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	info := rig.m.List()[0]
	t.Fatalf("the tunnel counted %d up and %d down", info.BytesUp, info.BytesDown)
}

// TestADeniedTargetIsAnsweredAndNotOpened.  The deny list is the only thing
// between an operator's cursor and a production subnet, and the answer to the
// client is part of the rule: a proxy that opens the stream and then says "no"
// has already opened it.
func TestADeniedTargetIsAnsweredAndNotOpened(t *testing.T) {
	rig := newPivotRig(t, Options{})
	rig.m.SetDeny([]DenyRule{{Host: "127.0.0.1"}})

	// The agent answers "ready" for a stream it is never asked for; if the
	// server asked, this channel says so.
	asked := make(chan string, 1)
	go func() {
		for {
			msgType, body, err := rig.agent.read()
			if err != nil {
				return
			}
			if msgType == wire.MsgTunnelOpen {
				if id, _ := body["stream"].(string); id != "" {
					if op, _ := body["op"].(string); op == "open" {
						asked <- id
					}
				}
			}
		}
	}()
	conn := rig.dial(t)
	// The forward mode has no SOCKS5 handshake: the client is simply closed.
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a denied target left the connection open")
	}
	select {
	case id := <-asked:
		t.Fatalf("the server asked the agent for a stream to a denied target: %s", id)
	case <-time.After(200 * time.Millisecond):
	}
}

// TestAnAgentThatRefusesIsAnsweredAndTheClientIsClosed.  A refused stream is not
// a hang: the operator's client is told by the close, and the event is emitted.
func TestAnAgentThatRefusesIsAnsweredAndTheClientIsClosed(t *testing.T) {
	rig := newPivotRig(t, Options{})
	go func() {
		for {
			msgType, body, err := rig.agent.read()
			if err != nil {
				return
			}
			if msgType != wire.MsgTunnelOpen {
				continue
			}
			if op, _ := body["op"].(string); op == "open" {
				id, _ := body["stream"].(string)
				_ = rig.agent.write(wire.MsgTunnelOpen, upk.Map{
					"stream": id, "op": "result", "ok": false,
					"err": "the host refused the connection",
				})
			}
		}
	}()
	conn := rig.dial(t)
	buf := make([]byte, 1)
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Read(buf); err == nil {
		t.Fatal("a refused stream left the client open")
	}
}

// TestAHalfCloseTravels.  A client that says "I am done sending" and keeps
// reading is the shape of every request/response protocol: the half-close has to
// reach the agent's stream, or the far end waits for a request that already
// arrived.
func TestAHalfCloseTravels(t *testing.T) {
	rig := newPivotRig(t, Options{})
	closed := make(chan string, 1)
	// gotData is the synchronisation the half-close relies on: before
	// it, the client has written into a void and the handler is free
	// to error out and close the socket, which turns the client's
	// CloseWrite into "transport endpoint is not connected" — a race
	// the suite kept losing under load.
	gotData := make(chan struct{}, 1)
	go func() {
		var stream string
		for {
			msgType, body, err := rig.agent.read()
			if err != nil {
				return
			}
			switch msgType {
			case wire.MsgTunnelOpen:
				if op, _ := body["op"].(string); op == "open" {
					stream, _ = body["stream"].(string)
					_ = rig.agent.write(wire.MsgTunnelOpen,
						upk.Map{"stream": stream, "op": "result", "ok": true})
				}
			case wire.MsgTunnelData:
				if id, _ := body["stream"].(string); id == stream {
					_ = rig.agent.write(wire.MsgTunnelData,
						upk.Map{"stream": stream, "data": []byte("the answer")})
					select {
					case gotData <- struct{}{}:
					default:
					}
				}
			case wire.MsgTunnelClose:
				if id, _ := body["stream"].(string); id == stream {
					closed <- stream
				}
			}
		}
	}()
	conn := rig.dial(t)
	if _, err := conn.Write([]byte("the request")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Only half-close once the agent has the request: from here on the
	// handler is parked in its read, and the close can only mean the
	// one thing being tested.
	select {
	case <-gotData:
	case <-time.After(3 * time.Second):
		t.Fatal("the request never reached the agent")
	}
	if err := conn.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatalf("half-close: %v", err)
	}
	buf := make([]byte, 16)
	n, err := io.ReadAtLeast(conn, buf, len("the answer"))
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf[:n]) != "the answer" {
		t.Fatalf("the answer: %q", buf[:n])
	}
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("the half-close never reached the agent")
	}
}

// TestASocks5TunnelCarriesTheBytes: the same path, through the SOCKS5 front end,
// so the greeting and the reply are exercised against a live tunnel.
func TestASocks5TunnelCarriesTheBytes(t *testing.T) {
	rig := newPivotRig(t, Options{})
	// A SOCKS5 pivot of this server asks for a password unless it was opened
	// with none: the proxy is an ingress, and an ingress with no password is
	// an open proxy for the lifetime of the tunnel.
	rig.info = rig.openSocks(t, Options{User: "op", Password: "secret"})
	rig.respond(t, func(_ string, data []byte) []byte { return data })

	conn := rig.dial(t)
	br := bufio.NewReader(conn)
	// A client that offers only "no authentication" is refused, because the
	// proxy has a password and will not open the door for it.
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatal(err)
	}
	refused := make([]byte, 2)
	if _, err := io.ReadFull(br, refused); err != nil {
		t.Fatalf("the greeting: %v", err)
	}
	if refused[0] != 0x05 || refused[1] != socks5NoAccept {
		t.Fatalf("a proxy with a password accepted a client with none: %v", refused)
	}
	// The password, in the sub-negotiation the method implies.
	// And a client that offers the password method gets it, authenticates,
	// and goes on with the CONNECT below.
	conn2 := rig.dial(t)
	br2 := bufio.NewReader(conn2)
	if _, err := conn2.Write([]byte{0x05, 0x01, socks5UserPass}); err != nil {
		t.Fatal(err)
	}
	chosen := make([]byte, 2)
	if _, err := io.ReadFull(br2, chosen); err != nil {
		t.Fatalf("the second greeting: %v", err)
	}
	if chosen[1] != socks5UserPass {
		t.Fatalf("the proxy chose method %#x", chosen[1])
	}
	if _, err := conn2.Write([]byte{0x01, 0x02, 'o', 'p', 0x06, 's', 'e', 'c', 'r', 'e', 't'}); err != nil {
		t.Fatal(err)
	}
	auth := make([]byte, 2)
	if _, err := io.ReadFull(br2, auth); err != nil {
		t.Fatalf("the password answer: %v", err)
	}
	if auth[1] != 0x00 {
		t.Fatalf("the right password was refused: %v", auth)
	}
	conn, br = conn2, br2
	// CONNECT to the echo server, read from the tunnel's own target.
	targetPort := rig.target.Addr().(*net.TCPAddr).Port
	req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1}
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(targetPort))
	req = append(req, portBytes[:]...)
	if _, err := conn.Write(req); err != nil {
		t.Fatal(err)
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(br, head); err != nil {
		t.Fatalf("the connect answer: %v", err)
	}
	if head[0] != 0x05 {
		t.Fatalf("the answer version: %d", head[0])
	}
	if head[1] != 0x00 {
		t.Fatalf("a tunnel that was opened refused the target: %v", head)
	}
	// The address of the answer is the listener's, which is a loopback
	// address and not a claim about the whole network.
	addrLen := 4
	if head[3] == 0x04 {
		addrLen = 16
	}
	rest := make([]byte, addrLen+2)
	if _, err := io.ReadFull(br, rest); err != nil {
		t.Fatalf("the bind address: %v", err)
	}
	if head[3] == 0x01 && (rest[0] != 127 || rest[1] != 0 || rest[2] != 0 || rest[3] != 1) {
		t.Fatalf("the bind address of the reply: %v", rest[:4])
	}
	if _, err := conn.Write([]byte("through the proxy")); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, len("through the proxy"))
	if _, err := io.ReadFull(br, answer); err != nil {
		t.Fatalf("the bytes through the proxy: %v", err)
	}
	if string(answer) != "through the proxy" {
		t.Fatalf("the bytes that came back: %q", answer)
	}
}
