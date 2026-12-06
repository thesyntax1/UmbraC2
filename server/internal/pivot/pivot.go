// Package pivot implements agent-assisted pivoting.
//
// A beacon that can reach the team server opens a *callback session*: the
// server asks the agent (with a `tunnel` task) to dial back, and the agent
// answers on the agent listener with a HELLO that carries the tunnel session
// id. The two ends then multiplex logical streams over that one connection:
//
//	server -> agent   TUNNEL_OPEN  {stream, op:"open",   host, port}
//	agent  -> server  TUNNEL_OPEN  {stream, op:"result", ok, err}
//	both              TUNNEL_DATA  {stream, data}
//	both              TUNNEL_CLOSE {stream, reason}
//
// On top of that the package exposes the two things an operator actually
// wants: a SOCKS5 proxy and a plain TCP port forward. Both bind to loopback
// by default, because a pivot that listens on every interface is an ingress
// into the internal network for anybody who can reach the server.
//
// The callback is agent-initiated on purpose: it works from inside networks
// where the team server cannot reach the agent, and it survives the agent
// being behind NAT.
package pivot

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/hub"
	"github.com/thesyntax1/UmbraC2/server/internal/session"
	"github.com/thesyntax1/UmbraC2/server/internal/upk"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// TaskKindTunnel is the task kind that asks a beacon to open a callback
// session with the team server.
const TaskKindTunnel = "tunnel"

// Modes a tunnel can run in.
const (
	// ModeSOCKS exposes a SOCKS5 proxy: the client picks the target.
	ModeSOCKS = "socks"
	// ModeForward forwards a local port to one fixed remote host:port.
	ModeForward = "forward"
)

// The ways a pivot resolves a name.
const (
	// DNSRemote lets the target resolve the name.  The name of an
	// internal host never leaves the network it belongs to, because the
	// server never sees it.
	DNSRemote = "remote"
	// DNSLocal resolves the name on the server before the agent connects.
	DNSLocal = "local"
)

// Limits. They are deliberately small: every open stream costs a file
// descriptor on the agent and a goroutine here.
const (
	// MaxSessions bounds the number of agents that may hold a session.
	MaxSessions = 64
	// MaxStreamsPerSession bounds the concurrent streams of one session.
	MaxStreamsPerSession = 128
	// MaxPendingOpens bounds the number of unanswered tunnel requests.
	MaxPendingOpens = 32
	// OpenTimeout is how long the server waits for the agent to dial back.
	OpenTimeout = 30 * time.Second
	// StreamTimeout is how long the server waits for a stream to be opened.
	StreamTimeout = 30 * time.Second
	// ChunkSize is the payload size of one TUNNEL_DATA frame.
	ChunkSize = 32 * 1024
	// StreamBuffer is how many chunks may queue for one stream.
	StreamBuffer = 64
)

// FrameStream is the transport a tunnel session needs. link.FrameStream
// satisfies it, which keeps this package independent of the transports.
type FrameStream interface {
	ReadFrame() ([]byte, error)
	WriteFrame(frame []byte) error
}

// TunnelInfo is the operator-visible description of one tunnel.
type TunnelInfo struct {
	Stream    string    `json:"stream"`
	AgentID   string    `json:"agent_id"`
	Mode      string    `json:"mode"`
	Listen    string    `json:"listen"`
	Host      string    `json:"host,omitempty"`
	Port      int       `json:"port,omitempty"`
	Opened    time.Time `json:"opened"`
	Streams   int       `json:"streams"`
	BytesUp   int64     `json:"bytes_up"`
	BytesDown int64     `json:"bytes_down"`
	State     string    `json:"state"`
	// Claim is the name the operator gave to this pivot.  Releasing the
	// claim tears the pivot down.
	Claim string `json:"claim,omitempty"`
	// Through is the agent this pivot is chained through.  It is empty
	// for the first hop and names the previous agent for the others.
	Through string `json:"through,omitempty"`
	// Via is the way the operator wrote: the labels of the hops as one
	// string.  The resolved agent ids are Path; Via stays the words of
	// the operator, so the map can show what was meant next to what is.
	Via string `json:"via,omitempty"`
	// Path is the chain of hops after the first agent: the server walks
	// it, so the operator only names the far end.
	Path []string `json:"path,omitempty"`
	// DNS is "remote" when the target resolves the name and "local" when
	// the server resolves it before the agent connects.
	DNS string `json:"dns,omitempty"`
	// Pipe is true when the pivot listens on a named pipe instead of a
	// TCP socket.
	Pipe bool `json:"pipe,omitempty"`
	// Expires is when the door closes itself, zero when it has no lease.
	Expires time.Time `json:"expires,omitempty"`
	// LastActivity is when the pivot moved bytes the last time.
	LastActivity time.Time `json:"last_activity"`
}

// Options are the settings of one pivot.
type Options struct {
	// Mode is "socks" (the client picks the target) or "forward" (the
	// target is fixed).
	Mode string
	// Host and Port are the target of a forward.
	Host string
	Port int
	// Listen is the local bind address.  The default is a random
	// loopback port.
	Listen string
	// DNS is "remote" (the target resolves the name) or "local" (the
	// server resolves it).  The default is "remote": the name of an
	// internal host must not leave the network it belongs to.
	DNS string
	// Loopback forces the listener onto the loopback of the server, no
	// matter what the operator asked for.  A pivot that listens on every
	// interface is an ingress into the internal network.
	Loopback bool
	// Claim is the name the operator gave to this pivot.
	Claim string
	// Through is the agent this pivot is chained through.
	Through string
	// Path is the chain of hops after the first agent.  Every further hop
	// is reached through the peer link of the previous one.
	Path []string
	// User and Password are the credentials the SOCKS5 proxy asks for.
	// An empty user means the proxy is open to everybody who can reach
	// its listener.
	User     string
	Password string
	// Pipe asks for a named pipe instead of a TCP socket.  A named pipe
	// is the Windows equivalent of a Unix socket: it lives in the file
	// system of the host and only a process on the host can open it.
	Pipe bool
	// PipeName is the name of the pipe.  The default is a name that
	// carries the id of the tunnel.
	PipeName string
	// TTL is the lease of the tunnel in seconds.  Zero means the door
	// stands until somebody closes it; anything else means it closes
	// itself when the time is up.  A lease is the answer to the oldest
	// sin of the trade: the pivot opened for ten minutes of work and
	// forgotten for three weeks.  The floor is one minute and the
	// ceiling is a day: shorter is nobody's schedule, longer is the sin
	// the lease exists against.
	TTL int
	// Via is the way the operator says a chain walks: comma- or
	// hyphen-separated labels of the hops, e.g. "gateway,dmz-host".  The
	// manager resolves it into Path before it opens anything, so the
	// wire always carries agent ids and the answer always says where
	// the way actually went.
	Via string
}

// relayStream is the byte stream of a pivot.
//
// It is what the local connection and the far end share: the bytes of the
// client go in, the bytes of the target come out.  A tunnel stream and a
// peer stream are both one.
type relayStream interface {
	io.Reader
	io.Writer
	io.Closer
	// CloseWrite tells the far end that this side is done sending.
	CloseWrite()
}

// streamOpener opens a stream through a session.
//
// The callback session of an agent and a peer link are both one: the server
// asks, the far end opens.
type streamOpener interface {
	openStream(host string, port int) (relayStream, error)
}

// Manager owns every tunnel, tunnel session and local listener.
type Manager struct {
	hub *hub.Hub
	log *slog.Logger

	mu       sync.Mutex
	sessions map[string]*tunnelSession // agent id -> callback session
	tunnels  map[string]*tunnel        // tunnel id -> tunnel
	pending  map[string]*pendingOpen   // agent id -> unanswered request
	closed   bool

	// claims maps the name of a claim to the tunnels it holds.  The
	// operator releases a claim to tear every tunnel of it down.
	claims map[string][]string
	// clients is the accounting of the SOCKS5 clients.
	clients map[string]*clientAccount
	// connections is the log of the last connections of the proxy.
	connections []connectionRecord
	// deny is the list of hosts and ports the proxy refuses.
	deny []denyRule
	// psk is the key of the peer link: it is the agent key, the one two
	// beacons of the same team already hold.
	psk []byte
}

// SetPSK installs the key of the peer link.
//
// The peer link is authenticated with the agent key: the beacons of one
// team already share it, so a beacon can be reached by its neighbour
// without the server carrying anything new.
func (m *Manager) SetPSK(psk []byte) {
	m.mu.Lock()
	m.psk = append([]byte(nil), psk...)
	m.mu.Unlock()
}

// New creates a pivot manager.
func New(h *hub.Hub, log *slog.Logger) *Manager {
	if log == nil {
		log = slog.Default()
	}
	return &Manager{
		hub:      h,
		log:      log,
		sessions: make(map[string]*tunnelSession),
		tunnels:  make(map[string]*tunnel),
		pending:  make(map[string]*pendingOpen),
		claims:   make(map[string][]string),
		clients:  make(map[string]*clientAccount),
	}
}

// SetDeny installs the list of hosts and ports the proxy refuses.
//
// The rule is a host and a port; a port of zero matches every port of the
// host.  A name matches the names the client asked for, an address matches
// the address the server resolved.
func (m *Manager) SetDeny(rules []DenyRule) {
	m.mu.Lock()
	m.deny = nil
	for _, rule := range rules {
		host := strings.TrimSpace(rule.Host)
		if host == "" {
			continue
		}
		m.deny = append(m.deny, denyRule{host: host, port: rule.Port})
	}
	m.mu.Unlock()
}

// Open creates a tunnel through agentID and starts its local listener.
//
// The mode is "socks" (the client picks the target) or "forward" (the
// target is fixed).  The listen address is the local bind address; the
// default is a random loopback port, and the caller learns the real
// address from the returned TunnelInfo.
//
// The listener is bound before the agent is asked for a session: a pivot
// that is not listening yet is a pivot an operator cannot use, and the
// session is only needed when the first connection arrives.  That is also
// what lets a forward survive the re-connect of its agent.
func (m *Manager) Open(agentID string, opt Options) (*TunnelInfo, error) {
	mode := opt.Mode
	switch mode {
	case "":
		mode = ModeSOCKS
	case ModeSOCKS, ModeForward:
	default:
		return nil, fmt.Errorf("pivot: unknown mode %q", mode)
	}
	if agentID == "" {
		return nil, errors.New("pivot: an agent id is required")
	}
	if mode == ModeForward {
		if opt.Host == "" {
			return nil, errors.New("pivot: forward mode needs a remote host")
		}
		if opt.Port <= 0 || opt.Port > 65535 {
			return nil, errors.New("pivot: forward mode needs a valid remote port")
		}
	}
	dns := opt.DNS
	switch dns {
	case "":
		dns = DNSRemote
	case DNSRemote, DNSLocal:
	default:
		return nil, fmt.Errorf("pivot: unknown dns mode %q", dns)
	}
	// The chain of hops after the first agent.  Every hop has to be a
	// different agent: a pivot that goes through itself would loop.
	path := make([]string, 0, len(opt.Path))
	seen := map[string]bool{agentID: true}
	for _, hop := range opt.Path {
		hop = strings.TrimSpace(hop)
		if hop == "" {
			continue
		}
		if seen[hop] {
			return nil, fmt.Errorf("pivot: the agent %q is already on the path", hop)
		}
		seen[hop] = true
		path = append(path, hop)
	}
	listen := opt.Listen
	if listen == "" {
		listen = "127.0.0.1:0"
	}
	// The bounds of a lease: under a minute is nobody's schedule, over a
	// day is the sin the lease exists against.
	if opt.TTL != 0 && (opt.TTL < 60 || opt.TTL > 86400) {
		return nil, errors.New("pivot: a lease is between a minute and a day")
	}
	if opt.Loopback {
		listen = forceLoopback(listen)
	}
	// The id of the tunnel is drawn before the listener, because a named
	// pipe carries it in its name.
	tunnelID := newID("tun")
	var ln net.Listener
	if opt.Pipe {
		name := strings.TrimSpace(opt.PipeName)
		if name == "" {
			name = "umbra-" + tunnelID
		}
		pipeListener, err := newPipeListener(name)
		if err != nil {
			return nil, fmt.Errorf("pivot: the named pipe: %w", err)
		}
		ln = pipeListener
		listen = pipeListener.Addr().String()
	} else {
		tcpListener, err := net.Listen("tcp", listen)
		if err != nil {
			return nil, fmt.Errorf("pivot: listen %s: %w", listen, err)
		}
		ln = tcpListener
	}
	now := time.Now().UTC()
	// The lease of the door: a door without one lies the way every
	// forgotten pivot lies — a door with one answers for itself.
	expires := time.Time{}
	if opt.TTL > 0 {
		expires = now.Add(time.Duration(opt.TTL) * time.Second)
	}
	tun := &tunnel{
		id:         tunnelID,
		agentID:    agentID,
		mode:       mode,
		host:       opt.Host,
		port:       opt.Port,
		opened:     now,
		lastActive: now,
		state:      "open",
		dns:        dns,
		claim:      opt.Claim,
		through:    opt.Through,
		path:       path,
		via:        opt.Via,
		user:       opt.User,
		password:   opt.Password,
		pipe:       opt.Pipe,
		expires:    expires,
	}
	tun.listener = ln
	tun.listen = ln.Addr().String()

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		_ = ln.Close()
		return nil, errors.New("pivot: the manager is shutting down")
	}
	m.tunnels[tun.id] = tun
	if tun.claim != "" {
		m.claims[tun.claim] = append(m.claims[tun.claim], tun.id)
	}
	m.mu.Unlock()

	go m.serve(tun)
	m.log.Info("pivot tunnel opened", "tunnel", tun.id, "agent", agentID,
		"mode", mode, "listen", tun.listen, "claim", tun.claim, "pipe", tun.pipe)
	m.hub.Emit(hub.Event{Kind: "pivot.opened", AgentID: agentID, Data: map[string]any{
		"tunnel": tun.id, "mode": mode, "listen": tun.listen,
		"host": opt.Host, "port": int64(opt.Port), "claim": tun.claim,
		"through": tun.through, "dns": dns, "path": tun.path, "pipe": tun.pipe,
		"via": opt.Via, "lease": int64(opt.TTL),
	}})
	info := m.info(tun)
	return &info, nil
}

// peerAddr returns the peer address of an agent: where its peer listener
// waits.
//
// The beacon reports the address in the handshake, so the server can chain
// a pivot through it without the operator naming an address.
func (m *Manager) peerAddr(agentID string) (string, int, error) {
	for _, agent := range m.hub.Agents() {
		id, _ := agent["id"].(string)
		if id != agentID {
			continue
		}
		addr, _ := agent["p2p"].(string)
		if addr == "" {
			return "", 0, fmt.Errorf("pivot: the agent %q has no peer address", agentID)
		}
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return "", 0, fmt.Errorf("pivot: the agent %q has a bad peer address %q", agentID, addr)
		}
		number, err := strconv.Atoi(port)
		if err != nil || number <= 0 || number > 65535 {
			return "", 0, fmt.Errorf("pivot: the agent %q has a bad peer address %q", agentID, addr)
		}
		return host, number, nil
	}
	return "", 0, fmt.Errorf("pivot: unknown agent %q", agentID)
}

// openChain walks the path of the pivot and returns the stream to the
// target.
//
// The first hop is the agent the pivot belongs to.  Every further hop is
// reached through the peer link: the server asks the previous agent for a
// stream to the next one and then plays the peer on that stream.  The
// operator names the far end; the path is resolved here, from the
// addresses the beacons reported.
func (m *Manager) openChain(tun *tunnel, sess *tunnelSession, host string, port int) (relayStream, error) {
	m.mu.Lock()
	psk := append([]byte(nil), m.psk...)
	m.mu.Unlock()
	if len(tun.path) == 0 {
		return sess.openStream(host, port)
	}
	if len(psk) == 0 {
		return nil, errors.New("pivot: the peer link has no key")
	}
	var opener streamOpener = sess
	for _, hop := range tun.path {
		peerHost, peerPort, err := m.peerAddr(hop)
		if err != nil {
			return nil, err
		}
		st, err := opener.openStream(peerHost, peerPort)
		if err != nil {
			return nil, fmt.Errorf("pivot: the hop %q failed: %w", hop, err)
		}
		peerSess, err := peerDial(st, psk, PeerID)
		if err != nil {
			// The peer link is down: the server takes the hop over.  The
			// pivot still works, only the traffic takes another road.
			m.log.Warn("pivot peer link failed, the server takes the hop over",
				"hop", hop, "err", err)
			fallback, ferr := m.session(hop)
			if ferr != nil {
				return nil, fmt.Errorf(
					"pivot: the peer link to %q failed (%v) and the server could not reach it either: %w",
					hop, err, ferr)
			}
			opener = fallback
			continue
		}
		opener = newPeerSession(peerSess, newWireStream(st))
	}
	return opener.openStream(host, port)
}

// bindAddress returns the address of the listener of a tunnel.
//
// It is the address the SOCKS5 reply carries: a proxy that listens on the
// IPv6 loopback answers with an IPv6 address.
//
// A tunnel with no listener answers with the loopback.  0.0.0.0 is the SOCKS5
// way of saying "no address", but it is also a true statement about the whole
// network, and the reply that carries it is the reply of a refused connection:
// a client that logs the answer of a proxy that could not reach the target was
// reading "bound on every interface of the proxy", which is a claim about its
// reach that the refusal is exactly not making.
func bindAddress(tun *tunnel) string {
	if tun == nil || tun.listener == nil {
		return "127.0.0.1"
	}
	addr := tun.listener.Addr()
	if addr == nil {
		return "127.0.0.1"
	}
	host, _, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "127.0.0.1"
	}
	return host
}

// forceLoopback turns a bind address into one on the loopback.
//
// The port is kept, so a forward that was asked for a port keeps it; only
// the address changes.  A bind address without a port gets a random one.
//
// The family is kept as well: a listener that was asked for an IPv6
// address stays on the IPv6 loopback, because a server on an IPv6-only
// network has no IPv4 at all.
func forceLoopback(listen string) string {
	host, port, err := net.SplitHostPort(listen)
	if err != nil {
		return "127.0.0.1:0"
	}
	if port == "" {
		port = "0"
	}
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		return net.JoinHostPort("::1", port)
	}
	return net.JoinHostPort("127.0.0.1", port)
}

// Close tears a tunnel down and releases its listener.
func (m *Manager) Close(id string) error {
	m.mu.Lock()
	tun, ok := m.tunnels[id]
	if ok {
		delete(m.tunnels, id)
		m.dropClaimLocked(tun)
	}
	m.mu.Unlock()
	if !ok {
		return errors.New("pivot: unknown tunnel")
	}
	if tun.listener != nil {
		_ = tun.listener.Close()
	}
	tun.setState("closed")
	m.log.Info("pivot tunnel closed", "tunnel", tun.id, "agent", tun.agentID)
	m.hub.Emit(hub.Event{Kind: "pivot.closed", AgentID: tun.agentID, Data: map[string]any{
		"tunnel": tun.id,
	}})
	return nil
}

// Extend pushes the closing of a leased door further out.  A door
// without a lease has nothing to push, and a closed door has no clock
// to reset.
func (m *Manager) Extend(id string, seconds int) (time.Time, error) {
	if seconds < 60 || seconds > 86400 {
		return time.Time{}, errors.New("pivot: a lease is between a minute and a day")
	}
	m.mu.Lock()
	tun, ok := m.tunnels[id]
	m.mu.Unlock()
	if !ok {
		return time.Time{}, errors.New("pivot: unknown tunnel")
	}
	tun.mu.Lock()
	if tun.expires.IsZero() {
		tun.mu.Unlock()
		return time.Time{}, errors.New("pivot: the tunnel has no lease to extend")
	}
	tun.expires = time.Now().UTC().Add(time.Duration(seconds) * time.Second)
	expires := tun.expires
	tun.mu.Unlock()
	m.log.Info("pivot tunnel extended", "tunnel", id, "expires", expires)
	m.hub.Emit(hub.Event{Kind: "pivot.extended", AgentID: tun.agentID,
		Data: map[string]any{"tunnel": id, "expires": expires.Unix()}})
	return expires, nil
}

// SweepLeases closes every door whose lease ran out.  The caller is the
// clock of the server (the same sweep that serves the silences); the
// sweep itself holds no lock while it closes, because a close is work
// and work under a lock is how sweeps become stalls.
func (m *Manager) SweepLeases(now time.Time) {
	m.mu.Lock()
	due := make([]*tunnel, 0)
	for _, tun := range m.tunnels {
		tun.mu.Lock()
		expired := !tun.expires.IsZero() && !tun.expires.After(now)
		tun.mu.Unlock()
		if expired {
			due = append(due, tun)
		}
	}
	m.mu.Unlock()
	for _, tun := range due {
		m.mu.Lock()
		if _, ok := m.tunnels[tun.id]; ok {
			delete(m.tunnels, tun.id)
			m.dropClaimLocked(tun)
		}
		m.mu.Unlock()
		if tun.listener != nil {
			_ = tun.listener.Close()
		}
		tun.setState("expired")
		m.log.Info("pivot tunnel expired", "tunnel", tun.id, "agent", tun.agentID)
		m.hub.Emit(hub.Event{Kind: "pivot.expired", AgentID: tun.agentID,
			Data: map[string]any{"tunnel": tun.id}})
	}
}

// List returns every open tunnel.
func (m *Manager) List() []TunnelInfo {
	m.mu.Lock()
	tunnels := make([]*tunnel, 0, len(m.tunnels))
	for _, t := range m.tunnels {
		tunnels = append(tunnels, t)
	}
	m.mu.Unlock()
	out := make([]TunnelInfo, 0, len(tunnels))
	for _, t := range tunnels {
		out = append(out, m.info(t))
	}
	return out
}

// Sessions reports how many agents currently hold a callback session.
func (m *Manager) Sessions() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.sessions)
}

// CloseAll shuts every tunnel and session down.
func (m *Manager) CloseAll() {
	m.mu.Lock()
	tunnels := m.tunnels
	sessions := m.sessions
	m.tunnels = make(map[string]*tunnel)
	m.sessions = make(map[string]*tunnelSession)
	m.pending = make(map[string]*pendingOpen)
	m.claims = make(map[string][]string)
	m.closed = true
	m.mu.Unlock()
	for _, t := range tunnels {
		if t.listener != nil {
			_ = t.listener.Close()
		}
	}
	for _, s := range sessions {
		s.shutdown()
	}
}

// Attach registers a callback session an agent opened.
//
// The link layer calls this after a handshake whose HELLO carried a tunnel
// session id; the session then owns the connection until it fails.
func (m *Manager) Attach(agentID, sid string, stream FrameStream, sess *session.Session) (<-chan struct{}, error) {
	ts := &tunnelSession{
		mgr:     m,
		agentID: agentID,
		sid:     sid,
		stream:  stream,
		sess:    sess,
		streams: make(map[string]*tunnelStream),
		ready:   make(chan struct{}),
		done:    make(chan struct{}),
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("pivot: the manager is shutting down")
	}
	if len(m.sessions) >= MaxSessions {
		m.mu.Unlock()
		return nil, errors.New("pivot: too many tunnel sessions")
	}
	if _, exists := m.sessions[agentID]; exists {
		m.mu.Unlock()
		return nil, errors.New("pivot: this agent already holds a tunnel session")
	}
	m.sessions[agentID] = ts
	p, ok := m.pending[agentID]
	if ok && p.sid == sid {
		delete(m.pending, agentID)
	}
	m.mu.Unlock()

	if ok && p.sid == sid {
		close(p.ready)
	}
	go ts.readLoop()
	m.log.Info("tunnel session attached", "agent", agentID, "sid", sid)
	return ts.done, nil
}

// session returns a ready callback session for agentID, asking the agent to
// open one when there is none.
func (m *Manager) session(agentID string) (*tunnelSession, error) {
	m.mu.Lock()
	ts, ok := m.sessions[agentID]
	m.mu.Unlock()
	if ok {
		select {
		case <-ts.ready:
			return ts, nil
		default:
		}
	}

	sid := newID("sid")
	p := &pendingOpen{sid: sid, ready: make(chan struct{})}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return nil, errors.New("pivot: the manager is shutting down")
	}
	if len(m.pending) >= MaxPendingOpens {
		m.mu.Unlock()
		return nil, errors.New("pivot: too many pending tunnel requests")
	}
	m.pending[agentID] = p
	m.mu.Unlock()

	// Whatever happens, the pending entry must not outlive this call.
	defer func() {
		m.mu.Lock()
		if m.pending[agentID] == p {
			delete(m.pending, agentID)
		}
		m.mu.Unlock()
	}()

	if _, err := m.hub.SubmitTask(agentID, TaskKindTunnel, upk.Map{"stream": sid}); err != nil {
		return nil, err
	}
	select {
	case <-p.ready:
	case <-time.After(OpenTimeout):
		return nil, errors.New("pivot: the agent did not open a tunnel session in time")
	}

	m.mu.Lock()
	ts = m.sessions[agentID]
	m.mu.Unlock()
	if ts == nil {
		return nil, errors.New("pivot: the agent opened an unknown tunnel session")
	}
	select {
	case <-ts.ready:
		return ts, nil
	case <-time.After(OpenTimeout):
		return nil, errors.New("pivot: the agent did not confirm the tunnel session in time")
	}
}

// serve accepts local connections and turns each of them into a stream.
//
// The session of the agent is not held here: it is taken when a
// connection arrives and taken again when the agent re-connects, so a
// forward outlives the session it was opened with.
func (m *Manager) serve(tun *tunnel) {
	for {
		conn, err := tun.listener.Accept()
		if err != nil {
			return
		}
		go m.handle(tun, conn)
	}
}

// handle proxies one local connection through the agent.
func (m *Manager) handle(tun *tunnel, conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))

	var (
		host string
		port int
	)
	if tun.mode == ModeForward {
		host, port = tun.host, tun.port
	} else {
		h, p, err := socks5Handshake(conn, tun.user, tun.password)
		if err != nil {
			m.log.Debug("socks5 handshake failed", "tunnel", tun.id, "err", err)
			return
		}
		host, port = h, p
	}
	client := conn.RemoteAddr().String()
	if addr, _, err := net.SplitHostPort(client); err == nil {
		client = addr
	}
	if m.denied(host, port) {
		m.log.Warn("pivot refused a denied target", "tunnel", tun.id,
			"host", host, "port", port, "client", client)
		if tun.mode == ModeSOCKS {
			_ = socks5Reply(conn, socks5NotAllowed, bindAddress(tun), 0)
		}
		m.noteConnection(client, host, port, 0, 0, "denied")
		m.hub.Emit(hub.Event{Kind: "pivot.denied", AgentID: tun.agentID,
			Data: map[string]any{"tunnel": tun.id, "host": host, "port": int64(port)}})
		return
	}
	// The name of an internal host must not leave the network it belongs
	// to: the agent resolves it when the pivot is in the remote mode.
	if tun.dns == DNSLocal && net.ParseIP(host) == nil {
		if addrs, err := net.LookupIP(host); err == nil && len(addrs) > 0 {
			host = addrs[0].String()
		}
	}

	sess, err := m.session(tun.agentID)
	if err != nil {
		m.log.Warn("pivot has no session", "tunnel", tun.id, "err", err)
		if tun.mode == ModeSOCKS {
			_ = socks5Reply(conn, socks5GeneralFailure, bindAddress(tun), 0)
		}
		m.noteConnection(client, host, port, 0, 0, "no session")
		return
	}

	stream, err := m.openChain(tun, sess, host, port)
	if err != nil {
		m.log.Warn("pivot stream failed", "tunnel", tun.id, "host", host, "err", err)
		if tun.mode == ModeSOCKS {
			_ = socks5Reply(conn, 0x01, bindAddress(tun), 0)
		}
		m.hub.Emit(hub.Event{Kind: "pivot.error", AgentID: tun.agentID, Data: map[string]any{
			"tunnel": tun.id, "host": host, "port": int64(port), "err": err.Error(),
		}})
		m.noteConnection(client, host, port, 0, 0, "refused")
		return
	}
	tun.addStream(1)
	defer tun.addStream(-1)
	defer stream.Close()

	if tun.mode == ModeSOCKS {
		if err := socks5Reply(conn, 0x00, bindAddress(tun), 0); err != nil {
			return
		}
	}
	// The deadline above only guards the handshake; a relayed stream is
	// allowed to idle.
	_ = conn.SetDeadline(time.Time{})

	// The bytes of this connection, so the log knows what the client
	// moved and not only what the tunnel moved in total.
	var up, down atomic.Int64

	// local -> agent
	go func() {
		buf := make([]byte, ChunkSize)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				if _, werr := stream.Write(buf[:n]); werr != nil {
					break
				}
				tun.addUp(int64(n))
				up.Add(int64(n))
			}
			if err != nil {
				break
			}
		}
		stream.CloseWrite()
	}()

	// agent -> local
	buf := make([]byte, ChunkSize)
	for {
		n, err := stream.Read(buf)
		if n > 0 {
			if _, werr := conn.Write(buf[:n]); werr != nil {
				break
			}
			tun.addDown(int64(n))
			down.Add(int64(n))
		}
		if err != nil {
			break
		}
	}
	m.noteConnection(client, host, port, up.Load(), down.Load(), "closed")
}

// info snapshots a tunnel.
func (m *Manager) info(tun *tunnel) TunnelInfo {
	tun.mu.Lock()
	defer tun.mu.Unlock()
	return TunnelInfo{
		Stream:       tun.id,
		AgentID:      tun.agentID,
		Mode:         tun.mode,
		Listen:       tun.listen,
		Host:         tun.host,
		Port:         tun.port,
		Opened:       tun.opened,
		Streams:      tun.streams,
		BytesUp:      tun.bytesUp,
		BytesDown:    tun.bytesDown,
		State:        tun.state,
		Claim:        tun.claim,
		Through:      tun.through,
		Path:         append([]string(nil), tun.path...),
		Via:          tun.via,
		DNS:          tun.dns,
		Pipe:         tun.pipe,
		Expires:      tun.expires,
		LastActivity: tun.lastActive,
	}
}

// tunnel is one operator-visible pivot.
type tunnel struct {
	id       string
	agentID  string
	mode     string
	listen   string
	host     string
	port     int
	opened   time.Time
	listener net.Listener

	// claim is the name the operator gave to this pivot.
	claim string
	// through is the agent this pivot is chained through.
	through string
	// path is the chain of hops after the first agent.
	path []string
	// dns is "remote" or "local".
	dns string
	// via is the way the operator wrote, kept verbatim for the answer.
	via string
	// pipe is true when the listener is a named pipe.
	pipe bool
	// expires is when the door closes itself; zero when it has no lease.
	expires time.Time
	// user and password are the credentials of the SOCKS5 proxy.
	user     string
	password string

	mu         sync.Mutex
	streams    int
	bytesUp    int64
	bytesDown  int64
	state      string
	lastActive time.Time
}

func (t *tunnel) addStream(delta int) {
	t.mu.Lock()
	t.streams += delta
	t.mu.Unlock()
}

func (t *tunnel) addUp(n int64) {
	t.mu.Lock()
	t.bytesUp += n
	t.lastActive = time.Now().UTC()
	t.mu.Unlock()
}

func (t *tunnel) addDown(n int64) {
	t.mu.Lock()
	t.bytesDown += n
	t.lastActive = time.Now().UTC()
	t.mu.Unlock()
}

func (t *tunnel) setState(s string) {
	t.mu.Lock()
	t.state = s
	t.mu.Unlock()
}

// pendingOpen is an unanswered request for a callback session.
type pendingOpen struct {
	sid   string
	ready chan struct{}
}

// tunnelSession is one agent callback connection.
type tunnelSession struct {
	mgr     *Manager
	agentID string
	sid     string
	stream  FrameStream
	sess    *session.Session

	// writeMu serialises sealing and writing: two goroutines may send at
	// the same time, and the peer insists on strictly increasing nonces.
	writeMu sync.Mutex

	mu        sync.Mutex
	streams   map[string]*tunnelStream
	readyOnce sync.Once
	ready     chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

// readLoop owns the callback connection.
func (ts *tunnelSession) readLoop() {
	defer ts.shutdown()
	for {
		raw, err := ts.stream.ReadFrame()
		if err != nil {
			return
		}
		msgType, msg, err := ts.sess.OpenMessage(raw)
		if err != nil {
			ts.mgr.log.Warn("tunnel frame rejected", "agent", ts.agentID, "err", err)
			return
		}
		switch msgType {
		case wire.MsgTunnelOpen:
			ts.onOpen(msg)
		case wire.MsgTunnelData:
			ts.onData(msg)
		case wire.MsgTunnelClose:
			ts.onClose(msg)
		case wire.MsgPadding:
			// padding frames carry nothing
		default:
			ts.mgr.log.Debug("unexpected frame on a tunnel session",
				"agent", ts.agentID, "type", wire.TypeName(msgType))
		}
	}
}

// send seals and writes one frame in a single critical section.
func (ts *tunnelSession) send(msgType byte, body any) error {
	ts.writeMu.Lock()
	defer ts.writeMu.Unlock()
	frame, err := ts.sess.Encrypt(msgType, body)
	if err != nil {
		return err
	}
	return ts.stream.WriteFrame(frame)
}

func (ts *tunnelSession) onOpen(msg map[string]any) {
	op, _ := msg["op"].(string)
	id, _ := msg["stream"].(string)
	switch op {
	case "ready":
		ts.readyOnce.Do(func() { close(ts.ready) })
	case "result":
		ok, _ := msg["ok"].(bool)
		text, _ := msg["err"].(string)
		ts.mu.Lock()
		st := ts.streams[id]
		ts.mu.Unlock()
		if st == nil {
			return
		}
		if ok {
			st.result <- nil
			return
		}
		if text == "" {
			text = "the agent refused the stream"
		}
		st.result <- errors.New(text)
	}
}

func (ts *tunnelSession) onData(msg map[string]any) {
	id, _ := msg["stream"].(string)
	data, _ := msg["data"].([]byte)
	ts.mu.Lock()
	st := ts.streams[id]
	ts.mu.Unlock()
	if st == nil {
		return
	}
	select {
	case st.data <- data:
	case <-st.closed:
	default:
		// The agent is faster than the consumer. Dropping the stream is
		// better than buffering without bound.
		st.closeWith("pivot: the stream buffer overflowed")
	}
}

func (ts *tunnelSession) onClose(msg map[string]any) {
	id, _ := msg["stream"].(string)
	reason, _ := msg["reason"].(string)
	ts.mu.Lock()
	st := ts.streams[id]
	ts.mu.Unlock()
	if st == nil {
		return
	}
	if reason == "" {
		reason = "the agent closed the stream"
	}
	st.closeWith(reason)
}

// openStream asks the agent to open a connection to host:port.
func (ts *tunnelSession) openStream(host string, port int) (relayStream, error) {
	id := newID("s")
	st := &tunnelStream{
		id:     id,
		sess:   ts,
		result: make(chan error, 1),
		data:   make(chan []byte, StreamBuffer),
		closed: make(chan struct{}),
	}
	ts.mu.Lock()
	if len(ts.streams) >= MaxStreamsPerSession {
		ts.mu.Unlock()
		return nil, errors.New("pivot: too many streams on this session")
	}
	ts.streams[id] = st
	ts.mu.Unlock()

	body := upk.Map{"stream": id, "op": "open", "host": host, "port": int64(port)}
	if err := ts.send(wire.MsgTunnelOpen, body); err != nil {
		ts.dropStream(id)
		return nil, err
	}
	select {
	case err := <-st.result:
		if err != nil {
			ts.dropStream(id)
			return nil, err
		}
	case <-time.After(StreamTimeout):
		ts.dropStream(id)
		return nil, errors.New("pivot: the agent did not answer the stream request")
	case <-ts.done:
		ts.dropStream(id)
		return nil, errors.New("pivot: the tunnel session closed")
	}
	return st, nil
}

func (ts *tunnelSession) dropStream(id string) {
	ts.mu.Lock()
	delete(ts.streams, id)
	ts.mu.Unlock()
}

// shutdown closes the session and every stream on it.
func (ts *tunnelSession) shutdown() {
	ts.closeOnce.Do(func() {
		ts.mgr.mu.Lock()
		if cur, ok := ts.mgr.sessions[ts.agentID]; ok && cur == ts {
			delete(ts.mgr.sessions, ts.agentID)
		}
		ts.mgr.mu.Unlock()

		ts.mu.Lock()
		streams := ts.streams
		ts.streams = make(map[string]*tunnelStream)
		ts.mu.Unlock()
		for _, st := range streams {
			st.closeWith("pivot: the tunnel session closed")
		}
		close(ts.done)
		ts.mgr.log.Info("tunnel session closed", "agent", ts.agentID, "sid", ts.sid)
		ts.mgr.hub.Emit(hub.Event{Kind: "pivot.session_closed", AgentID: ts.agentID,
			Data: map[string]any{"session": ts.sid}})
	})
}

// tunnelStream is one logical stream inside a tunnel session.
type tunnelStream struct {
	id     string
	sess   *tunnelSession
	result chan error
	data   chan []byte
	closed chan struct{}

	once   sync.Once
	mu     sync.Mutex
	reason string
}

// Read returns the bytes the agent sent.
func (st *tunnelStream) Read(buf []byte) (int, error) {
	return st.read(buf)
}

// Write forwards bytes to the agent.
func (st *tunnelStream) Write(buf []byte) (int, error) {
	if err := st.write(buf); err != nil {
		return 0, err
	}
	return len(buf), nil
}

// Close tears the stream down.
func (st *tunnelStream) Close() error {
	st.close()
	return nil
}

// CloseWrite tells the agent that this side is done sending.
func (st *tunnelStream) CloseWrite() {
	st.closeWrite()
}

// write forwards bytes to the agent.
func (st *tunnelStream) write(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	body := upk.Map{"stream": st.id, "data": data}
	return st.sess.send(wire.MsgTunnelData, body)
}

// closeWrite tells the agent that this side is done sending.
func (st *tunnelStream) closeWrite() {
	body := upk.Map{"stream": st.id, "reason": "local side closed"}
	_ = st.sess.send(wire.MsgTunnelClose, body)
}

// read returns the next chunk from the agent.
func (st *tunnelStream) read(buf []byte) (int, error) {
	select {
	case chunk := <-st.data:
		if len(chunk) == 0 {
			return 0, io.EOF
		}
		n := copy(buf, chunk)
		return n, nil
	case <-st.closed:
		// Drain whatever is still buffered before reporting the close.
		select {
		case chunk := <-st.data:
			n := copy(buf, chunk)
			return n, nil
		default:
			return 0, io.EOF
		}
	}
}

// close tears the stream down.
func (st *tunnelStream) close() {
	st.closeWith("closed")
}

// closeWith tears the stream down and remembers why.
func (st *tunnelStream) closeWith(reason string) {
	st.once.Do(func() {
		st.mu.Lock()
		st.reason = reason
		st.mu.Unlock()
		close(st.closed)
		st.sess.dropStream(st.id)
	})
}

// newID returns a short random identifier.
func newID(prefix string) string {
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return prefix + "-" + fmt.Sprintf("%012x", time.Now().UnixNano()&0xffffffffffff)
	}
	return prefix + "-" + hex.EncodeToString(b)
}
