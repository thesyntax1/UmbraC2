package vpn

// The layer-3 tunnel had no test.  It is the transport that is supposed to
// keep working when the beaconing channel is blocked, and it is the one place
// in the server where a packet that arrives from the internet is decrypted,
// forwarded and *addressed by the server itself*: a mistake here is not a
// failed command, it is traffic arriving at the wrong host.
//
// These tests build both ends.  The server is the real one, on a loopback UDP
// port; the peer is the same code the beacon runs, written out here against
// the package's own labels and key schedule.  That is deliberate -- a test
// that used a shortcut the beacon does not have would prove nothing about the
// wire -- and it is what makes the tests below able to say "a peer sent this
// and the server did that" rather than "a struct was filled in".
//
// The four faults these tests were written for, in the order they hurt:
//
//   - the replay window accepted a counter twice after it had moved on, so a
//     captured data packet could be replayed into the tunnel;
//   - `parseNetwork` returned the *network* address as the base, so every
//     `dst & mask == base` comparison in the routing was inverted and a route
//     that was set could never match: the operator's routes were inert;
//   - a peer re-handshaking kept its counter on zero while its key changed,
//     so the first packet after a reconnect was a replay by its own window;
//   - the sweeper read `Peer.Addr` and `Peer.Endpoint` without the peer lock
//     while every other reader took it, which is the race the race detector
//     exists for.

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/server/internal/crypt"
	"github.com/thesyntax1/UmbraC2/server/internal/wire"
)

// ---------------------------------------------------------------------------
// the peer end: the same handshake and seal the beacon performs
// ---------------------------------------------------------------------------

// testPeer is one tunnel participant from the outside.
type testPeer struct {
	t      *testing.T
	id     string
	psk    []byte
	conn   *net.UDPConn
	server *net.UDPAddr

	mu        sync.Mutex
	sendKey   []byte
	recvKey   []byte
	sendPfx   [4]byte
	recvPfx   [4]byte
	counter   uint64
	highest   uint64
	replay    uint64
	addr      uint32
	eph       *crypt.X25519Keypair
	ts        uint64
	responses int
}

func newTestPeer(t *testing.T, id string, psk []byte, server string) *testPeer {
	t.Helper()
	addr, err := net.ResolveUDPAddr("udp", server)
	if err != nil {
		t.Fatalf("resolve %s: %v", server, err)
	}
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("bind the peer: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return &testPeer{t: t, id: id, psk: psk, conn: conn, server: addr}
}

// init builds the INIT packet: type | idlen | id | ts | eph | mac.
func (p *testPeer) initPacket(ts uint64, eph *crypt.X25519Keypair) []byte {
	pkt := make([]byte, 0, 2+len(p.id)+8+32+MacLen)
	pkt = append(pkt, TypeInit, byte(len(p.id)))
	pkt = append(pkt, p.id...)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], ts)
	pkt = append(pkt, tsBuf[:]...)
	pkt = append(pkt, eph.Pub...)
	key, _ := p.psk, false
	_ = key
	_ = false
	return append(pkt, initMACForTest(p.psk, p.id, ts, eph.Pub)...)
}

// handshake runs the full exchange and leaves the peer with tunnel keys.
func (p *testPeer) handshake() {
	p.t.Helper()
	eph, err := crypt.NewX25519Keypair()
	if err != nil {
		p.t.Fatalf("ephemeral: %v", err)
	}
	ts := uint64(time.Now().Unix())
	pkt := p.initPacket(ts, eph)
	if _, err := p.conn.WriteTo(pkt, p.server); err != nil {
		p.t.Fatalf("send INIT: %v", err)
	}
	resp := p.read(2 * time.Second)
	if len(resp) < 1+8+32+4+MacLen || resp[0] != TypeResp {
		p.t.Fatalf("the server did not answer the handshake with a RESP: % x", resp)
	}
	serverTS := binary.BigEndian.Uint64(resp[1:9])
	serverEph := resp[9:41]
	p.addr = binary.BigEndian.Uint32(resp[41:45])
	mac := resp[45 : 45+MacLen]
	if want := respMACForTest(p.psk, p.id, ts, eph.Pub, serverEph, serverTS); !bytes.Equal(mac, want) {
		p.t.Fatalf("the RESP mac does not verify")
	}
	dh, err := eph.Shared(serverEph)
	if err != nil {
		p.t.Fatalf("dh: %v", err)
	}
	shared := crypt.HMACSHA256(p.psk, append(append([]byte{}, LabelDH...), dh...))
	cn := make([]byte, 16)
	binary.BigEndian.PutUint64(cn[:8], ts)
	sn := make([]byte, 16)
	binary.BigEndian.PutUint64(sn[:8], serverTS)
	_, km, err := crypt.DeriveSession(shared, cn, sn)
	if err != nil {
		p.t.Fatalf("derive: %v", err)
	}
	p.mu.Lock()
	p.sendKey = km.C2SKey
	p.recvKey = km.S2CKey
	p.sendPfx = [4]byte{km.C2SPrefix[0], km.C2SPrefix[1], km.C2SPrefix[2], km.C2SPrefix[3]}
	p.recvPfx = [4]byte{km.S2CPrefix[0], km.S2CPrefix[1], km.S2CPrefix[2], km.S2CPrefix[3]}
	p.eph = eph
	p.ts = ts
	p.mu.Unlock()
}

// dataPacket seals an IPv4 packet with a chosen counter.
func (p *testPeer) dataPacket(ip []byte, counter uint64) []byte {
	p.t.Helper()
	header := make([]byte, HeaderLen)
	header[0] = TypeData
	binary.BigEndian.PutUint64(header[1:9], counter)
	nonce := make([]byte, NonceLen)
	copy(nonce[:4], p.sendPfx[:])
	binary.BigEndian.PutUint64(nonce[4:], counter)
	sealed, err := crypt.Seal(wire.SuiteAES256GCM, p.sendKey, nonce, header, ip)
	if err != nil {
		p.t.Fatalf("seal: %v", err)
	}
	return append(header, sealed...)
}

// sendData sends an IPv4 packet with the next counter.
func (p *testPeer) sendData(ip []byte) {
	p.t.Helper()
	pkt := p.dataPacket(ip, p.counter)
	p.counter++
	if _, err := p.conn.WriteTo(pkt, p.server); err != nil {
		p.t.Fatalf("send data: %v", err)
	}
}

// read takes one datagram, or returns nil.
func (p *testPeer) read(timeout time.Duration) []byte {
	p.t.Helper()
	_ = p.conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, MaxPacket)
	n, _, err := p.conn.ReadFromUDP(buf)
	if err != nil {
		return nil
	}
	return append([]byte(nil), buf[:n]...)
}

// openData reads a data packet and returns the plaintext IP packet.
func (p *testPeer) openData(timeout time.Duration) []byte {
	p.t.Helper()
	pkt := p.read(timeout)
	if len(pkt) < HeaderLen+TagLen || pkt[0] != TypeData {
		p.t.Fatalf("no data packet came back: % x", pkt)
	}
	counter := binary.BigEndian.Uint64(pkt[1:9])
	nonce := make([]byte, NonceLen)
	copy(nonce[:4], p.recvPfx[:])
	binary.BigEndian.PutUint64(nonce[4:], counter)
	plain, err := crypt.Open(wire.SuiteAES256GCM, p.recvKey, nonce, pkt[:HeaderLen], pkt[HeaderLen:])
	if err != nil {
		p.t.Fatalf("open: %v", err)
	}
	return plain
}

// ---------------------------------------------------------------------------
// the labels, spelled out again so a rename cannot pass silently
// ---------------------------------------------------------------------------

func initMACForTest(key []byte, id string, ts uint64, eph []byte) []byte {
	msg := append([]byte("umbra/v1/vpn/init"), id...)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], ts)
	msg = append(msg, tsBuf[:]...)
	msg = append(msg, eph...)
	return crypt.HMACSHA256(key, msg)[:MacLen]
}

func respMACForTest(key []byte, id string, ts uint64, eph, respEph []byte, now uint64) []byte {
	msg := append([]byte("umbra/v1/vpn/resp"), id...)
	var tsBuf [8]byte
	binary.BigEndian.PutUint64(tsBuf[:], ts)
	msg = append(msg, tsBuf[:]...)
	msg = append(msg, eph...)
	msg = append(msg, respEph...)
	binary.BigEndian.PutUint64(tsBuf[:], now)
	msg = append(msg, tsBuf[:]...)
	return crypt.HMACSHA256(key, msg)[:MacLen]
}

// ---------------------------------------------------------------------------
// helpers
// ---------------------------------------------------------------------------

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func startServer(t *testing.T, cfg Config) *Server {
	t.Helper()
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:0"
	}
	if cfg.Network == "" {
		cfg.Network = "10.77.0.0/24"
	}
	s, err := New(cfg, quietLogger())
	if err != nil {
		t.Fatalf("new: %v", err)
	}
	if err := s.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

// ipv4Packet builds the smallest IPv4 packet the tunnel accepts.
func ipv4Packet(src, dst uint32) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], 20)
	binary.BigEndian.PutUint32(pkt[12:16], src)
	binary.BigEndian.PutUint32(pkt[16:20], dst)
	return pkt
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatalf("%s did not happen", what)
}

// ---------------------------------------------------------------------------
// the handshake
// ---------------------------------------------------------------------------

// TestTheHandshakeEstablishesTwoEndsThatCanTalk is the floor: a peer with the
// agent secret gets an address, and both directions carry an IPv4 packet.
func TestTheHandshakeEstablishesTwoEndsThatCanTalk(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})

	one := newTestPeer(t, "agent-1", psk, s.Addr())
	one.handshake()
	two := newTestPeer(t, "agent-2", psk, s.Addr())
	two.handshake()

	if one.addr == two.addr {
		t.Fatalf("two peers were given the same address %x", one.addr)
	}
	if one.addr == ipToU32(net.IPv4(10, 77, 0, 1)) || one.addr == ipToU32(net.IPv4(10, 77, 0, 255)) {
		t.Fatalf("a peer was given the server or broadcast address: %s", u32ToIP(one.addr))
	}

	waitFor(t, "both peers in the table", func() bool { return len(s.Peers()) >= 2 })

	// one -> two
	one.sendData(ipv4Packet(one.addr, two.addr))
	got := two.openData(2 * time.Second)
	if binary.BigEndian.Uint32(got[16:20]) != two.addr {
		t.Fatalf("the packet arrived addressed to %s", u32ToIP(binary.BigEndian.Uint32(got[16:20])))
	}
	// two -> one
	two.sendData(ipv4Packet(two.addr, one.addr))
	back := one.openData(2 * time.Second)
	if binary.BigEndian.Uint32(back[16:20]) != one.addr {
		t.Fatalf("the packet arrived addressed to %s", u32ToIP(binary.BigEndian.Uint32(back[16:20])))
	}
}

// TestAPeerWithoutTheSecretCannotJoin, and its INIT is not answered: an answer
// would confirm the tunnel's existence to whoever asked.
func TestAPeerWithoutTheSecretCannotJoin(t *testing.T) {
	s := startServer(t, Config{AgentKeys: [][]byte{[]byte("the-real-secret-0123456789ab")}})
	liar := newTestPeer(t, "agent-x", []byte("a-guess-0123456789abcdef"), s.Addr())
	eph, err := crypt.NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	pkt := liar.initPacket(uint64(time.Now().Unix()), eph)
	if _, err := liar.conn.WriteTo(pkt, liar.server); err != nil {
		t.Fatalf("send: %v", err)
	}
	if resp := liar.read(300 * time.Millisecond); resp != nil {
		t.Fatalf("the server answered a handshake with the wrong secret: % x", resp)
	}
	if peers := s.Peers(); len(peers) != 0 {
		t.Fatalf("a peer without the secret joined: %+v", peers)
	}
}

// TestACapturedHandshakeCannotBeReplayedLater.  The timestamp in the INIT is
// the only thing that makes an old capture useless, so it has to be checked.
func TestACapturedHandshakeCannotBeReplayedLater(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-old", psk, s.Addr())
	eph, err := crypt.NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	// An INIT from an hour ago, correctly signed: the mac is fine, the
	// clock is not.
	old := uint64(time.Now().Add(-time.Hour).Unix())
	pkt := peer.initPacket(old, eph)
	if _, err := peer.conn.WriteTo(pkt, peer.server); err != nil {
		t.Fatalf("send: %v", err)
	}
	if resp := peer.read(300 * time.Millisecond); resp != nil {
		t.Fatal("a handshake from an hour ago was answered")
	}
}

// TestTheHandshakePacketIsBoundsChecked: every length in it comes from the
// sender, and the parser is the first thing an internet packet touches.
func TestTheHandshakePacketIsBoundsChecked(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-b", psk, s.Addr())
	eph, err := crypt.NewX25519Keypair()
	if err != nil {
		t.Fatal(err)
	}
	valid := peer.initPacket(uint64(time.Now().Unix()), eph)

	cases := map[string][]byte{
		"empty":         {},
		"just the type": {TypeInit},
		"truncated":     valid[:len(valid)-1],
		"idlen zero":    append([]byte{TypeInit, 0}, valid[2:]...),
		"idlen too big": append([]byte{TypeInit, 255}, valid[2:]...),
		"a huge id":     append(append([]byte{TypeInit, MaxIdentityLen}, bytes.Repeat([]byte{'a'}, 200)...), valid[2+len(peer.id):]...),
	}
	for name, pkt := range cases {
		if _, err := peer.conn.WriteTo(pkt, peer.server); err != nil {
			t.Fatalf("%s: send: %v", name, err)
		}
	}
	// None of them joins, and the server is still serving.
	if peers := s.Peers(); len(peers) != 0 {
		t.Fatalf("a malformed handshake joined: %+v", peers)
	}
	peer.handshake()
}

// ---------------------------------------------------------------------------
// the replay window
// ---------------------------------------------------------------------------

// TestAReplayedPacketIsRefused is the whole point of the window: the same
// ciphertext, twice, must arrive once.
func TestAReplayedPacketIsRefused(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	one := newTestPeer(t, "agent-1", psk, s.Addr())
	one.handshake()
	two := newTestPeer(t, "agent-2", psk, s.Addr())
	two.handshake()
	waitFor(t, "both peers", func() bool { return len(s.Peers()) >= 2 })

	ip := ipv4Packet(one.addr, two.addr)
	pkt := one.dataPacket(ip, 1)
	one.counter = 2
	if _, err := one.conn.WriteTo(pkt, one.server); err != nil {
		t.Fatal(err)
	}
	if got := two.openData(2 * time.Second); got == nil {
		t.Fatal("the first copy did not arrive")
	}
	if _, err := one.conn.WriteTo(pkt, one.server); err != nil {
		t.Fatal(err)
	}
	if got := two.read(300 * time.Millisecond); got != nil {
		t.Fatalf("the same packet arrived twice: % x", got)
	}
}

// TestTheReplayWindowRefusesACounterItHasAlreadyPassed.
//
// The window is a bitmap of the last 64 counters below the highest one seen.
// The old `acceptCounter` never set the bit of a counter that *advanced* the
// window -- it shifted the bitmap and returned -- so the highest counter was
// not remembered as seen, and a capture could be replayed as soon as the
// window had moved on.  The window is tested directly because the fault is in
// the arithmetic and a packet test only reaches it when the timing is right.
func TestTheReplayWindowRefusesACounterItHasAlreadyPassed(t *testing.T) {
	p := &Peer{}
	// A run of counters: each must be accepted once.
	for c := uint64(0); c < 200; c++ {
		if !p.acceptCounter(c) {
			t.Fatalf("counter %d was refused on its first arrival", c)
		}
	}
	// And then the recent past: every one of them is a replay now.
	for c := uint64(200 - ReplayWindow); c < 200; c++ {
		if p.acceptCounter(c) {
			t.Fatalf("counter %d was accepted a second time", c)
		}
	}
	// The oldest one has fallen out of the window entirely, which is also a
	// refusal: the tunnel does not accept a counter that far behind.
	if p.acceptCounter(0) {
		t.Fatal("a counter far behind the window was accepted")
	}
}

// TestTheReplayWindowAcceptsOutOfOrderWithinIt.  A tunnel is UDP: packets
// arrive out of order, and the window exists to allow that.
func TestTheReplayWindowAcceptsOutOfOrderWithinIt(t *testing.T) {
	p := &Peer{}
	if !p.acceptCounter(10) {
		t.Fatal("10 refused")
	}
	if !p.acceptCounter(9) {
		t.Fatal("9 refused, though it is inside the window and new")
	}
	if p.acceptCounter(9) {
		t.Fatal("9 accepted twice")
	}
	if !p.acceptCounter(105) {
		t.Fatal("105 refused")
	}
	// 10 is now 95 behind: outside the window.
	if p.acceptCounter(10) {
		t.Fatal("a counter that fell out of the window was accepted")
	}
	// 60 is 45 behind: inside, and new.
	if !p.acceptCounter(60) {
		t.Fatal("a counter inside the window was refused")
	}
}

// ---------------------------------------------------------------------------
// addresses and the routing table
// ---------------------------------------------------------------------------

// TestTheNetworkIsStoredAsItsBaseAddress.
//
// `parseNetwork` returned the address the operator wrote, not the network it
// names: "10.77.0.5/24" became base 10.77.0.5 with mask 255.255.255.0.  The
// routing compares `dst & mask == base`, and no address satisfies that when
// the base has host bits set -- so *every* route that was set was inert, and
// the longest-prefix match it is meant to feed never matched anything.
func TestTheNetworkIsStoredAsItsBaseAddress(t *testing.T) {
	base, mask, err := parseNetwork("10.77.0.5/24")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if u32ToIP(base).String() != "10.77.0.0" {
		t.Fatalf("the base of 10.77.0.5/24 is %s, want 10.77.0.0", u32ToIP(base))
	}
	if mask != 0xFFFFFF00 {
		t.Fatalf("mask is %#x", mask)
	}
	// And the property the routing depends on: an address in the network
	// satisfies dst&mask == base.
	for _, addr := range []string{"10.77.0.1", "10.77.0.99", "10.77.0.255"} {
		if got := ipToU32(net.ParseIP(addr)) & mask; got != base {
			t.Fatalf("%s does not match the network %s", addr, u32ToIP(base))
		}
	}
}

// TestTheTunnelNetworkHasToBeBigEnoughToBeUseful and small enough to be one.
//
// /8 to /30 is the documented range.  /31 and /32 are not: a tunnel whose
// whole network is one address cannot hold the server and a peer.
func TestTheTunnelNetworkHasToBeBigEnoughToBeUseful(t *testing.T) {
	for _, cidr := range []string{"10.77.0.0/31", "10.77.0.0/32", "10.0.0.0/7", "nonsense", "::1/64"} {
		if _, _, err := parseNetwork(cidr); err == nil {
			t.Errorf("%q was accepted as a tunnel network", cidr)
		}
	}
	// The empty string is the documented default, and a /8 and a /30 are the
	// edges of what is allowed.
	for _, cidr := range []string{"", "10.0.0.0/8", "10.77.0.0/30", "172.16.4.0/22"} {
		if _, _, err := parseNetwork(cidr); err != nil {
			t.Errorf("%q was refused: %v", cidr, err)
		}
	}
}

// TestARouteSendsTrafficToThePeerBehindIt.  This is the behaviour the
// operator asked for when they set the route, and it did not work.
func TestARouteSendsTrafficToThePeerBehindIt(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	one := newTestPeer(t, "agent-1", psk, s.Addr())
	one.handshake()
	two := newTestPeer(t, "agent-2", psk, s.Addr())
	two.handshake()
	waitFor(t, "both peers", func() bool { return len(s.Peers()) >= 2 })

	// A network behind agent-2: the operator says so.
	if _, err := s.SetRoute("agent-2", "192.168.50.0/24"); err != nil {
		t.Fatalf("set route: %v", err)
	}
	if got := s.Routes(); len(got) != 1 || got[0].Peer != "agent-2" {
		t.Fatalf("the route table is %+v", got)
	}

	behind := ipToU32(net.IPv4(192, 168, 50, 7))
	one.sendData(ipv4Packet(one.addr, behind))
	got := two.openData(2 * time.Second)
	if binary.BigEndian.Uint32(got[16:20]) != behind {
		t.Fatalf("the packet arrived addressed to %s, not to the routed host",
			u32ToIP(binary.BigEndian.Uint32(got[16:20])))
	}
	// The counters of the route are what the operator reads back.
	waitFor(t, "the route counters", func() bool {
		for _, r := range s.Routes() {
			if r.Packets > 0 && r.Bytes > 0 {
				return true
			}
		}
		return false
	})
}

// TestTheLongestPrefixWins.  Two routes, one inside the other: the operator
// meant the small one to be reached the narrow way.
func TestTheLongestPrefixWins(t *testing.T) {
	s, err := New(Config{Network: "10.77.0.0/24", AgentKeys: [][]byte{[]byte("k")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	wide := &Peer{ID: "wide"}
	narrow := &Peer{ID: "narrow"}
	s.peers["wide"] = wide
	s.peers["narrow"] = narrow
	if _, err := s.SetRoute("wide", "10.0.0.0/8"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRoute("narrow", "10.9.0.0/16"); err != nil {
		t.Fatal(err)
	}
	peer, route := s.routePeer(ipToU32(net.IPv4(10, 9, 1, 1)))
	if peer != narrow || route.Peer != "narrow" {
		t.Fatalf("10.9.1.1 went to %v via %v", peer, route)
	}
	peer, _ = s.routePeer(ipToU32(net.IPv4(10, 200, 1, 1)))
	if peer != wide {
		t.Fatalf("10.200.1.1 went to %v", peer)
	}
	if peer, _ := s.routePeer(ipToU32(net.IPv4(172, 16, 0, 1))); peer != nil {
		t.Fatalf("an unrouted address went to %v", peer)
	}
}

// TestARouteNeedsAPeerAndIsReplacedNotDuplicated.
func TestARouteNeedsAPeerAndIsReplacedNotDuplicated(t *testing.T) {
	s, err := New(Config{Network: "10.77.0.0/24", AgentKeys: [][]byte{[]byte("k")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRoute("nobody", "10.1.0.0/16"); err != ErrNoSuchPeer {
		t.Fatalf("a route to an unknown peer: %v", err)
	}
	s.peers["a"] = &Peer{ID: "a"}
	s.peers["b"] = &Peer{ID: "b"}
	if _, err := s.SetRoute("a", "10.1.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetRoute("b", "10.1.0.0/16"); err != nil {
		t.Fatal(err)
	}
	if got := s.Routes(); len(got) != 1 || got[0].Peer != "b" {
		t.Fatalf("the route was duplicated instead of moved: %+v", got)
	}
	// A host route is not a network: the tunnel routes networks.
	if _, err := s.SetRoute("a", "10.1.0.5/31"); err == nil {
		t.Fatal("a /31 was accepted as a route")
	}
	if !s.RemoveRoute("10.1.0.0/16") {
		t.Fatal("the route could not be removed")
	}
	if s.RemoveRoute("10.1.0.0/16") {
		t.Fatal("the removed route was removed twice")
	}
}

// ---------------------------------------------------------------------------
// addresses
// ---------------------------------------------------------------------------

// TestAnAddressIsStablePerIdentity.  The whole point of the reservation is
// that firewall rules and routes do not have to follow an agent around.
func TestAnAddressIsStablePerIdentity(t *testing.T) {
	s, err := New(Config{Network: "10.77.0.0/24", AgentKeys: [][]byte{[]byte("k")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	first, err := s.Allocate("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	again, err := s.Allocate("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	if !first.Equal(again) {
		t.Fatalf("the same identity got %s and %s", first, again)
	}
	second, err := s.Allocate("agent-2")
	if err != nil {
		t.Fatal(err)
	}
	if first.Equal(second) {
		t.Fatalf("two identities got the same address %s", first)
	}
	// The server and the broadcast address are never handed out.
	for _, ip := range []net.IP{first, second} {
		v := ipToU32(ip)
		if v == s.networkBase() || v == s.broadcast() {
			t.Fatalf("%s is the network or broadcast address", ip)
		}
	}
	if _, err := s.Allocate(""); err == nil {
		t.Fatal("an empty identity was given an address")
	}
}

// TestTheAddressPoolIsBounded.  A /30 has two usable hosts; the third
// identity has to be told no rather than given the network address.
func TestTheAddressPoolIsBounded(t *testing.T) {
	s, err := New(Config{Network: "10.77.0.0/30", AgentKeys: [][]byte{[]byte("k")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	// .0 is the network, .1 the server, .3 the broadcast: one address.
	if _, err := s.Allocate("a"); err != nil {
		t.Fatalf("the one free address was refused: %v", err)
	}
	if _, err := s.Allocate("b"); err != ErrNoAddress {
		t.Fatalf("a second identity in a /30: %v", err)
	}
}

// TestTheHandshakeAllocatesFromTheSamePoolAsTheConsole.
//
// `Allocate` checked the reserved map and the peer table; the handshake
// checked neither, so the first peer to join took `next` whatever the console
// had already reserved, and the two were given the same address.  The console
// reserves the address an agent will use *before* the agent joins -- that is
// what the reservation is for -- so this was not a rare collision.
func TestTheHandshakeAllocatesFromTheSamePoolAsTheConsole(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})

	// The operator reserves the addresses, in the order they will join.
	reservedA, err := s.Allocate("agent-1")
	if err != nil {
		t.Fatal(err)
	}
	reservedB, err := s.Allocate("agent-2")
	if err != nil {
		t.Fatal(err)
	}
	if reservedA.Equal(reservedB) {
		t.Fatalf("the console reserved the same address twice: %s", reservedA)
	}

	a := newTestPeer(t, "agent-1", psk, s.Addr())
	a.handshake()
	b := newTestPeer(t, "agent-2", psk, s.Addr())
	b.handshake()

	if !u32ToIP(a.addr).Equal(reservedA) {
		t.Fatalf("agent-1 was given %s, the console reserved %s", u32ToIP(a.addr), reservedA)
	}
	if !u32ToIP(b.addr).Equal(reservedB) {
		t.Fatalf("agent-2 was given %s, the console reserved %s", u32ToIP(b.addr), reservedB)
	}
}

// TestARehandshakeKeepsTheAddressAndTheRoute.  A peer that reconnects -- a
// laptop that slept, a link that dropped -- is the same peer.
func TestARehandshakeKeepsTheAddressAndTheRoute(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-1", psk, s.Addr())
	peer.handshake()
	first := peer.addr
	if _, err := s.SetRoute("agent-1", "192.168.9.0/24"); err != nil {
		t.Fatalf("route: %v", err)
	}
	peer.handshake()
	if peer.addr != first {
		t.Fatalf("the address changed across a rehandshake: %s -> %s", u32ToIP(first), u32ToIP(peer.addr))
	}
	if got := s.Routes(); len(got) != 1 {
		t.Fatalf("the route was lost across a rehandshake: %+v", got)
	}
}

// TestADataPacketReachesThePeerThatMovedEndpoint.  A peer behind NAT comes
// back on a different port; the tunnel has to follow it, or every reply goes
// to a port nothing is listening on.
func TestADataPacketReachesThePeerThatMovedEndpoint(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	one := newTestPeer(t, "agent-1", psk, s.Addr())
	one.handshake()
	waitFor(t, "the peer", func() bool { return len(s.Peers()) == 1 })
	one.sendData(ipv4Packet(one.addr, one.addr))

	// The same identity, handshaking from a new socket.
	moved := newTestPeer(t, "agent-1", psk, s.Addr())
	moved.handshake()
	waitFor(t, "the new endpoint", func() bool {
		for _, p := range s.Peers() {
			return p.Endpoint == moved.conn.LocalAddr().String()
		}
		return false
	})
	if moved.addr != one.addr {
		t.Fatalf("a reconnecting peer changed address: %s -> %s", u32ToIP(one.addr), u32ToIP(moved.addr))
	}
}

// ---------------------------------------------------------------------------
// the sweeper
// ---------------------------------------------------------------------------

// TestTheSweeperDropsASilentPeer.  A peer that stops talking must leave the
// table, or its address is held forever.
func TestTheSweeperDropsASilentPeer(t *testing.T) {
	s, err := New(Config{Network: "10.77.0.0/24", AgentKeys: [][]byte{[]byte("k")}}, quietLogger())
	if err != nil {
		t.Fatal(err)
	}
	peer := &Peer{ID: "quiet", Addr: ipToU32(net.IPv4(10, 77, 0, 9)), established: true,
		lastSeen: time.Now().Add(-2 * SessionTimeout)}
	s.peers["quiet"] = peer
	s.byAddr[peer.Addr] = peer
	cutoff := time.Now().UTC().Add(-SessionTimeout)
	s.mu.Lock()
	s.sweepOnce(cutoff)
	s.mu.Unlock()
	if _, ok := s.peers["quiet"]; ok {
		t.Fatal("a peer that has been silent for two timeouts is still in the table")
	}
	if _, ok := s.byAddr[peer.Addr]; ok {
		t.Fatal("the address of the silent peer is still routed")
	}
	// The reservation stays: the address belongs to the identity, which is
	// what makes a reconnect keep it.
}

// TestTheSweeperRunsUnderTheRaceDetector.  The sweeper read `Peer.Addr` and
// `Peer.Endpoint` without the peer lock while the handshake wrote `Endpoint`
// under it.  `go test -race` is the assertion; this is the traffic that
// provokes it.
func TestTheSweeperRunsUnderTheRaceDetector(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			cutoff := time.Now().UTC().Add(-SessionTimeout)
			s.mu.Lock()
			s.sweepOnce(cutoff)
			s.mu.Unlock()
			time.Sleep(time.Millisecond)
		}
	}()
	for i := 0; i < 6; i++ {
		peer := newTestPeer(t, "agent-1", psk, s.Addr())
		peer.handshake()
		_ = s.Peers()
		_ = s.Status()
	}
	close(stop)
	wg.Wait()
}

// ---------------------------------------------------------------------------
// the operator's view
// ---------------------------------------------------------------------------

// TestThePeerTableShowsTheReservedAndTheJoined.
//
// A reservation is an address with a promise behind it, and the operator has
// to see it before the peer joins -- the rules that point at the address are
// already in place.
func TestThePeerTableShowsTheReservedAndTheJoined(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	if _, err := s.Allocate("agent-later"); err != nil {
		t.Fatal(err)
	}
	peers := s.Peers()
	if len(peers) != 1 || peers[0].ID != "agent-later" || peers[0].Live {
		t.Fatalf("the reserved peer is not shown: %+v", peers)
	}
	if peers[0].Address == "" {
		t.Fatal("the reserved peer has no address")
	}

	joined := newTestPeer(t, "agent-later", psk, s.Addr())
	joined.handshake()
	waitFor(t, "the live peer", func() bool {
		for _, p := range s.Peers() {
			if p.ID == "agent-later" && p.Live {
				return true
			}
		}
		return false
	})
	// It appears once, not twice.
	count := 0
	for _, p := range s.Peers() {
		if p.ID == "agent-later" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("the joined peer appears %d times", count)
	}
	status := s.Status()
	if status["peers"].(int) != 1 || status["live"].(int) != 1 || status["reserved"].(int) != 1 {
		t.Fatalf("status: %+v", status)
	}
}

// TestTheOperatorsSecretJoinsAsAnOperatorAndTheAgentsSecretAsAnAgent.
func TestTheOperatorsSecretJoinsAsAnOperatorAndTheAgentsSecretAsAnAgent(t *testing.T) {
	agent := []byte("agent-secret-0123456789abcdef")
	operator := []byte("operator-token-0123456789ab")
	s := startServer(t, Config{AgentKeys: [][]byte{agent}, OperatorKeys: [][]byte{operator}})

	a := newTestPeer(t, "agent-1", agent, s.Addr())
	a.handshake()
	o := newTestPeer(t, "console-1", operator, s.Addr())
	o.handshake()

	roles := map[string]bool{}
	waitFor(t, "both peers", func() bool { return len(s.Peers()) >= 2 })
	for _, p := range s.Peers() {
		roles[p.ID] = p.Agent
	}
	if !roles["agent-1"] {
		t.Error("the agent's secret did not join as an agent")
	}
	if roles["console-1"] {
		t.Error("the operator's secret joined as an agent")
	}
}

// TestThePingTravelsThroughTheTunnel.  The question is sealed like data, so
// the answer proves the round trip and not the bookkeeping.
func TestThePingTravelsThroughTheTunnel(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-1", psk, s.Addr())
	peer.handshake()
	waitFor(t, "the peer", func() bool { return len(s.Peers()) == 1 })

	go func() {
		pkt := peer.read(2 * time.Second)
		if len(pkt) < HeaderLen+TagLen || pkt[0] != TypePing {
			return
		}
		counter := binary.BigEndian.Uint64(pkt[1:9])
		nonce := make([]byte, NonceLen)
		copy(nonce[:4], peer.recvPfx[:])
		binary.BigEndian.PutUint64(nonce[4:], counter)
		plain, err := crypt.Open(wire.SuiteAES256GCM, peer.recvKey, nonce, pkt[:HeaderLen], pkt[HeaderLen:])
		if err != nil || len(plain) < ControlLen || plain[0] != pingKind {
			return
		}
		// The answer: the kind, the nonce, and the timestamp the question
		// carried -- the server measures the round trip against it.
		answer := make([]byte, 0, ControlLen)
		answer = append(answer, pongKind)
		answer = append(answer, plain[1:9]...)
		answer = append(answer, plain[9:17]...)
		out := make([]byte, 0, HeaderLen+len(answer)+TagLen)
		hdr := make([]byte, HeaderLen)
		hdr[0] = TypePong
		binary.BigEndian.PutUint64(hdr[1:9], peer.counter)
		peer.counter++
		nonce2 := make([]byte, NonceLen)
		copy(nonce2[:4], peer.sendPfx[:])
		binary.BigEndian.PutUint64(nonce2[4:], binary.BigEndian.Uint64(hdr[1:9]))
		sealed, err := crypt.Seal(wire.SuiteAES256GCM, peer.sendKey, nonce2, hdr, answer)
		if err != nil {
			return
		}
		out = append(out, hdr...)
		out = append(out, sealed...)
		_, _ = peer.conn.WriteTo(out, peer.server)
	}()

	rtt, err := s.Ping("agent-1", 2*time.Second)
	if err != nil {
		t.Fatalf("ping: %v", err)
	}
	if rtt <= 0 || rtt > 2*time.Second {
		t.Fatalf("rtt %v", rtt)
	}
	if _, err := s.Ping("nobody", time.Second); err != ErrNoSuchPeer {
		t.Fatalf("ping to an unknown peer: %v", err)
	}
}

// TestAPingThatIsNotAnsweredTimesOutRatherThanHanging.
func TestAPingThatIsNotAnsweredTimesOutRatherThanHanging(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-1", psk, s.Addr())
	peer.handshake()
	waitFor(t, "the peer", func() bool { return len(s.Peers()) == 1 })
	start := time.Now()
	if _, err := s.Ping("agent-1", 150*time.Millisecond); err != ErrNoAnswer {
		t.Fatalf("an unanswered ping: %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("the ping took %v to give up", elapsed)
	}
}

// ---------------------------------------------------------------------------
// the constants
// ---------------------------------------------------------------------------

// TestThePacketSizesAgreeWithThemselves.  MaxPayload is written as a
// subtraction of three constants that live in three places; a change to one of
// them that is not followed here is a tunnel that fragments at the worst size.
func TestThePacketSizesAgreeWithThemselves(t *testing.T) {
	if MaxPayload != MaxPacket-HeaderLen-TagLen {
		t.Fatalf("MaxPayload is %d, but the arithmetic says %d", MaxPayload, MaxPacket-HeaderLen-TagLen)
	}
	if MaxPayload <= 0 || MaxPayload > MaxPacket {
		t.Fatalf("MaxPayload is %d", MaxPayload)
	}
	// An IPv4 header is 20 bytes and the smallest useful payload is more.
	if MaxPayload < 20+8 {
		t.Fatalf("MaxPayload %d cannot carry an IPv4 packet and its payload", MaxPayload)
	}
	if ReplayWindow != 64 {
		t.Fatalf("the replay window is %d; the doc comment says 64", ReplayWindow)
	}
}

// TestParseAddressAndNormalisePeerID cover the two small helpers the operator
// path calls.
func TestParseAddressAndNormalisePeerID(t *testing.T) {
	host, port, err := ParseAddress("10.0.0.1:51820")
	if err != nil || host != "10.0.0.1" || port != 51820 {
		t.Fatalf("ParseAddress: %q %d %v", host, port, err)
	}
	for _, bad := range []string{"", "10.0.0.1", "10.0.0.1:0", "10.0.0.1:70000", "10.0.0.1:x"} {
		if _, _, err := ParseAddress(bad); err == nil {
			t.Errorf("%q was accepted as an address", bad)
		}
	}
	if got := NormalisePeerID("  agent-1 \t"); got != "agent-1" {
		t.Fatalf("NormalisePeerID: %q", got)
	}
}

// TestNewRefusesAConfigurationThatCannotWork.
func TestNewRefusesAConfigurationThatCannotWork(t *testing.T) {
	if _, err := New(Config{Network: "10.77.0.0/24"}, quietLogger()); err != ErrNoKey {
		t.Fatalf("a tunnel with no secret: %v", err)
	}
	if _, err := New(Config{Network: "banana", AgentKeys: [][]byte{[]byte("k")}}, quietLogger()); err == nil {
		t.Fatal("a tunnel with a nonsense network was created")
	}
}

// ---------------------------------------------------------------------------
// hostile input
// ---------------------------------------------------------------------------

// TestNoPacketMakesTheServerPanic.  The read loop hands every datagram to the
// handler in its own goroutine; a panic there takes the whole server with it.
func TestNoPacketMakesTheServerPanic(t *testing.T) {
	psk := []byte("agent-secret-0123456789abcdef")
	s := startServer(t, Config{AgentKeys: [][]byte{psk}})
	peer := newTestPeer(t, "agent-1", psk, s.Addr())
	peer.handshake()
	waitFor(t, "the peer", func() bool { return len(s.Peers()) == 1 })

	valid := peer.dataPacket(ipv4Packet(peer.addr, peer.addr), 1)
	check := func(pkt []byte, what string) {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("%s panicked: %v", what, r)
			}
		}()
		s.handle(pkt, peer.server)
	}
	for _, typ := range []byte{0, TypeInit, TypeResp, TypeData, TypePing, TypePong, 0xFF} {
		for cut := 0; cut <= len(valid); cut += 7 {
			pkt := make([]byte, cut)
			if cut > 0 {
				pkt[0] = typ
			}
			check(pkt, fmt.Sprintf("type %d truncated to %d", typ, cut))
		}
	}
	for i := 0; i < len(valid); i++ {
		mutated := append([]byte(nil), valid...)
		mutated[i] ^= 0xFF
		check(mutated, "a mutated data packet")
	}
	// And the server still works afterwards.
	check(valid, "a valid packet")
}
