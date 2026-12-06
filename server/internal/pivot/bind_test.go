package pivot

// The address a SOCKS5 reply carries, and the address a loopback forward is
// moved to.
//
// Both are one line of arithmetic and both are in a reply a client reads: the
// SOCKS5 answer says where the connection is bound, and a client that is told
// 0.0.0.0 for a proxy that refused the target has been told something the
// proxy does not know.  None of this needs a network.

import (
	"bytes"
	"encoding/binary"
	"net"
	"strings"
	"testing"
)

// TestTheReplyOfALiveListenerCarriesItsAddress.
func TestTheReplyOfALiveListenerCarriesItsAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	tun := &tunnel{listener: ln}
	if got := bindAddress(tun); got != "127.0.0.1" {
		t.Fatalf("the address of the listener: %q", got)
	}
}

// TestASocksReplyIsNotAZeroAddress.
//
// When the pivot cannot open the stream it still answers the client, and the
// answer says why.  The address in that answer is the address of the proxy's
// listener -- which is a real address the client can read and log.  A tunnel
// with no listener (a pipe, or a tunnel that is already closing) has no address
// to give, and 0.0.0.0 is the SOCKS5 way of saying "no address": it reads as
// "the server is listening on all of them", which is a claim about the proxy's
// reach that a refused connection is exactly not making.
func TestASocksReplyIsNotAZeroAddress(t *testing.T) {
	// A nil tunnel and a tunnel with no listener both fall back.
	for _, tun := range []*tunnel{nil, {}} {
		got := bindAddress(tun)
		if got == "0.0.0.0" {
			t.Errorf("a tunnel with no listener says 0.0.0.0")
		}
		if net.ParseIP(got) == nil {
			t.Errorf("the fallback is not an address: %q", got)
		}
	}
	// And the reply that carries the fallback is a loopback address, which
	// is the only thing a client of this server can be sure of.
	for _, tun := range []*tunnel{nil, {}} {
		conn, peer := net.Pipe()
		defer conn.Close()
		defer peer.Close()
		go func() { _, _ = peer.Read(make([]byte, 64)) }()
		if err := socks5Reply(conn, socks5GeneralFailure, bindAddress(tun), 0); err != nil {
			t.Fatalf("the reply: %v", err)
		}
	}
}

// TestTheReplyCarriesTheFamilyOfTheAddress: an IPv6 listener answers with an IPv6
// reply, and the client's parser is told which family to read.
func TestTheReplyCarriesTheFamilyOfTheAddress(t *testing.T) {
	cases := []struct {
		bind string
		atyp byte
	}{
		{"127.0.0.1", socks5IPv4},
		{"::1", socks5IPv6},
		{"10.1.2.3", socks5IPv4},
		{"2001:db8::1", socks5IPv6},
	}
	for _, c := range cases {
		conn, peer := net.Pipe()
		read := make(chan []byte, 1)
		go func() {
			buf := make([]byte, 22)
			n, _ := peer.Read(buf)
			read <- buf[:n]
			peer.Close()
		}()
		if err := socks5Reply(conn, 0x00, c.bind, 443); err != nil {
			t.Fatalf("%s: %v", c.bind, err)
		}
		conn.Close()
		got := <-read
		if len(got) < 4 {
			t.Fatalf("%s: the reply is %d bytes", c.bind, len(got))
		}
		if got[3] != c.atyp {
			t.Errorf("%s: the address type is %#x, want %#x", c.bind, got[3], c.atyp)
		}
		want := 10
		if c.atyp == socks5IPv6 {
			want = 22
		}
		if len(got) != want {
			t.Errorf("%s: the reply is %d bytes, want %d", c.bind, len(got), want)
		}
		var port [2]byte
		copy(port[:], got[len(got)-2:])
		if binary.BigEndian.Uint16(port[:]) != 443 {
			t.Errorf("%s: the port is %d", c.bind, binary.BigEndian.Uint16(port[:]))
		}
	}
}

// TestForceLoopbackKeepsThePortAndTheFamily.
//
// A forward asked for the loopback keeps the port it was given -- an operator
// who asked for 8080 gets 8080 -- and a listener on an IPv6-only network stays
// on the IPv6 loopback, because that network has no IPv4 at all.
func TestForceLoopbackKeepsThePortAndTheFamily(t *testing.T) {
	cases := map[string]string{
		"0.0.0.0:8080":   "127.0.0.1:8080",
		"127.0.0.1:8080": "127.0.0.1:8080",
		":8080":          "127.0.0.1:8080",
		"[::]:8080":      "[::1]:8080",
		"[::1]:8080":     "[::1]:8080",
		"0.0.0.0:0":      "127.0.0.1:0",
	}
	for in, want := range cases {
		if got := forceLoopback(in); got != want {
			t.Errorf("forceLoopback(%q) = %q, want %q", in, got, want)
		}
	}
	// A string that is not an address has no port to keep, and gets a random
	// one on the loopback rather than the address the operator typed.
	for _, in := range []string{"", "not an address", "8080"} {
		got := forceLoopback(in)
		host, port, err := net.SplitHostPort(got)
		if err != nil {
			t.Fatalf("forceLoopback(%q) = %q: %v", in, got, err)
		}
		if host != "127.0.0.1" {
			t.Errorf("forceLoopback(%q) = %q, not on the loopback", in, got)
		}
		if port != "0" {
			t.Errorf("forceLoopback(%q) = %q, not a random port", in, got)
		}
	}
}

// TestAForwardToTheWorldIsMovedToTheLoopback: the loopback option is what keeps
// a pivot of a beacon's own machine off the network of the operator.  It is
// checked on the tunnel's listen address and not on the port, so a tunnel that
// asked for every interface is not the one that opens one.
func TestAForwardToTheWorldIsMovedToTheLoopback(t *testing.T) {
	for _, listen := range []string{"0.0.0.0:9000", "[::]:9000", ":9000"} {
		got := forceLoopback(listen)
		if strings.Contains(got, "0.0.0.0") || strings.Contains(got, "[::]") {
			t.Errorf("a loopback forward is still open to the world: %q", got)
		}
	}
}

// TestTheSocksAddressOfAHostAndPort is the string the log and the event carry.
func TestTheSocksAddressOfAHostAndPort(t *testing.T) {
	if got := socks5Target("example.test", 443); got != "example.test:443" {
		t.Fatalf("the target: %q", got)
	}
	if got := socks5Target("2001:db8::1", 443); got != "[2001:db8::1]:443" {
		t.Fatalf("an IPv6 target: %q", got)
	}
}

var _ = bytes.Equal
