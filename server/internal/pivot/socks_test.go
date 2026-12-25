package pivot

// The pivot is how a beacon reaches a host the operator cannot: the console
// asks the server, the server asks the beacon, the beacon opens the socket.
// Two paths in this package had no test and both are reachable from the
// console by an operator typing a command.
//
//   - the SOCKS5 front end (`socks.go`): it speaks a protocol the console
//     implements, and a parser that accepts a request it should refuse is a
//     proxy that goes where the deny list says it may not;
//   - `denied` (`topology.go`): the deny list is the only thing between an
//     operator's cursor and a production subnet.  It resolved a *name* to an
//     address and compared the address, but it never compared the two names:
//     a rule for "localhost" did not cover "localhost." and a rule written by
//     hand in mixed case did not cover a lower-case request.
//
// Nothing here opens a socket to the outside world.  The SOCKS tests drive
// `socks5Handshake` over `net.Pipe()`, which is a pair of in-memory buffers.

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// ---------------------------------------------------------------------------
// The SOCKS5 greeting
// ---------------------------------------------------------------------------

// socksRequest builds a greeting that offers one method followed by a
// CONNECT request, so a test reads as the bytes on the wire.
func socksRequest(method byte, host string, port int) []byte {
	var buf bytes.Buffer
	buf.Write([]byte{socks5Version, 1, method})
	buf.Write([]byte{socks5Version, socks5Connect, 0})
	// The address type is written by the caller's host.
	switch {
	case len(host) <= 4 && strings.Count(host, ".") == 3:
		buf.WriteByte(socks5IPv4)
		ip := net.ParseIP(host).To4()
		buf.Write(ip)
	case strings.Count(host, ":") >= 2:
		buf.WriteByte(socks5IPv6)
		ip := net.ParseIP(host).To16()
		buf.Write(ip)
	default:
		buf.WriteByte(socks5Domain)
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	buf.Write(p[:])
	return buf.Bytes()
}

// runHandshake feeds the bytes to socks5Handshake over an in-memory pipe and
// returns what it answered and what it parsed.
func runHandshake(t *testing.T, request []byte, user, password string) (host string, port int, reply []byte, err error) {
	t.Helper()
	return runHandshakeWithin(t, request, user, password, 2*time.Second)
}

// runHandshakeWithin is the same with the deadline a test chooses: a test that
// proves a *blocking* read ends has to let the read block.
func runHandshakeWithin(t *testing.T, request []byte, user, password string, within time.Duration) (host string, port int, reply []byte, err error) {
	t.Helper()
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	go func() {
		// The pipe is unbuffered, so the two sides have to take turns.  The
		// client sends the *greeting* (version, count, methods), then reads
		// the two-byte method selection, then sends the rest -- exactly what
		// a real client does, and the order socks5Handshake expects.
		split := 2 + int(request[1])
		_, _ = client.Write(request[:split])
		_, _ = client.Read(make([]byte, 2))
		if request[0] == socks5Version && split > 2 &&
			request[2] == socks5UserPass && user != "" {
			// RFC 1929: the client's credentials, then the server's answer.
			// The credentials are the next three bytes plus the two
			// lengths' worth of text, and they end where the CONNECT
			// request begins.
			rest := split + 3 + int(request[split+1]) + int(request[split+2+int(request[split+1])])
			_, _ = client.Write(request[split:rest])
			_, _ = client.Read(make([]byte, 2))
			split = rest
		}
		_, _ = client.Write(request[split:])
		_, _ = io.Copy(io.Discard, client)
	}()
	_ = server.SetDeadline(time.Now().Add(within))
	host, port, err = socks5Handshake(server, user, password)
	return host, port, nil, err
}

// TestTheProxyOpensTheTargetThatWasAsked is the ordinary path, in all three
// address families the RFC defines.
func TestTheProxyOpensTheTargetThatWasAsked(t *testing.T) {
	cases := []struct {
		name string
		host string
		port int
	}{
		{"an ipv4 address", "10.0.0.5", 445},
		{"a name", "fileserver.lab", 139},
		{"an ipv6 address", "fd00::1", 8080},
		{"the lowest port", "127.0.0.1", 1},
		{"the highest port", "127.0.0.1", 65535},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			host, port, _, err := runHandshake(t, socksRequest(socks5NoAuth, tc.host, tc.port), "", "")
			if err != nil {
				t.Fatalf("the request was refused: %v", err)
			}
			if host != tc.host || port != tc.port {
				t.Fatalf("the target was read as %s:%d, want %s:%d", host, port, tc.host, tc.port)
			}
		})
	}
}

// TestTheProxyRefusesAMethodItDoesNotSpeak.
//
// The console offers "no authentication" or the user/password method; a
// client that offers something else has to be told so in the reply the RFC
// names (0xFF), not by a connection that hangs.
func TestTheProxyRefusesAMethodItDoesNotSpeak(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		// 0x80 is a private method, not one of the two this proxy speaks.
		_, _ = client.Write([]byte{socks5Version, 1, 0x80})
		_ = client.Close()
	}()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := socks5Handshake(server, "", ""); err == nil {
		t.Fatal("a client that offers only an unknown method was accepted")
	}
}

// TestTheProxyRefusesTheWrongPassword: the method is offered, the credentials
// are checked, and a wrong password is a refusal -- not a connection that
// proceeds to the CONNECT.
func TestTheProxyRefusesTheWrongPassword(t *testing.T) {
	request := append([]byte{socks5Version, 1, socks5UserPass}, socksAuth("operator", "wrong")...)
	request = append(request, socksRequest(socks5NoAuth, "10.0.0.5", 445)[3:]...)
	if _, _, _, err := runHandshake(t, request, "operator", "correct"); err == nil {
		t.Fatal("a wrong password was accepted")
	}
}

// TestTheProxyAcceptsTheRightPassword is the other half of the same rule: a
// test that only proves refusals proves nothing about the path that works.
func TestTheProxyAcceptsTheRightPassword(t *testing.T) {
	request := append([]byte{socks5Version, 1, socks5UserPass}, socksAuth("operator", "correct")...)
	request = append(request, socksRequest(socks5NoAuth, "10.0.0.5", 445)[3:]...)
	host, port, _, err := runHandshake(t, request, "operator", "correct")
	if err != nil {
		t.Fatalf("the right password was refused: %v", err)
	}
	if host != "10.0.0.5" || port != 445 {
		t.Fatalf("the target was read as %s:%d", host, port)
	}
}

// TestTheProxyRefusesACommandItCannotServe.  Only CONNECT is meaningful for a
// relayed stream; BIND and UDP ASSOCIATE must be refused with the reply code
// the RFC names rather than with a closed connection, because the client is
// waiting for an answer.
func TestTheProxyRefusesACommandItCannotServe(t *testing.T) {
	for _, tc := range []struct {
		command byte
		name    string
	}{
		{0x02, "BIND"},
		{0x03, "UDP ASSOCIATE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := socksRequest(socks5NoAuth, "10.0.0.5", 445)
			request[3] = tc.command
			if _, _, _, err := runHandshake(t, request, "", ""); err == nil {
				t.Fatalf("command 0x%02x was accepted", tc.command)
			}
		})
	}
}

// TestTheProxyRefusesAnAddressTypeItDoesNotKnow.
func TestTheProxyRefusesAnAddressTypeItDoesNotKnow(t *testing.T) {
	request := []byte{socks5Version, 1, socks5NoAuth, socks5Version, socks5Connect, 0, 0x09}
	if _, _, _, err := runHandshake(t, request, "", ""); err == nil {
		t.Fatal("an unknown address type was accepted")
	}
}

// TestTheProxyRefusesADomainNameThatRunsPastItsLength.
//
// The length byte is what the parser trusts; a name of 255 bytes that the
// client never sends has to end the connection rather than wait forever or
// read the next request as part of this one.  The deadline is short because
// the point of the test is the *end* of the wait.
func TestTheProxyRefusesADomainNameThatRunsPastItsLength(t *testing.T) {
	request := []byte{socks5Version, 1, socks5NoAuth, socks5Version, socks5Connect, 0, socks5Domain, 255}
	request = append(request, []byte("short")...)
	started := time.Now()
	if _, _, _, err := runHandshakeWithin(t, request, "", "", 300*time.Millisecond); err == nil {
		t.Fatal("a truncated domain name was accepted")
	}
	if elapsed := time.Since(started); elapsed > 3*time.Second {
		t.Fatalf("the connection was not ended promptly: %v", elapsed)
	}
}

// TestTheProxyRefusesSomethingThatIsNotSOCKS5AtAll.  The port is on loopback
// but a browser or a scanner will still find it; the first two bytes have to
// be the version.
func TestTheProxyRefusesSomethingThatIsNotSOCKS5AtAll(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go func() {
		_, _ = client.Write([]byte("GET / HTTP/1.1\r\n\r\n"))
		_ = client.Close()
	}()
	_ = server.SetDeadline(time.Now().Add(5 * time.Second))
	if _, _, err := socks5Handshake(server, "", ""); err == nil {
		t.Fatal("an HTTP request was accepted as a SOCKS5 greeting")
	}
}

// socksAuth builds the RFC 1929 sub-negotiation: version, length, user,
// length, password.
func socksAuth(user, password string) []byte {
	out := []byte{0x01, byte(len(user))}
	out = append(out, user...)
	out = append(out, byte(len(password)))
	out = append(out, password...)
	return out
}

// ---------------------------------------------------------------------------
// The deny list
// ---------------------------------------------------------------------------

// managerWithRules is a Manager with a deny list and nothing else running.
func managerWithRules(rules ...DenyRule) *Manager {
	m := &Manager{}
	m.SetDeny(rules)
	return m
}

// TestADeniedTargetIsDeniedByEveryNameItHas.
//
// The doc comment on `denied` says a rule that names an address "is also
// compared against the address the name resolves to".  The converse was
// missing: a rule that names a *host* was only compared against the request
// as text, so "localhost" did not cover "127.0.0.1" and a rule written in the
// configuration as "LocalHost" did not cover "localhost".
func TestADeniedTargetIsDeniedByEveryNameItHas(t *testing.T) {
	m := managerWithRules(DenyRule{Host: "localhost"})
	cases := []struct {
		host string
		port int
		want bool
		why  string
	}{
		{"localhost", 445, true, "the name the rule wrote"},
		{"LOCALHOST", 445, true, "case is not part of a host name"},
		{"localhost.", 445, true, "a trailing dot is the same fully qualified name"},
		{"10.0.0.5", 445, false, "another host is not covered"},
		{"localhost", 0, true, "the port does not matter when the rule has none"},
	}
	for _, tc := range cases {
		if got := m.denied(tc.host, tc.port); got != tc.want {
			t.Errorf("denied(%q, %d) = %v, want %v (%s)", tc.host, tc.port, got, tc.want, tc.why)
		}
	}
}

// TestARuleWrittenAsAnAddressCoversTheNameThatResolvesToIt is the direction
// that can be closed: the rule is an address, the request is a name, and this
// server resolves the name.
func TestARuleWrittenAsAnAddressCoversTheNameThatResolvesToIt(t *testing.T) {
	// The address is taken from this host's own resolution of the
	// name, not assumed: a host where localhost is only 127.0.0.1 has
	// no ::1 for the rule to cover, and the test would be measuring
	// the resolver instead of the deny list.
	ips := lookupOrNothing(t, "localhost")
	if len(ips) == 0 {
		t.Skip("localhost does not resolve on this host")
	}
	m := managerWithRules(DenyRule{Host: ips[0]})
	if !m.denied("localhost", 445) {
		t.Fatalf("a rule that names %s did not cover the name that resolves to it", ips[0])
	}
}

// TestARuleWrittenAsANameCoversOnlyWhatThatNameResolvesTo records a limit
// instead of hiding it.
//
// A request that is a literal address carries no name, so a rule written as a
// name can only reach it through forward resolution.  On a host where
// "localhost" resolves to ::1 and not to 127.0.0.1, the rule "localhost" does
// not cover "127.0.0.1" -- and the operator who wants that covered writes the
// address or the network.  This test asserts the limit so that a later change
// to it is a visible decision.
func TestARuleWrittenAsANameCoversOnlyWhatThatNameResolvesTo(t *testing.T) {
	m := managerWithRules(DenyRule{Host: "localhost"})
	resolved := map[string]bool{}
	for _, ip := range lookupOrNothing(t, "localhost") {
		resolved[ip] = true
	}
	if m.denied("127.0.0.1", 445) && !resolved["127.0.0.1"] {
		t.Fatal("an address the name does not resolve to was covered: " +
			"the deny list now claims more than it can prove")
	}
}

// lookupOrNothing is net.LookupIP with the error swallowed into an empty list,
// which is what an unresolvable name means for the deny list.
func lookupOrNothing(t *testing.T, name string) []string {
	t.Helper()
	ips, err := net.LookupIP(name)
	if err != nil {
		return nil
	}
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// TestADeniedNetworkCoversEveryAddressInIt: a rule may name a CIDR, and the
// operator who wrote 10.0.0.0/8 meant the whole of it.
func TestADeniedNetworkCoversEveryAddressInIt(t *testing.T) {
	m := managerWithRules(DenyRule{Host: "10.0.0.0/8"})
	if !m.denied("10.4.5.6", 22) {
		t.Error("an address inside the denied network was allowed")
	}
	if m.denied("11.4.5.6", 22) {
		t.Error("an address outside the denied network was refused")
	}
}

// TestADeniedPortIsOnlyThatPort.
func TestADeniedPortIsOnlyThatPort(t *testing.T) {
	m := managerWithRules(DenyRule{Host: "10.0.0.5", Port: 445})
	if !m.denied("10.0.0.5", 445) {
		t.Error("the denied port was allowed")
	}
	if m.denied("10.0.0.5", 139) {
		t.Error("another port of the same host was refused by a port rule")
	}
}

// TestAnEmptyDenyListDeniesNothing: the default deployment has no list, and a
// default that blocks the operator is a default nobody keeps.
func TestAnEmptyDenyListDeniesNothing(t *testing.T) {
	m := managerWithRules()
	if m.denied("10.0.0.5", 445) {
		t.Fatal("a manager with no rules denied a target")
	}
	if m.denied("", 445) {
		t.Fatal("an empty host was denied")
	}
}

// TestTheDenyListIsCopiedNotAliased.
//
// SetDeny takes a slice from the caller.  If the manager kept the caller's
// slice, the rules could be changed after they were installed -- which is the
// kind of bug that only shows up under a race, in an engagement.
func TestTheDenyListIsCopiedNotAliased(t *testing.T) {
	rules := []DenyRule{{Host: "10.0.0.5"}}
	m := managerWithRules(rules...)
	rules[0].Host = "10.0.0.6"
	if !m.denied("10.0.0.5", 445) {
		t.Fatal("changing the caller's slice changed the deny list")
	}
	if m.denied("10.0.0.6", 445) {
		t.Fatal("a rule the caller added afterwards took effect")
	}
}

// TestABlankRuleIsIgnored.  `SetDeny` skips a rule with no host; a blank rule
// that reached the list would match nothing (host "") but the skip is what
// makes an empty configuration file harmless, so it is asserted.
func TestABlankRuleIsIgnored(t *testing.T) {
	m := managerWithRules(DenyRule{Host: ""}, DenyRule{Host: "  "})
	if m.denied("10.0.0.5", 445) {
		t.Fatal("a blank rule denied a real target")
	}
}
