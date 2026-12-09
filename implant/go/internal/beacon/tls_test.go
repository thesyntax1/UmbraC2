package beacon_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/thesyntax1/UmbraC2/implant/go/internal/beacon"
)

// parseIPs turns a name into IP SANs when it is an address.
func parseIPs(name string) []net.IP {
	if ip := net.ParseIP(name); ip != nil {
		return []net.IP{ip}
	}
	return nil
}

// certPair mints a self-signed certificate for `name`, which is what a lab
// server and these tests both need: no PKI, and a key the test controls.
func certPair(t *testing.T, name string) (tls.Certificate, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{name},
		// an address is not a DNS name: a certificate for "127.0.0.1" must
		// carry an IP SAN or the name check refuses it, and a helper that
		// got that wrong would be testing its own bug
		IPAddresses:           parseIPs(name),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, leaf
}

// pemFile writes a certificate as a PEM bundle, the way an operator would
// ship one with the beacon.
func pemFile(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	block := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(path, block, 0o600); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	return path
}

// serveTLS starts a TLS listener that speaks nothing but the handshake, and
// returns its address and the certificate it presents.
func serveTLS(t *testing.T, name string) (string, *x509.Certificate) {
	t.Helper()
	cert, leaf := certPair(t, name)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				// the handshake runs on the first read
				buf := make([]byte, 1)
				_, _ = conn.Read(buf)
			}()
		}
	}()
	return ln.Addr().String(), leaf
}

// dialWith runs one dial through the beacon's own TLS path.
func dialWith(t *testing.T, addr string, opts beacon.TLSOptions) error {
	t.Helper()
	host, _, _ := net.SplitHostPort(addr)
	conf, err := opts.ClientConfig(host)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	tlsConn := tls.Client(conn, conf)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return tlsConn.HandshakeContext(ctx)
}

// The mode that changes nothing: a lab that wants the protocol and no PKI
// gets exactly the connection it had before this file existed.
func TestTLSOffIsTheOldConnection(t *testing.T) {
	opts := beacon.TLSOptions{}
	if opts.Enabled() {
		t.Fatal("the zero value enabled TLS")
	}
	if err := opts.Validate(); err != nil {
		t.Fatalf("the zero value was refused: %v", err)
	}
	conf, err := opts.ClientConfig("example.com")
	if err != nil || conf != nil {
		t.Fatalf("off built a config: %v %v", conf, err)
	}
}

// A PINNED KEY IS THE STRONGEST SHAPE, and the whole point is that it
// refuses a server whose key is not the one in the build -- including a
// server that presents a perfectly valid certificate from a trusted CA.
func TestThePinRefusesAnotherKey(t *testing.T) {
	addr, leaf := serveTLS(t, "127.0.0.1")

	// the right pin: the handshake completes
	right := beacon.TLSOptions{Mode: beacon.TLSPin, Pin: beacon.SPKIDigestHex(leaf), InsecureSkipVerify: false}
	if err := right.Validate(); err != nil {
		t.Fatalf("a valid pin was refused: %v", err)
	}
	// the CA must be trusted for the chain check to run, and a self-signed
	// leaf is its own authority
	caPath := pemFile(t, leaf)
	right.CAFile = caPath
	pinned := beacon.TLSOptions{Mode: beacon.TLSPin, Pin: beacon.SPKIDigestHex(leaf), CAFile: caPath}
	if err := dialWith(t, addr, pinned); err != nil {
		t.Fatalf("the pinned key was refused: %v", err)
	}

	// another key entirely: the handshake must fail, and it must fail on
	// the pin and not on the chain
	_, otherLeaf := certPair(t, "127.0.0.1")
	wrong := beacon.TLSOptions{Mode: beacon.TLSPin, Pin: beacon.SPKIDigestHex(otherLeaf), CAFile: caPath}
	err := dialWith(t, addr, wrong)
	if err == nil {
		t.Fatal("a server with a different key was accepted by the pin")
	}
	if !containsText(err.Error(), "not the pinned one") && !containsText(err.Error(), "bad certificate") {
		t.Fatalf("the failure did not name the pin: %v", err)
	}
}

// A pin is the verification, so it cannot be combined with skipping the
// chain: that combination checks nothing at all.
func TestAPinCannotSkipTheChain(t *testing.T) {
	_, leaf := certPair(t, "127.0.0.1")
	opts := beacon.TLSOptions{
		Mode:               beacon.TLSPin,
		Pin:                beacon.SPKIDigestHex(leaf),
		InsecureSkipVerify: true,
	}
	if err := opts.Validate(); err == nil {
		t.Fatal("a pin with the chain check off was accepted")
	}
}

// A mistyped pin is refused at startup, not at the third check-in.
func TestAMistypedPinIsRefusedAtStartup(t *testing.T) {
	for _, pin := range []string{"", "abc", "zzzz" + string(make([]byte, 60))} {
		opts := beacon.TLSOptions{Mode: beacon.TLSPin, Pin: pin}
		if err := opts.Validate(); err == nil {
			t.Fatalf("the pin %q was accepted", pin)
		}
	}
	// the separators an operator copies out of openssl are tolerated
	_, leaf := certPair(t, "127.0.0.1")
	hexWithColons := ""
	for i, ch := range beacon.SPKIDigestHex(leaf) {
		if i > 0 && i%2 == 0 {
			hexWithColons += ":"
		}
		hexWithColons += string(ch)
	}
	opts := beacon.TLSOptions{Mode: beacon.TLSPin, Pin: hexWithColons}
	if err := opts.Validate(); err != nil {
		t.Fatalf("a colon-separated pin was refused: %v", err)
	}
}

// The CA mode is the ordinary shape: a certificate for the name, checked
// against the bundle the beacon was built with.
func TestTheCAIsChecked(t *testing.T) {
	addr, leaf := serveTLS(t, "127.0.0.1")
	caPath := pemFile(t, leaf)

	trusted := beacon.TLSOptions{Mode: beacon.TLSCA, CAFile: caPath}
	if err := dialWith(t, addr, trusted); err != nil {
		t.Fatalf("a certificate from the supplied CA was refused: %v", err)
	}

	// and an empty bundle trusts the system roots, which do not include
	// this self-signed leaf
	untrusted := beacon.TLSOptions{Mode: beacon.TLSCA}
	if err := dialWith(t, addr, untrusted); err == nil {
		t.Fatal("a self-signed certificate was trusted by the system roots")
	}

	// a file that is not a certificate is refused with a sentence that says
	// which file
	empty := filepath.Join(t.TempDir(), "empty.pem")
	if err := os.WriteFile(empty, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	opts := beacon.TLSOptions{Mode: beacon.TLSCA, CAFile: empty}
	if _, err := opts.ClientConfig("127.0.0.1"); err == nil {
		t.Fatal("a file with no certificate in it was accepted as a CA")
	}
}

// The lab case: a self-signed certificate and no PKI.  It is allowed, and
// it is allowed only in the CA mode -- the pin refuses it, because a pin
// that skips the chain proves nothing.
func TestTheLabCanSkipTheChainInTheCAMode(t *testing.T) {
	addr, _ := serveTLS(t, "127.0.0.1")
	opts := beacon.TLSOptions{Mode: beacon.TLSCA, InsecureSkipVerify: true}
	if err := dialWith(t, addr, opts); err != nil {
		t.Fatalf("the lab connection was refused: %v", err)
	}
	// and a CA file with the skip is a contradiction, refused
	if err := (beacon.TLSOptions{Mode: beacon.TLSCA, InsecureSkipVerify: true, CAFile: "/etc/hosts"}).Validate(); err == nil {
		t.Fatal("a CA file with the chain check off was accepted")
	}
}

// An unknown mode is a typo, and a typo must not silently mean "off" -- that
// is an operator who believes the traffic is wrapped when it is not.
func TestAnUnknownModeIsRefused(t *testing.T) {
	opts := beacon.TLSOptions{Mode: "tlss"}
	if err := opts.Validate(); err == nil {
		t.Fatal("a misspelled mode was accepted")
	}
}

// The name on the certificate is what the operator said, and only falls back
// to the dialled host when it was not given.
func TestTheServerNameFallsBackToTheHost(t *testing.T) {
	addr, leaf := serveTLS(t, "beacon.example")
	caPath := pemFile(t, leaf)
	_, _, _ = net.SplitHostPort(addr)

	// the socket is on 127.0.0.1 and the certificate is for another name:
	// the name has to be supplied, which is the fronted-deployment case
	opts := beacon.TLSOptions{Mode: beacon.TLSCA, CAFile: caPath, ServerName: "beacon.example"}
	if err := dialWith(t, addr, opts); err != nil {
		t.Fatalf("the named certificate was refused: %v", err)
	}
	// without the name the check runs against 127.0.0.1 and fails
	wrong := beacon.TLSOptions{Mode: beacon.TLSCA, CAFile: caPath}
	if err := dialWith(t, addr, wrong); err == nil {
		t.Fatal("a certificate for another name was accepted")
	}
}

// The digest is the SHA-256 of the SubjectPublicKeyInfo -- the same rule the
// server applies to its clients -- and it is stable for one certificate.
func TestTheDigestIsTheKeysDigest(t *testing.T) {
	_, leaf := certPair(t, "beacon.example")
	sum := beacon.SPKIDigest(leaf)
	if len(sum) != 32 {
		t.Fatalf("digest is %d bytes, want 32", len(sum))
	}
	if hexOf(sum) != beacon.SPKIDigestHex(leaf) {
		t.Fatal("the two spellings of the digest disagree")
	}
	// a different key is a different digest, or the pin is worthless
	_, other := certPair(t, "beacon.example")
	if hexOf(sum) == beacon.SPKIDigestHex(other) {
		t.Fatal("two different keys share a digest")
	}
}

func hexOf(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, len(raw)*2)
	for _, b := range raw {
		out = append(out, digits[b>>4], digits[b&0x0f])
	}
	return string(out)
}

func containsText(haystack, needle string) bool {
	for i := 0; i+len(needle) <= len(haystack); i++ {
		if haystack[i:i+len(needle)] == needle {
			return true
		}
	}
	return len(needle) == 0
}

// An RSA key is checked the same way as an ECDSA one: the digest is of the
// SPKI, which does not care what is inside it.
func TestAnRSAKeyIsPinnedTheSameWay(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate RSA key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "rsa.example"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		DNSNames:              []string{"rsa.example"},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if len(beacon.SPKIDigest(leaf)) != 32 {
		t.Fatal("an RSA certificate has no SPKI digest")
	}
}
