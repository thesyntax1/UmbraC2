// TLS inside the implant.
//
// The wire protocol already encrypts every frame with AES-256-GCM or
// ChaCha20-Poly1305, so this is not about the payload: it is about the
// *shape* of the connection.  A plain TCP beacon is a strange stream on the
// wire -- a handshake that is not TLS, a length-prefixed frame with no HTTP
// around it -- and any middlebox that is not looking for UmbraC2 finds it in
// one rule.  A TLS client hello is the commonest first packet on the
// internet; a firewall that blocks it blocks the web.
//
// Three ways to decide who the server is, and the operator picks one per
// build:
//
//   - **no TLS** (`-tls off`): what the implant did before this file
//     existed, byte for byte.  A lab that wants the protocol and nothing
//     else keeps it.
//   - **a CA** (`-tls ca -tls-ca ca.pem`): the ordinary shape.  The server
//     presents a certificate for its name and the implant checks the chain
//     against the CA it was built with.
//   - **a pinned key** (`-tls pin -tls-pin <hex>`): the strongest shape, and
//     the one that survives a compromised CA.  The implant has one SHA-256
//     digest of the server's SubjectPublicKeyInfo committed in its build; a
//     server whose key does not hash to it is refused before a byte of the
//     protocol is spoken.  This is what the server already does in the other
//     direction with `tls_client_spki`, so the two sides pin each other.
//
// The default is `off` on purpose.  An implant that suddenly required a
// certificate on a lab server that has none would break every existing
// deployment at once, and a security feature that breaks the deployment is
// a feature an operator turns off in a hurry -- usually by rebuilding
// without it, which is worse than never having had it.
package beacon

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// The TLS modes.
const (
	// TLSOff is the plain TCP connection.
	TLSOff = "off"
	// TLSCA checks the chain against the CA the operator supplied.
	TLSCA = "ca"
	// TLSPin checks one digest of the server's public key and nothing else.
	TLSPin = "pin"
)

// TLSOptions is how the implant decides who the server is.
type TLSOptions struct {
	// Mode is one of TLSOff, TLSCA, TLSPin.
	Mode string
	// CAFile is a PEM bundle of the authorities the implant trusts, for
	// TLSCA.  Empty means the system roots, which is what a beacon using a
	// public certificate needs.
	CAFile string
	// Pin is the hex SHA-256 of the server's SubjectPublicKeyInfo, for
	// TLSPin.  Sixty-four hex characters.
	Pin string
	// ServerName overrides the name the certificate is checked against.
	// Empty means the host of the server address, which is what every
	// deployment wants; a value is for the case where the beacon dials an
	// address that is not the name on the certificate -- a CDN edge, a
	// fronted domain, an IP for a certificate issued to a name.
	ServerName string
	// CertFile and KeyFile give the implant its own certificate, which the
	// server asks for when it runs mutual TLS (`tls_client_ca`).  A beacon
	// without one is refused by a server that requires a client
	// certificate, and a beacon with one against a server that does not ask
	// is unaffected -- the certificate is simply never presented.
	CertFile string
	KeyFile  string
	// InsecureSkipVerify disables the chain check entirely.  It exists for
	// one case only: an operator whose lab server has a self-signed
	// certificate and who wants the traffic wrapped without a PKI.  It is
	// refused together with TLSPin, because a pin that skips verification
	// checks nothing at all.
	InsecureSkipVerify bool
}

// Validate refuses a TLS configuration that cannot work, at startup rather
// than at the third check-in on a host the operator cannot reach.
func (o TLSOptions) Validate() error {
	switch strings.ToLower(strings.TrimSpace(o.Mode)) {
	case "", TLSOff:
		return nil
	case TLSCA:
		if o.InsecureSkipVerify && o.CAFile != "" {
			return errors.New("tls: a CA file is pointless with the chain check turned off: pick one")
		}
		return nil
	case TLSPin:
		if o.InsecureSkipVerify {
			// the pin is the whole check; skipping the chain as well would
			// leave a beacon that trusts any server with the right bytes on
			// the port, which is not a pin
			return errors.New("tls: pin mode cannot skip verification: the pin is the verification")
		}
		if _, err := decodePin(o.Pin); err != nil {
			return err
		}
		return nil
	default:
		return fmt.Errorf("tls: unknown mode %q: expected off, ca or pin", o.Mode)
	}
}

// Enabled reports whether the mode wraps the connection in TLS.
func (o TLSOptions) Enabled() bool {
	switch strings.ToLower(strings.TrimSpace(o.Mode)) {
	case "", TLSOff:
		return false
	}
	return true
}

// decodePin turns the hex digest into the thirty-two bytes it names.
//
// The pin is compared with hmac.Less than nothing here: it is public by
// definition -- it is the hash of a public key -- so a constant-time compare
// would protect a value that is not a secret.
func decodePin(pin string) ([]byte, error) {
	clean := strings.TrimSpace(pin)
	clean = strings.ReplaceAll(clean, ":", "")
	clean = strings.ReplaceAll(clean, " ", "")
	if clean == "" {
		return nil, errors.New("tls: pin mode needs -tls-pin with the SHA-256 of the server's public key")
	}
	if len(clean) != 64 {
		return nil, fmt.Errorf("tls: the pin is %d hex characters, want 64 (a SHA-256)", len(clean))
	}
	raw, err := hex.DecodeString(clean)
	if err != nil {
		return nil, fmt.Errorf("tls: the pin is not hex: %w", err)
	}
	return raw, nil
}

// ClientConfig builds the configuration the dialer uses.
//
// `host` is the host the beacon was told to dial; it is the default server
// name, and an explicit `ServerName` wins over it.
func (o TLSOptions) ClientConfig(host string) (*tls.Config, error) {
	if !o.Enabled() {
		return nil, nil
	}
	if err := o.Validate(); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(o.ServerName)
	if name == "" {
		name = host
	}
	conf := &tls.Config{
		MinVersion: tls.VersionTLS12,
		ServerName: name,
		// The beacon speaks one protocol over this socket and does not
		// resume: a session ticket would be a byte of state on the host
		// that outlives the connection.
		SessionTicketsDisabled: true,
		// A renamed cipher list is a fingerprint.  Go's default order is
		// the one every other Go program on the host uses, which is the
		// whole point of wrapping the traffic: it should look ordinary.
	}

	if (o.CertFile == "") != (o.KeyFile == "") {
		// a certificate without its key, or a key without its certificate,
		// is a deployment mistake that would otherwise surface as a
		// handshake failure at the first check-in
		return nil, errors.New("tls: the client certificate needs both -tls-cert and -tls-key")
	}
	if o.CertFile != "" {
		pair, err := tls.LoadX509KeyPair(o.CertFile, o.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("tls: load the client certificate: %w", err)
		}
		conf.Certificates = []tls.Certificate{pair}
	}

	switch strings.ToLower(strings.TrimSpace(o.Mode)) {
	case TLSCA:
		if o.CAFile != "" {
			pem, err := os.ReadFile(o.CAFile)
			if err != nil {
				return nil, fmt.Errorf("tls: read the CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("tls: the CA file %q holds no certificate", o.CAFile)
			}
			conf.RootCAs = pool
		}
		conf.InsecureSkipVerify = o.InsecureSkipVerify
	case TLSPin:
		want, err := decodePin(o.Pin)
		if err != nil {
			return nil, err
		}
		// The chain is checked *and* the key is pinned: the pin is a second
		// lock on the same door, not a replacement for it.  A beacon with a
		// CA and a pin refuses a server that presents a certificate from
		// that CA for a different key, which is the case a stolen CA cannot
		// survive.  The CA file an operator supplies is honoured here too --
		// an earlier version cleared RootCAs in this branch, which made
		// `-tls pin -tls-ca` silently ignore the CA and refuse the right
		// server with "unknown authority".
		if o.CAFile != "" {
			pem, err := os.ReadFile(o.CAFile)
			if err != nil {
				return nil, fmt.Errorf("tls: read the CA: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, fmt.Errorf("tls: the CA file %q holds no certificate", o.CAFile)
			}
			conf.RootCAs = pool
		}
		conf.InsecureSkipVerify = false
		conf.VerifyConnection = pinVerifier(want, name)
	}
	return conf, nil
}

// pinVerifier is the callback that accepts one key and refuses the rest.
func pinVerifier(want []byte, name string) func(tls.ConnectionState) error {
	return func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return errors.New("tls: the server presented no certificate")
		}
		leaf := state.PeerCertificates[0]
		// Go's chain check runs before this callback when
		// InsecureSkipVerify is false, so a leaf that got here is trusted.
		// The name is checked explicitly because VerifyConnection replaces
		// nothing but adds to it: the default check already ran.
		if name != "" {
			if err := leaf.VerifyHostname(name); err != nil {
				return fmt.Errorf("tls: the server certificate: %w", err)
			}
		}
		got := SPKIDigest(leaf)
		if len(got) != len(want) {
			return errors.New("tls: the pinned digest and the server key are different lengths")
		}
		for i := range got {
			if got[i] != want[i] {
				// The full digest is public; printing it is how an operator
				// sees that the server was rebuilt rather than attacked.
				return fmt.Errorf("tls: the server key is not the pinned one (got %x)", got)
			}
		}
		return nil
	}
}

// SPKIDigest is the SHA-256 of a certificate's SubjectPublicKeyInfo.
//
// It is the same digest the server pins for its clients (`tls_client_spki`),
// computed the same way, so the two sides are one rule and not two.
func SPKIDigest(cert *x509.Certificate) []byte {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return sum[:]
}

// SPKIDigestHex is the digest as the operator writes it on a command line.
func SPKIDigestHex(cert *x509.Certificate) string {
	return hex.EncodeToString(SPKIDigest(cert))
}
