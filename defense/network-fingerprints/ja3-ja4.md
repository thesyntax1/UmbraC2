# JA3 / JA4 TLS fingerprints

JA3 and JA4 fingerprint the cleartext portions of a TLS ClientHello: the list
of cipher suites, the extensions (and their order), the elliptic curves, the
signature algorithms, and the supported formats.  UmbraC2's beacons use the Go
crypto/tls defaults plus whatever the operator configures; the result is a
stable fingerprint per build configuration.

Because the framework does **not** randomise the ClientHello, every beacon from
the same build produces the same JA3/JA4.  A sensor that sees one fingerprint
across many source IPs, all talking to the same destination, has found a C2
beacon farm.

## How to capture

* **Zeek**: `ssl.log` contains `ja3` and `ja4` fields (Zeek 3.x+).
* **Suricata**: `tls.log` or `ja3` output via the `ja3` library.
* **NDR / packet capture**: parse the ClientHello and compute JA3/JA4 per the
  published algorithms (SSLFingerprinting for JA3; FoxIO for JA4).

## What to alert on

| Indicator | Meaning |
|-----------|---------|
| Same JA3/JA4 from many source IPs to one destination | beacon farm |
| JA3/JA4 that never appears in your baseline fingerprints | unknown client — investigate |
| JA3/JA4 stable across days while destination IP rotates | domain fronting / fast flux |

## Where the values live

The fingerprints are computed from `implant/rust/src/profile.rs` (the beacon's
TLS configuration) and `implant/go/internal/link/` (the server's listener).
They are not hard-coded here because they depend on the Go version and the
operator's cipher-suite choices; regenerate them from a captured ClientHello
if you need exact values for a rule.
