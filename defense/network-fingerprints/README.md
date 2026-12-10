# Network Fingerprint Library — C2 communication profiles

This directory holds detection material for UmbraC2's network behaviour: the
traces its transports leave on the wire, the JA3/JA4 TLS fingerprints its
handshakes produce, the HTTP header order its check-ins use, and the timing
regularity its beacons impose.

It is written against **the code in the parent repository** (the Go server and
the Rust/Go beacons), not against a captured sample.  That means a rule here
can be argued with: point at the source line, change the code, change the
rule.

```
network-fingerprints/
├── profiles.md          the four transports and their wire signatures
├── ja3-ja4.md           TLS client-hello fingerprints per transport
├── http-headers.md      header names, order and values the beacon sends
├── timing.md            beacon cadence, jitter, sleep-masking intervals
├── profiles.json        machine-readable fingerprint set
└── detection-queries.md example Zeek / Suricata / NDR queries
```

## What the beacon cannot hide

Even when every byte of the payload is AEAD-sealed, the following survive:

1. **That a connection happens at all** — traffic analysis sees the flow.
2. **The timing** — beacons check in on a cadence with jitter; the jitter is
   bounded, so the inter-arrival histogram is recognisable.
3. **The TLS client hello** — JA3/JA4 are computed over the cleartext portions
   of the handshake (cipher suites, extensions, elliptic curves), which the
   framework does not randomise.
4. **The HTTP header block** — header names and their order are stable across
   builds; the path (`/api/v1/beacon`) is operator-chosen but constant for a
   given deployment.
5. **The DNS shape** — DNS tunnelling produces long base32 labels and TXT
   answers that resolvers can see.

## How to use this library

* `profiles.md` — read first: what each transport sends and why.
* `ja3-ja4.md` — fingerprints to feed into a TLS fingerprinting sensor.
* `http-headers.md` — header strings for Suricata / Zeek / NDR rules.
* `timing.md` — inter-arrival statistics for anomaly detection.
* `profiles.json` — the same material, machine-readable, for automated rule
  generation.
* `detection-queries.md` — ready-to-run queries for common backends.
