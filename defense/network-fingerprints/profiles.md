# Transport profiles — what each UmbraC2 beacon sends

The framework supports four transports.  Each has a distinct wire signature;
the table below lists what a network sensor can observe, and which detection
material covers it.

| Transport | What the sensor sees | Fingerprint material | Detection query |
|-----------|---------------------|---------------------|-----------------|
| HTTP(S) | `POST /api/v1/beacon`, stable header order, AEAD body | `http-headers.md`, `ja3-ja4.md` | `detection-queries.md` §1 |
| WebSocket | `Upgrade: websocket` handshake, then framed traffic | `ja3-ja4.md`, `http-headers.md` | `detection-queries.md` §2 |
| DNS tunnel | Long base32 labels, TXT answers, resolver-side | `timing.md` (query cadence) | `detection-queries.md` §3 |
| Raw TCP / layer-3 tunnel | Persistent flow, constant frame sizes | `timing.md` (inter-arrival) | `detection-queries.md` §4 |

## HTTP(S) beacon check-in

The beacon opens a TLS connection and sends:

```
POST <http_path> HTTP/1.1
Host: <http_host_header>
<User-Agent>: <operator-chosen>
Content-Length: <padded>
<other operator-chosen headers>
<AEAD-sealed frame>
```

`http_path` defaults to `/api/v1/beacon`.  `http_pad` pads the body to a
multiple of a configured size, so message length leaks less — but the **cadence**
of the POSTs is unchanged.

## WebSocket beacon

After the TLS handshake the beacon sends an HTTP `Upgrade: websocket`
request.  The handshake headers are the same stable set as the HTTP beacon;
after the upgrade, frames carry AEAD-sealed payloads.  A sensor that correlates
the handshake with the framed flow sees a single TLS session that never speaks
ordinary HTTP after the upgrade.

## DNS tunnel beacon

Queries carry base32-encoded labels prefixed with a numeric sequence.  Answers
are TXT records.  A resolver log shows a single client asking many long-label
queries to one domain, at regular intervals — that cadence is the detectable
part (see `timing.md`).

## Raw TCP / layer-3 tunnel

The tunnel opens a persistent flow to the server.  Frame sizes are determined
by the AEAD seal plus a small prelude, so the flow has a recognisable size
distribution and inter-arrival pattern.
