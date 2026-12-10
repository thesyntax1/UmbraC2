# HTTP header fingerprints

UmbraC2's HTTP(S) beacon sends a stable header block on every check-in.  The
header names, their order, and most of their values are constant for a given
deployment (the operator chooses `http_host_header` and `User-Agent`, but does
not randomise them per check-in).

## Header block (typical)

```
POST /api/v1/beacon HTTP/1.1
Host: <http_host_header>
User-Agent: <operator-chosen>
Content-Type: application/octet-stream
Content-Length: <padded>
```

`Content-Length` varies with `http_pad`, but the padding makes it take only a
few discrete values — a histogram of content lengths is itself a fingerprint.

## Detection strings

| String | Where it appears |
|--------|-----------------|
| `POST /api/v1/beacon` | request line (path is operator-chosen; default shown) |
| `Content-Type: application/octet-stream` | every check-in |
| `User-Agent:` | every check-in, value operator-chosen |
| `Host:` | every check-in, value operator-chosen |

## Suricata example

```
alert http any any -> any any (msg:"UMBRA HTTP beacon check-in pattern";
  http.request.method; content:"POST"; http.request.uri; content:"/api/v1/beacon";
  http.header; content:"Content-Type|3a| application/octet-stream";
  classtype:trojan-activity; sid:1000001; rev:1;)
```

Replace `/api/v1/beacon` with the deployment's actual path if it differs.

## What changes between builds

Only the operator-chosen values: `http_path`, `http_host_header`, `User-Agent`.
Everything else — header names, order, the AEAD prelude shape — is fixed by
the code.
