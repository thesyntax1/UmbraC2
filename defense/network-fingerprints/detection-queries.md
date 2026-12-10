# Detection queries — Zeek, Suricata, NDR

Ready-to-run expressions for the four UmbraC2 transports.  Replace the paths
and headers with your deployment's actual values if they differ from the
defaults.

## §1 — HTTP(S) beacon check-in (Zeek)

```
http.request.method == "POST" &&
http.request.uri contains "/api/v1/beacon" &&
http.header.content_type == "application/octet-stream"
```

## §2 — WebSocket upgrade handshake (Zeek)

```
http.request.method == "GET" &&
http.header.upgrade == "websocket" &&
http.header.connection contains "Upgrade"
```

## §3 — DNS tunnel (resolver log)

Query labels longer than 40 characters of base32 alphabet, from one client to
one domain, at regular intervals:

```
dns.query.name length > 60 &&
count(dns.query) by (client_ip, domain) > 20 in 5m &&
stddev(dns.query_interval) < mean(dns.query_interval) * 0.6
```

## §4 — Raw TCP / layer-3 tunnel (NetFlow / NDR)

Persistent flow, constant direction, small inter-arrival variance:

```
flow.duration > 5m &&
flow.packets_both_directions > 100 &&
stddev(flow.inter_arrival) < mean(flow.inter_arrival) * 0.5
```

## Suricata — HTTP beacon (copy-paste)

```
alert http any any -> any any (
  msg:"UMBRA C2 HTTP beacon check-in";
  http.request.method; content:"POST";
  http.request.uri; content:"/api/v1/beacon";
  http.header; content:"Content-Type|3a| application/octet-stream";
  classtype:trojan-activity;
  sid:1000100; rev:1;
)
```

## Suricata — DNS tunnel (copy-paste)

```
alert dns any any -> any any (
  msg:"UMBRA DNS tunnel: long base32 labels";
  dns.query; content:"|00|"; distance:0;  # placeholder: inspect label entropy
  classtype:trojan-activity;
  sid:1000101; rev:1;
)
```

> Note: the DNS rule above is illustrative.  Real detection uses label length
> and entropy, which Suricata expresses through Lua or via the `dns` logger
> post-processed in your SIEM.
