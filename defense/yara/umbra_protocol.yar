/*
    UmbraC2 — kernel of the wire protocol, shared by every component.

    Why these strings, and not a hash of the beacon:
    -------------------------------------------------
    A hash of a beacon binary dies with the next build.  The frame magic
    and the HKDF label strings survive every rebuild, every transport, every
    platform and every implant language in the tree (Rust, Go, Kotlin), and
    they are identical in the server and the operator console -- so a single
    rule covers the malware *and* the infrastructure that speaks to it.

    The source of every string below, as of this tree:

      $a  implant/rust/src/wire.rs        MAGIC = [0x55, 0x43]   ("UC")
      $b  implant/rust/src/crypto.rs      b"umbra/v1/bootstrap"
      $c  implant/rust/src/crypto.rs      b"umbra/v1/session"
      $d  implant/rust/src/crypto.rs      b"umbra/v1/rekey"
      $e  implant/rust/src/crypto.rs      b"umbra/w1/attest"
      $f  implant/rust/src/tunnel.rs      b"umbra/v1/p2p/hello", b"umbra/v1/p2p/ack"
      $g  implant/rust/src/vpn.rs         b"umbra/v1/vpn/init", b"umbra/v1/vpn/resp",
                                          b"umbra/v1/vpn/dh"
      $h  implant/rust/src/mail.rs        b"umbra/v1/mail/secret"

    See defense/iocs/iocs.json for the same indicators with their
    provenance, and defense/telemetry/telemetry-map.md for where each one
    is visible on a monitored host.

    Author: the UmbraC2 project, for the defence of hosts this framework
    might be used against.  See defense/README.md.
*/

rule UmbraC2_Protocol_Constants
{
    meta:
        description = "UmbraC2 wire protocol: 12-byte prelude magic and the HKDF label strings that every implant, the server and the operator console share"
        author = "UmbraC2 defence pack"
        reference = "defense/telemetry/telemetry-map.md"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "implant/rust/src/wire.rs, implant/rust/src/crypto.rs"
        mitre_attack = "T1071.001"
        date = "2026-10-26"

    strings:
        $a = { 55 43 ?? 01 }          // MAGIC "UC" + VERSION 1

        $b = "umbra/v1/bootstrap" ascii fullword
        $c = "umbra/v1/session" ascii fullword
        $d = "umbra/v1/rekey" ascii fullword
        $e = "umbra/w1/attest" ascii fullword
        $f1 = "umbra/v1/p2p/hello" ascii fullword
        $f2 = "umbra/v1/p2p/ack" ascii fullword
        $g1 = "umbra/v1/vpn/init" ascii fullword
        $g2 = "umbra/v1/vpn/resp" ascii fullword
        $g3 = "umbra/v1/vpn/dh" ascii fullword
        $h = "umbra/v1/mail/secret" ascii fullword

        // The default route of the HTTP and WebSocket transports.  It is
        // configurable per engagement, so it is a weak indicator alone; it
        // is here because a build that kept the default is the common case
        // and the string is what a memory capture of the implant holds.
        $path = "/api/v1/beacon" ascii wide

    condition:
        // The labels alone are decisive: no other product in the wild
        // writes "umbra/v1/" as an HKDF info string.
        2 of ($b, $c, $d, $e, $f1, $f2, $g1, $g2, $g3, $h)
        or
        // A lone label plus the frame magic covers a stripped binary that
        // was built with fewer transports compiled in.
        ($a and 1 of ($b, $c, $d, $e, $f1, $f2, $g1, $g2, $g3, $h))
        or
        // "umbra/v1/" and the default route: a beacon that was reconfigured
        // to another path but still carries one label.
        1 of ($b, $c, $d, $e, $f1, $f2, $g1, $g2, $g3, $h) and $path
        or
        // The frame constant on its own.  It is a compile-time constant of
        // the wire module on every platform, so it is in every build; the
        // 12-byte header is narrow enough that it wants the labels above
        // for a high-confidence verdict, and this branch exists so that a
        // host which only ever saw traffic (not a binary) still has a rule.
        $a
}

rule UmbraC2_Peer_And_Tunnel_Strings
{
    meta:
        description = "UmbraC2 peer-link and layer-3 tunnel handshake strings: a pivot chain or a VPN mesh was built from this framework"
        author = "UmbraC2 defence pack"
        reference = "docs/PIVOTING.md"
        confidence = "high"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/src/tunnel.rs, implant/rust/src/vpn.rs"
        mitre_attack = "T1090.003, T1572"
        date = "2026-10-26"

    strings:
        $p1 = "umbra/v1/p2p/hello" ascii wide fullword
        $p2 = "umbra/v1/p2p/ack" ascii wide fullword
        $v1 = "umbra/v1/vpn/init" ascii wide fullword
        $v2 = "umbra/v1/vpn/dh" ascii wide fullword
        $iface = "umbra0" ascii wide fullword   // the tunnel interface name

    condition:
        // any two of the above; "umbra0" alone is one of them, and it is
        // the name that shows up in `ip link`, not only inside the binary
        2 of them
}
