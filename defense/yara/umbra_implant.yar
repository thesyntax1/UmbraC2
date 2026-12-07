/*
    UmbraC2 — the beacons as they land on disk.

    The protocol rule above catches a binary that still carries its HKDF
    labels.  This rule catches the second generation: a build where the
    developer stripped the transport strings, but the beacon still has to
    look like an ordinary program, and the framework still writes the
    paths that make it look ordinary.

    Two families of strings:

      * the persistence artefacts the Rust beacon writes (persist.rs).  Every
        one of these appears in the *implant*, not in the server, so they are
        the strongest single indicator of a host that carries a staged copy.
      * the build environment of the stagers (server/internal/stager):
        UMBRA_SERVER, UMBRA_PSK, ... are baked into the PowerShell and Bash
        one-liners before they ever reach the target.

    Source of every string, as of this tree:
      implant/rust/src/persist.rs   STATE_DIR ".umbra", STATE_FILE "persist.state",
                                    staged path .../Programs/<name>/<name>.exe,
                                    systemd unit "[Unit]\nDescription=Background service",
                                    launchd label "io.umbra.", cron line "@reboot "
      implant/rust/src/forensics.rs "$HOME/.umbra/journal.state", "$HOME/.umbra/umbra.log"
      implant/rust/src/lib.rs, main.rs  "UmbraC2 beacon"/"UmbraC2 implant"
      server/internal/stager/stager.go  UMBRA_SERVER=, UMBRA_PSK=, UMBRA_TRANSPORT=

    Known limit (written down on purpose): a single one of these strings is
    weak.  A defender should read every hit together with the telemetry map
    in defense/telemetry/telemetry-map.md, and a hit on an ordinary dotfile
    such as ".umbra" is a reason to look, not a verdict.
*/

rule UmbraC2_Persistence_Artefacts
{
    meta:
        description = "UmbraC2 beacon persistence artefacts: the .umbra state directory, the staged copy under the platform's ordinary directories, and the launchd label prefix"
        author = "UmbraC2 defence pack"
        reference = "docs/PERSIST-STATE.md"
        confidence = "medium-high"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/src/persist.rs, implant/rust/src/forensics.rs"
        mitre_attack = "T1547.001, T1053.003, T1543.002, T1543.001"
        date = "2026-10-26"

    strings:
        // the state of the implant, on every platform
        $s1 = "persist.state" ascii wide
        $s2 = "journal.state" ascii wide
        $s3 = "/.umbra/" ascii
        $s5 = ".umbra\\journal.state" ascii wide
        $s6 = ".umbra/umbra.log" ascii

        // the staged copy and the entries that point at it
        $p1 = "Programs\\\\" ascii wide     // ...\AppData\Local\Programs\<name>\<name>.exe
        $p2 = "Description=Background service" ascii wide
        $p3 = "io.umbra." ascii wide
        $p4 = "crontab -" ascii               // the crontab rewrite the beacon runs
        $p5 = ".local/bin/" ascii wide        // the Linux staged copy
        $p6 = ".config/systemd/user/" ascii wide

    condition:
        // A state-file name pair is decisive: nothing else writes both of
        // these names into one directory.
        (2 of ($s1, $s2, $s5, $s6))
        or
        // A single state name *and* one artefact of the persistence entry.
        (1 of ($s1, $s2, $s5, $s6) and 1 of ($p2, $p3, $p4, $p5, $p6))
        or
        // The staged path pattern and the directory it lives in.
        ($s3 and 1 of ($p1, $p4))
}

rule UmbraC2_Stager_Environment
{
    meta:
        description = "UmbraC2 stager build environment: the variables the PowerShell and Bash stagers set before the beacon is started"
        author = "UmbraC2 defence pack"
        reference = "docs/EXTENSIONS.md#stagers"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "server/internal/stager/stager.go (powershellCommon, the $env:{$name}= writes; Start-Process; the offline sh branch)"
        mitre_attack = "T1059.001, T1059.004"
        date = "2026-10-26"

    strings:
        // The two shells the generator writes, and the way each one starts
        // a hidden process.  These are what separate a stager -- a script
        // that runs -- from a README that shows how to build the beacon.
        $ps1 = "$env:UMBRA_" ascii wide
        $ps2 = "Start-Process -FilePath" ascii wide nocase
        $ps3 = "Invoke-WebRequest" ascii wide nocase
        $ps4 = "-WindowStyle Hidden" ascii wide nocase
        $sh1 = "#!/bin/sh" ascii
        $sh2 = "export UMBRA_" ascii
        $sh3 = "nohup " ascii
        $sh4 = "chmod +x" ascii
    condition:
        // The PowerShell stager: $env: assignments and a process it starts.
        ($ps1 and 1 of ($ps2, $ps3, $ps4))
        or
        // The Bash stager.
        ($sh2 and 1 of ($sh1, $sh3, $sh4))
}

rule UmbraC2_Stager_Launcher
{
    meta:
        description = "A hand-written launcher of the beacon: the binary name or the product banner, together with the shell it is started from"
        author = "UmbraC2 defence pack"
        confidence = "medium-high"
        severity = "high"
        family = "c2-framework"
        source = "the environment the beacon reads at start-up (implant/rust/src/config.rs), the banner (implant/rust/src/main.rs)"
        mitre_attack = "T1059.001, T1059.004"
        date = "2026-10-26"

    strings:
        $e1 = "UMBRA_SERVER=" ascii wide
        $e2 = "UMBRA_PSK=" ascii wide
        $e3 = "UMBRA_AGENT_ID=" ascii wide
        $e5 = "umbra-beacon" ascii wide
        $banner1 = "UmbraC2 implant" ascii wide
        $banner2 = "UmbraC2 beacon" ascii wide
        $launch1 = "powershell" ascii wide nocase
        $launch2 = "Start-Process" ascii wide nocase
        $launch3 = "nohup " ascii
        $launch4 = "systemctl --user start" ascii

    condition:
        // A variable assignment (not the bare name) and a way to start a
        // process: this is a launcher, and the README that only documents
        // the variables does not trip it.
        1 of ($e1, $e2, $e3)
        and 1 of ($launch1, $launch2, $launch3, $launch4)
        and 1 of ($e5, $banner1, $banner2)
}
