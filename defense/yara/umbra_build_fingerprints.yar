/*
    UmbraC2 — the compiled artefacts.

    The rules here are about *build fingerprints*, not about behaviour: they
    survive a rebuild, a different operator, and a renamed executable.  Three
    families, one per implant language in the tree:

      * Rust  (implant/rust, package "umbra-beacon", bin "umbra-beacon")
      * Go    (implant/go, module github.com/thesyntax1/UmbraC2/implant/go,
               binary "umbra-beacon")
      * Kotlin/Java (implant/android, applicationId io.umbra.beacon)

    Behaviour on the host — files it writes, registry keys it sets, services
    it registers — is in umbra_implant.yar and umbra_android.yar.  Neither
    of those rules fires on a binary alone; these do.

    A build that has been deliberately stripped of every string in
    umbra_protocol.yar still leaves the package metadata below unless it was
    also patched by hand.  When that is the case, the defender is left with
    behaviour (umbrella_behavior.*, in this directory) and with the
    telemetry in defense/telemetry/telemetry-map.md.
    Author: the UmbraC2 project, for the defence of hosts this framework
    might be used against.  See defense/README.md.
*/

import "elf"
import "pe"


rule UmbraC2_ELF_Rust_Beacon
{
    // The symbol table only exists when the binary was not stripped with
    // `strip`; that is why this rule is one of a family, not the only one.
    meta:
        description = "ELF build fingerprint of the Rust beacon: the crate name inside a retained symbol table and the Rust runtime markers"
        author = "UmbraC2 defence pack"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "implant/rust/Cargo.toml ([package] name = \"umbra-beacon\", [lib] name = \"umbra_beacon\")"
        mitre_attack = "T1105"
        date = "2026-10-26"

    strings:
        $sym = "umbra_beacon" ascii
        $crate = "umbra-beacon" ascii

    condition:
        uint32(0) == 0x464C457F          // \x7fELF
        and filesize < 64MB
        and (elf.type == elf.ET_EXEC or elf.type == elf.ET_DYN)
        and 2 of them
}

rule UmbraC2_ELF_Crate_Metadata
{
    meta:
        description = "ELF image that carries the beacon crate metadata in .comment/.note or in a retained symbol table (the Rust and Go builds both name the crate/module)"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/Cargo.toml, implant/go/go.mod"
        date = "2026-10-26"

    strings:
        $crate = "umbra-beacon" ascii wide
        $crate2 = "umbra_beacon" ascii wide
        $gomod = "github.com/thesyntax1/UmbraC2" ascii wide

    condition:
        uint32(0) == 0x464C457F
        and 2 of them
}

rule UmbraC2_Go_Build_Module
{
    meta:
        description = "Go binary built from the UmbraC2 module: the module path survives in the build info even with -trimpath and -ldflags=-s -w"
        author = "UmbraC2 defence pack"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "implant/go/go.mod (module github.com/thesyntax1/UmbraC2/implant/go); server Makefile builds with -trimpath -ldflags \"-s -w\""
        mitre_attack = "T1105"
        date = "2026-10-26"

    strings:
        $mod = "github.com/thesyntax1/UmbraC2" ascii
        $buildinfo = "Go buildinf:" ascii
        $bin = "umbra-beacon" ascii
        $gomod2 = "implant/go" ascii

    condition:
        // The module path is decisive on its own: it is the URL of this
        // repository, and a vendored copy keeps it too (which is correct:
        // a beacon built from a fork still beacons).  The other two strings
        // sharpen the report; they do not gate it.
        $mod and 1 of ($bin, $buildinfo, $gomod2)
}

rule UmbraC2_PE_Beacon_Build
{
    meta:
        description = "PE image of the beacon: the crate name, the staged executable name, or the Go module path inside a Windows executable"
        author = "UmbraC2 defence pack"
        confidence = "medium-high"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/src/persist.rs (staged name \"<host>-svc.exe\"), implant/rust/Cargo.toml"
        date = "2026-10-26"

    strings:
        $crate = "umbra-beacon" ascii wide
        $crate2 = "umbra_beacon" ascii wide
        $gomod = "github.com/thesyntax1/UmbraC2" ascii
        // The staged copy is named "<hostname>-svc.exe" by default
        // (persist.rs default_name()); the suffix is distinctive enough
        // to combine with a PE header.
        $staged = "-svc.exe" ascii wide
        $desc = "UmbraC2 beacon" ascii wide
        $desc2 = "UmbraC2 implant" ascii wide

    condition:
        uint16(0) == 0x5A4D
        and pe.number_of_sections > 0
        and (
            1 of ($crate, $crate2, $gomod, $desc, $desc2)
            or $staged
        )
}

rule UmbraC2_Android_Application_Id
{
    meta:
        description = "Android package of the Kotlin implant: applicationId io.umbra.beacon, its component names and its notification strings"
        author = "UmbraC2 defence pack"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "implant/android/app/build.gradle (applicationId \"io.umbra.beacon\"), AndroidManifest.xml, res/values/strings.xml"
        mitre_attack = "T1474, T1575"
        date = "2026-10-26"

    strings:
        $pkg = "io.umbra.beacon" ascii wide
        $svc = "io.umbra.beacon.BeaconService" ascii wide
        $job = "io.umbra.beacon.UmbraJobService" ascii wide
        $a11y = "io.umbra.beacon.UmbraAccessibilityService" ascii wide
        $stop = "io.umbra.beacon.STOP" ascii wide
        $proj = "io.umbra.beacon.PROJECTION_STOP" ascii wide
        $uninst = "io.umbra.beacon.UNINSTALL_STATUS" ascii wide
        $appname = "Umbra Beacon" ascii wide
        $chan = "UmbraC2 beacon" ascii wide

    condition:
        // DEX string tables keep every one of these in the clear: an APK
        // that was repacked to rename the package still has the component
        // names inside.
        2 of ($svc, $job, $a11y, $stop, $proj, $uninst)
        or
        ($pkg and 1 of ($appname, $chan, $svc, $job, $a11y))
        or
        // The package id alone.  A package that never went through Play
        // keeps the id it was built with, and this one is derived from the
        // product rather than from a hardware vendor: it has no innocent
        // second meaning.
        $pkg
}

rule UmbraC2_Android_Accessibility_Config
{
    meta:
        description = "Android accessibility service described as a beacon and configured to read the screen (the shape of the implant's accessibility service, independent of its package name)"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/android/app/src/main/res/xml/accessibility_service_config.xml, res/values/strings.xml"
        date = "2026-10-26"

    strings:
        $desc = "Keeps the UmbraC2 beacon session alive" ascii wide
        $screen = "read the screen of the phone" ascii wide
        $consent = "UmbraC2 test implant" ascii wide

    condition:
        2 of them
}
