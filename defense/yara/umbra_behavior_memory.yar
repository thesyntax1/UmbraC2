/*
    UmbraC2 — behaviour on the host, written as memory rules.

    Everything above this file matches strings inside a file.  A beacon that
    was rebuilt with every string rotated away still has to *act*, and the
    acts leave traces in the memory of a monitored system:

      * a process that reads the memory of the credential process
        (implant/rust/src/post.rs `lsass_credentials`: OpenProcess with
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ over the memory of the
        PID named "lsass.exe"),
      * a process that enumerates the Windows credential vault
        (implant/rust/src/post.rs `CredEnumerateW`),
      * a thread created in another process
        (implant/rust/src/migrate.rs, post.rs `CreateRemoteThread` plus
        `WriteProcessMemory`),
      * the Android logs of the implant (the `umbra` tag and the component
        names, which the platform writes to logcat and to the dropbox).

    How to use these rules: they are meant for memory *captures* -- a
    minidump, a crash report, the output of `logcat -d`, or the string
    extract of a process image collected by an EDR.  Running them over a
    live process needs a YARA build with the process module and the right
    privileges; running them over a collected buffer needs nothing special.

    Confidence is deliberately not "high": every string below has at least
    one legitimate producer (a backup agent reads process memory too).  A
    hit is a reason to pull the telemetry named in
    defense/telemetry/telemetry-map.md, not a verdict.
*/

rule UmbraC2_Behaviour_Credential_Access
{
    meta:
        description = "Memory of a process that touched the Windows credential store: lsass read primitives and the vault enumeration API"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "critical"
        family = "c2-framework"
        source = "implant/rust/src/post.rs (lsass_credentials, CredEnumerateW), implant/rust/src/creds.rs"
        mitre_attack = "T1003.001, T1555.004"
        mitre_detection = "Sysmon 10 (ProcessAccess, TargetImage lsass.exe); Windows Defender for Identity; EDR credential-theft rule"
        date = "2026-10-26"

    strings:
        $lsass = "lsass.exe" ascii wide nocase
        $open = "OpenProcess" ascii wide
        $vmread = "PROCESS_VM_READ" ascii wide
        $query = "PROCESS_QUERY_INFORMATION" ascii wide
        $vault = "CredEnumerateW" ascii wide
        $dpapi = "CryptUnprotectData" ascii wide

    condition:
        // A process image that names the credential process and the two
        // rights the implant asks for, or one that imports the vault.
        ($lsass and 1 of ($open, $vmread, $query))
        or 1 of ($vault, $dpapi)
}

rule UmbraC2_Behaviour_Remote_Thread
{
    meta:
        description = "Memory of a process that injected into another process: the remote-thread trio of the migration and reflect paths"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/src/migrate.rs, implant/rust/src/post.rs (CreateRemoteThread, VirtualAllocEx, WriteProcessMemory)"
        mitre_attack = "T1055.002, T1055.004, T1055.012"
        mitre_detection = "Sysmon 8 (CreateRemoteThread); EDR cross-process write; ETW Microsoft-Windows-Kernel-Process"
        date = "2026-10-26"

    strings:
        $alloc = "VirtualAllocEx" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $thread = "CreateRemoteThread" ascii wide
        $heap = "NtCreateThreadEx" ascii wide
        $unmap = "NtUnmapViewOfSection" ascii wide

    condition:
        // The trio alone also names the technique in the documentation of
        // the framework, so the rule wants the section-remap context the
        // migration actually uses: the unmap that turns the trio into a
        // migration rather than a mention in a document.
        ($alloc and $write and $thread and $unmap)
        or ($unmap and $write)
        or ($heap and $write)
}

rule UmbraC2_Behaviour_Android_Logcat
{
    meta:
        description = "logcat or dropbox output of the Android implant: the log tag and the service lifecycle messages it writes"
        author = "UmbraC2 defence pack"
        confidence = "medium-high"
        severity = "high"
        family = "c2-framework"
        source = "implant/android/.../Beacon.kt (android.util.Log.i(\"umbra\", msg)); AndroidManifest.xml components"
        mitre_attack = "T1417"
        mitre_detection = "adb logcat -d | grep umbra; Android Enterprise device logs; Play Protect on-device logging"
        date = "2026-10-26"

    strings:
        $tag = "umbra" ascii
        $svc = "io.umbra.beacon" ascii
        $job = "UmbraJobService" ascii
        $a11y = "UmbraAccessibilityService" ascii
        $proj = "ProjectionService" ascii
        $native = "native library not loaded" ascii
        $load = "System.loadLibrary" ascii
        $libname = "loadLibrary(\"umbra\")" ascii

    condition:
        // Two of the implant's own log lines, or the package plus one.
        2 of ($native, $load, $libname, $svc, $job, $a11y, $proj)
        or ($tag and 1 of ($native, $load, $libname))
        or ($tag and $libname)
}

rule UmbraC2_Behaviour_Persistence_Writers
{
    meta:
        description = "Memory of a process that writes the persistence entries of the framework: the state file, the systemd unit body and the launchd label"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/rust/src/persist.rs (write_unit, write_plist, registry_set, crontab -)"
        mitre_attack = "T1547.001, T1543.002, T1053.003"
        mitre_detection = "Sysmon 11/13 (file create, registry set); auditd -w /etc/systemd; EDR registry rule"
        date = "2026-10-26"

    strings:
        $state = "persist.state" ascii wide
        $unit = "Description=Background service" ascii wide
        $plist = "io.umbra." ascii wide
        $cron = "crontab -" ascii
        $run = "CurrentVersion\\Run" ascii wide

    condition:
        ($state and 1 of ($unit, $plist, $cron))
        or ($unit and $plist)
        or ($run and $cron)
}

rule UmbraC2_Behaviour_Screen_Capture
{
    meta:
        description = "Memory of the Android implant while it holds a screen capture: the media projection and overlay paths of the phone"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/android/.../Projection.kt (ACTION_STOP), Overlay.kt (SYSTEM_ALERT_WINDOW), Media.kt"
        mitre_attack = "T1513, T1417.002"
        mitre_detection = "Android 14+ screen capture indicator; MediaProjection audit (logcat MediaProjectionManager); AccessibilityManager enabled-services list"
        date = "2026-10-26"

    strings:
        $proj = "mediaProjection" ascii
        $proj2 = "createScreenCaptureIntent" ascii
        $overlay = "SYSTEM_ALERT_WINDOW" ascii
        $a11y = "AccessibilityService" ascii
        $rec = "MediaRecorder" ascii wide
        $audio = "AudioRecord" ascii wide

    condition:
        ($proj2 and 1 of ($proj, $overlay, $a11y))
        or 2 of ($proj2, $overlay, $a11y, $rec, $audio)
}
