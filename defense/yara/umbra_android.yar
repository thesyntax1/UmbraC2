/*
    UmbraC2 — the Android implant on the device.

    The Kotlin implant is the component that differs most from a "normal"
    sampling beacon, and the one whose traces on a phone are the least like
    anything else: a foreground service that announces itself in the
    notification shade, an accessibility service that asks to read the
    screen, a device administrator, and a state directory inside the app's
    private files.

    This rule is written for the artefacts a phone actually holds:

      * an APK on disk (the APK itself, or the base.apk Android keeps under
        /data/app/),
      * a DEX file extracted from that APK,
      * the XML of the manifest, when the phone was examined with an
        offline image rather than an on-device agent.

    Source of every string, as of this tree:
      implant/android/app/build.gradle                 applicationId io.umbra.beacon
      AndroidManifest.xml                             the four components below
      res/values/strings.xml                          "Umbra Beacon", "UmbraC2 beacon",
                                                      the accessibility description,
                                                      the consent notice
      MainActivity.kt / Beacon.kt                     android.util.Log tag "umbra"

    The strings below survive a repack that only renames the package: the
    component names are written by the code itself, and the notification
    channel is what the user sees.  A repack that renames all of them is
    caught by behaviour instead (telemetry map, section 4).
*/

rule UmbraC2_Android_Manifest_Components
{
    meta:
        description = "UmbraC2 Android implant: the manifest or DEX of the application, identified by its components and its notification strings"
        author = "UmbraC2 defence pack"
        reference = "defense/telemetry/telemetry-map.md"
        confidence = "high"
        severity = "critical"
        family = "c2-framework"
        source = "implant/android/app/src/main/AndroidManifest.xml, app/build.gradle"
        mitre_attack = "T1474, T1626, T1417"
        date = "2026-10-26"

    strings:
        $pkg = "io.umbra.beacon" ascii wide
        $svc = "BeaconService" ascii wide
        $job = "UmbraJobService" ascii wide
        $a11y = "UmbraAccessibilityService" ascii wide
        $admin = "UmbraAdminReceiver" ascii wide
        $proj_svc = "ProjectionService" ascii wide
        $stop = "io.umbra.beacon.STOP" ascii wide
        $uninst = "io.umbra.beacon.UNINSTALL_STATUS" ascii wide
        $projstop = "io.umbra.beacon.PROJECTION_STOP" ascii wide
        $appname = "Umbra Beacon" ascii wide
        $chan = "UmbraC2 beacon" ascii wide

    condition:
        // Two component names *and* the package id, or four component
        // names without it.  The threshold is set where it is because the
        // repository's own documentation quotes two or three of these
        // names in prose; a real manifest or DEX carries the package id
        // and the components together.
        ($pkg and 2 of ($svc, $job, $a11y, $admin, $proj_svc))
        or
        4 of ($svc, $job, $a11y, $admin, $proj_svc)
        or
        ($pkg and 1 of ($stop, $uninst, $projstop, $appname, $chan))
}

rule UmbraC2_Android_Permission_Set
{
    meta:
        description = "The dangerous permission combination of the Android implant: SMS, call log, contacts, location, microphone, camera, overlay and accessibility/device-admin in one package"
        author = "UmbraC2 defence pack"
        confidence = "medium"
        severity = "high"
        family = "c2-framework"
        source = "implant/android/app/src/main/AndroidManifest.xml"
        mitre_attack = "T1417, T1429, T1430, T1512"
        date = "2026-10-26"

    strings:
        $sms = "android.permission.READ_SMS" ascii wide
        $mms = "android.permission.RECEIVE_MMS" ascii wide
        $call = "android.permission.READ_CALL_LOG" ascii wide
        $contacts = "android.permission.READ_CONTACTS" ascii wide
        $loc = "android.permission.ACCESS_FINE_LOCATION" ascii wide
        $mic = "android.permission.RECORD_AUDIO" ascii wide
        $cam = "android.permission.CAMERA" ascii wide
        $overlay = "android.permission.SYSTEM_ALERT_WINDOW" ascii wide
        $a11y = "android.permission.BIND_ACCESSIBILITY_SERVICE" ascii wide
        $admin = "android.permission.BIND_DEVICE_ADMIN" ascii wide
        $proj = "android.permission.FOREGROUND_SERVICE_MEDIA_PROJECTION" ascii wide

    condition:
        // A manifest (or DEX string table) that asks for the whole set at
        // once.  Each permission alone has a legitimate consumer; this
        // combination has very few.
        7 of them
        and 1 of ($a11y, $admin)
}

rule UmbraC2_Android_Implant_Strings
{
    meta:
        description = "User-visible text of the Android implant: the consent notice, the accessibility description and the notification channel description"
        author = "UmbraC2 defence pack"
        confidence = "high"
        severity = "high"
        family = "c2-framework"
        source = "implant/android/app/src/main/res/values/strings.xml"
        date = "2026-10-26"

    strings:
        // Two copies of the same sentence on purpose: the channel name and
        // the accessibility description are written into two different
        // resources, and a repack that edits one often forgets the other.
        $consent = "UmbraC2 test implant" ascii wide
        $a11y = "Keeps the UmbraC2 beacon session alive and lets it read the screen of the phone" ascii wide
        $chan = "Keeps the UmbraC2 beacon session alive" ascii wide
        $desc = "lets it read the screen of the phone" ascii wide
        $team = "connects to a team server you configured at build time" ascii wide

    condition:
        2 of them or $consent
}
