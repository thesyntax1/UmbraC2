# Scenario 2 — Lateral movement: credentials → session on another host

Objective: read credentials from one lab host, then open a session to a second
lab host.  This is the `umbra_credential_then_lateral` correlation chain.

## Prerequisites

* Two lab hosts (Windows), both enrolled with beacons.
* The defense pack deployed: `umbra_credential_access.yml`,
  `umbra_lateral_session.yml`, `umbra_credential_then_lateral.yml`.

## Steps

| # | Action | UmbraC2 task | Expects rule | Telemetry |
|---|--------|--------------|--------------|-----------|
| 1 | Read LSASS memory from host A | `inject.creds` (LSASS read) | `umbra_credential_access.yml` | Sysmon 10 ProcessAccess |
| 2 | Enumerate the vault from host A | `inject.creds` (vault enumeration) | `umbra_credential_access.yml` | EDR API hook |
| 3 | Open a session to host B | `inject.lateral` (remote session) | `umbra_lateral_session.yml` | Sysmon 1 / network log |
| 4 | Correlation fires | creds → session within 1 h | `umbra_credential_then_lateral.yml` | SIEM correlation |

## Validation

After step 3, query your SIEM for:

* `umbra_credential_access.yml` — fired on step 1 or 2?
* `umbra_lateral_session.yml` — fired on step 3?
* `umbra_credential_then_lateral.yml` — fired within 1 h?

## Cleanup

Delete any dumped credential files from host A, close the session to host B,
and revoke both beacons.
