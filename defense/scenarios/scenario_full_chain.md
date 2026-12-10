# Scenario 3 — Full attack chain: foothold → creds → lateral → exfil

Objective: run a complete red-team engagement in the lab and validate every
defense rule in the pack end-to-end.  Combines scenarios 1 and 2, then adds
data staging and exfiltration.

## Prerequisites

* Three lab hosts: A (initial foothold), B (lateral target), C (exfil drop).
* UmbraC2 team server reachable from all three.
* Full defense pack deployed (Sigma + YARA + IOCs + telemetry map).

## Steps

| # | Phase | Action | UmbraC2 task | Expects rule |
|---|-------|--------|--------------|--------------|
| 1 | Foothold | Drop staged copy on host A | `deploy.staged_copy` | `umbra_staged_copy.yml` |
| 2 | Foothold | Set Run key on host A | `deploy.persistence` | `umbra_persistence_run_key.yml` |
| 3 | Foothold | Host A beacon checks in | beacon interval | `umbra_beacon_http_checkin.yml` |
| 4 | Foothold | Correlation: staged → Run key → check-in | — | `umbra_foothold_chain.yml` |
| 5 | Credentials | Read LSASS on host A | `inject.creds` | `umbra_credential_access.yml` |
| 6 | Credentials | Vault enumeration on host A | `inject.creds` | `umbra_credential_access.yml` |
| 7 | Lateral | Session from A to host B | `inject.lateral` | `umbra_lateral_session.yml` |
| 8 | Lateral | Correlation: creds → session | — | `umbra_credential_then_lateral.yml` |
| 9 | Exfil | Stage data on host B | `files.stage` | `umbra_staged_copy.yml` (file write) |
| 10 | Exfil | Exfiltrate to host C / server | `files.exfil` | `umbra_beacon_http_checkin.yml` (large POST) |

## Validation

After step 10, query your SIEM for every rule in the "Expects rule" column.
Record:

* Which rules fired, and at what time.
* Which rules did **not** fire (gaps).
* Whether the correlation windows (1 h) were sufficient.

Report gaps to `docs/KNOWN-LIMITATIONS.md` and tune the corresponding rule in
`defense/sigma/` or `defense/yara/`.

## Cleanup

Remove all staged files, delete persistence entries, close all sessions, and
revoke all agent IDs on the server.
