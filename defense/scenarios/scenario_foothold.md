# Scenario 1 — Foothold: staged copy → persistence → check-in

Objective: get a beacon onto a lab host, make it persistent, and confirm it
calls home.  This is the `umbra_foothold_chain` correlation chain.

## Prerequisites

* UmbraC2 team server running, reachable from the lab host.
* A lab host (Windows) where you can drop an executable and set a Run key.
* The defense pack deployed: `umbra_staged_copy.yml`, `umbra_persistence_run_key.yml`,
  `umbra_beacon_http_checkin.yml`, `umbra_foothold_chain.yml`.

## Steps

| # | Action | UmbraC2 task | Expects rule | Telemetry |
|---|--------|--------------|--------------|-----------|
| 1 | Drop staged copy into `%LOCALAPPDATA%\Programs\<name>\<name>.exe` | `deploy.staged_copy` (operator places the file) | `umbra_staged_copy.yml` | Sysmon 11 FileCreate |
| 2 | Set Run key pointing at the staged copy | `deploy.persistence` (Run key value = staged path) | `umbra_persistence_run_key.yml` | Sysmon 13 RegistryEvent |
| 3 | Start the beacon (run the staged copy) | operator runs `<name>.exe` | `umbra_staged_copy.yml` (process start) | Security 4688 / Sysmon 1 |
| 4 | Beacon checks in to the server | beacon's first interval | `umbra_beacon_http_checkin.yml` | proxy / Zeek / NDR |
| 5 | Correlation fires | staged copy → Run key → check-in within 1 h | `umbra_foothold_chain.yml` | SIEM correlation |

## Validation

After step 4, query your SIEM for:

* `umbra_staged_copy.yml` — fired on step 1 or 3?
* `umbra_persistence_run_key.yml` — fired on step 2?
* `umbra_beacon_http_checkin.yml` — fired on step 4?
* `umbra_foothold_chain.yml` — fired within 1 h of step 1?

Any rule that did not fire is a gap: check `defense/telemetry/telemetry-map.md`
for which log source should have seen it, and whether your deployment ships
that source.

## Cleanup

Remove the staged copy, delete the Run key, and revoke the beacon's agent ID
on the server.
