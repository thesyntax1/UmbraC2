# Red Team Simulation Scenarios

Automatable attack chains that use UmbraC2 against a target you own or have
written permission to test.  Each scenario maps every step to:

* the UmbraC2 task that performs it,
* the defense rule that should fire (`defense/sigma/`, `defense/yara/`),
* the telemetry source that sees it (`defense/telemetry/telemetry-map.md`).

Run a scenario against a lab host, then check whether your detection stack
alerted on each step.  Anything that did not fire is a gap — document it in
`docs/KNOWN-LIMITATIONS.md` and tune the rule.

```
defense/scenarios/
├── README.md                 this file
├── scenario_foothold.md      initial access -> persistence -> check-in
├── scenario_lateral.md       credentials -> lateral movement -> session
└── scenario_full_chain.md    foothold -> creds -> lateral -> exfil (end-to-end)
```

## How to run a scenario

1. Deploy the UmbraC2 team server in the lab.
2. Enrol a lab host (the staged copy, the scheduled task, whatever the
   scenario's first step needs).
3. Execute each step in order, recording the time.
4. Query your SIEM / EDR for each rule named in the scenario, within the
   scenario's time window.
5. Compare: did every expected rule fire?  Did any unexpected rule fire?
   Document the deltas.

## Safety

These scenarios are for authorised adversary emulation only.  Do not run them
against systems you do not own or have written permission to test.
