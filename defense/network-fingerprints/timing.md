# Timing analysis — beacon cadence and sleep masking

UmbraC2's beacon checks in on a configurable interval with bounded jitter.
The interval and jitter are operator-chosen, but they are **constant for the
life of a deployment**.  That makes the inter-arrival histogram a reliable
detective control.

## What to measure

| Metric | What it tells you |
|--------|-----------------|
| Inter-arrival time between check-ins from one host | the beacon interval (+ jitter) |
| Histogram of inter-arrival times | a narrow cluster = a beacon; wide spread = noise |
| Check-ins at exact multiples of a base interval | sleep masking with a fixed nap length |
| Sudden silence after regular check-ins | beacon died, or the operator paused it |

## Sleep-masking signature

The sleep mask (Ekko-class) frees or protects the beacon's memory pages before
the nap and restores them after.  The nap itself is a gap in *process*
behaviour, not network behaviour — but if the beacon checks in immediately
after each nap, you see a periodic burst: check-in, silence (the nap), check-in.

## Detection queries

See `detection-queries.md` for the actual queries per backend.  The pattern
every query expresses:

```
GROUP BY source_ip
WHERE count(check_ins) > 5
AND stddev(inter_arrival) < mean(inter_arrival) * 0.5
AND max(inter_arrival) / min(inter_arrival) < 2.0
```

That is: regular, bounded cadence from one source — a beacon signature.

## What the operator can change

The interval, the jitter, and whether sleep masking is on.  None of those
hide the cadence; they only change the numbers the sensor measures.
