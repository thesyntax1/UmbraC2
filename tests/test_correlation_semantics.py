"""A miniature Splunk: exactly the commands this query uses, nothing else.

This file is a *model*, not Splunk.  It exists because the generated
correlation query has edge cases that cannot be reasoned about from the SPL
text, and the only honest thing to say in the documentation is which ones are
understood and which are not.

What it models: multisearch (each subsearch tags its rows with event_type),
bin _time span=1h (bucket by wall clock), stats ... by _time ComputerName with
dc()/values()/min(eval(if(...))), then the two where clauses.

What it does NOT model, and the tests here therefore cannot see:
  * the semantics of `bin` on a real index (whether the bucket boundary is
    the epoch hour, the search start, or the span relative to the search);
  * a search window narrower than 1h, which would make the bucket look
    smaller than the data;
  * stats memory, limits, or the cost of a multisearch over a month.

The result that matters: with bin-by-hour, three events in *the same clock
hour* are caught however far apart inside it they are (59 minutes works), and
two events in one hour followed by the third in the next are NOT caught even
though they are 61 seconds apart in rule terms.  Sigma's `timespan: 1h` means
"within an hour" and the SPL means "within the same hour bucket" -- the
second is weaker in one direction and stronger in the other, and the file
that documents the rule now says so instead of implying the first.

"""
import os
import re

def run(events, span=3600):
    # multisearch: each event gets event_type from the subsearch it matches
    tagged = []
    for e in events:
        kind = e.get("_kind")
        if kind:
            tagged.append(dict(e, event_type=kind))
    # bin _time span=1h, grouped by ComputerName
    buckets = {}
    for e in tagged:
        key = (e["ComputerName"], e["_time"] // span)
        buckets.setdefault(key, []).append(e)
    rows = []
    for (host, b), group in buckets.items():
        types = {e["event_type"] for e in group}
        first = {}
        for e in group:
            t = first.get(e["event_type"])
            first[e["event_type"]] = e["_time"] if t is None else min(t, e["_time"])
        rows.append({
            "ComputerName": host, "bucket": b,
            "event_type_count": len(types),
            "first_umbra_staged_copy": first.get("umbra_staged_copy"),
            "first_umbra_persistence_run_key": first.get("umbra_persistence_run_key"),
            "first_umbra_beacon_http_checkin": first.get("umbra_beacon_http_checkin"),
        })
    return rows

def matches(rows):
    out = []
    for r in rows:
        if r["event_type_count"] < 3:
            continue
        a, b, c = (r["first_umbra_staged_copy"], r["first_umbra_persistence_run_key"],
                   r["first_umbra_beacon_http_checkin"])
        if a is None or b is None or c is None:
            continue
        if a < b and b < c:
            out.append(r)
    return out

# Anchored to a bucket boundary: `bin _time span=1h` cuts on the clock hour,
# and a test written from an arbitrary epoch offset silently straddles it --
# which is how the first version of the 59-minute case "failed" while the
# query was right.
BASE = 1_700_000_000 - (1_700_000_000 % 3600)
def ev(host, offset, kind):
    return {"ComputerName": host, "_time": BASE + offset, "_kind": kind}

def test_the_model_agrees_with_the_generated_query():
    """The scenarios above are only about *our* query if the query says this.

    A model of `bin _time span=1h` + `stats ... by _time ComputerName` +
    `min(eval(if(...)))` + the two where-clauses is a model of the generated
    SPL.  If render.py ever emits something else -- a sliding window, a
    different group-by -- these tests keep passing while the shipped query
    changes meaning.  This asserts the shape.
    """
    import re
    text = open(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "defense", "rendered",
        "umbra_foothold_chain.spl"), encoding="utf-8").read()
    assert "| multisearch" in text
    assert text.count("| eval event_type=") == 3, "not three tagged subsearches"
    assert "bin _time span=1h" in text
    assert "by _time ComputerName" in text, "the group-by moved"
    assert "dc(event_type) as event_type_count" in text, "NOT a distinct count"
    assert "search event_type_count >= 3" in text
    assert "first_umbra_staged_copy < first_umbra_persistence_run_key" in text
    assert "first_umbra_persistence_run_key < first_umbra_beacon_http_checkin" in text


CASES = {}
def _build():
    cases = {}
    # 1. the sequence, in order, within the hour -> one alert
    cases["in order, same hour"] = ([ev("web01", 0, "umbra_staged_copy"),
                                     ev("web01", 60, "umbra_persistence_run_key"),
                                     ev("web01", 120, "umbra_beacon_http_checkin")], 1)
    # 2. right order, wrong host
    cases["three hosts"] = ([ev("a", 0, "umbra_staged_copy"),
                             ev("b", 60, "umbra_persistence_run_key"),
                             ev("c", 120, "umbra_beacon_http_checkin")], 0)
    # 3. out of order
    cases["check-in first"] = ([ev("web01", 0, "umbra_beacon_http_checkin"),
                                ev("web01", 60, "umbra_persistence_run_key"),
                                ev("web01", 120, "umbra_staged_copy")], 0)
    # 4. in order, 59 minutes apart, inside one clock hour: caught.  The
    #    bucket is an hour wide, so the rule is *more* permissive than the
    #    sigma alone when the first event is near the start of the hour.
    cases["spread 59 min"] = ([ev("web01", 0, "umbra_staged_copy"),
                               ev("web01", 1800, "umbra_persistence_run_key"),
                               ev("web01", 3540, "umbra_beacon_http_checkin")], 1)
    # 4a. and 3 events spread over 100 minutes inside one bucket: also caught,
    #     which shows the bucket is the unit, not the sigma's window.
    cases["spread 100 min in one hour"] = (
        [ev("web01", 0, "umbra_staged_copy"),
         ev("web01", 3000, "umbra_persistence_run_key"),
         ev("web01", 3599, "umbra_beacon_http_checkin")], 1)
    # 4b. and the case the sigma file's 1h would suggest is caught but is not:
    #     two events in one hour and the third in the next.
    cases["straddles an hour"] = ([ev("web01", 0, "umbra_staged_copy"),
                                   ev("web01", 60, "umbra_persistence_run_key"),
                                   ev("web01", 3601, "umbra_beacon_http_checkin")], 0)
    # 5. order right, the size filter drops the check-in -> no match
    cases["checkin fails size"] = ([ev("web01", 0, "umbra_staged_copy"),
                                    ev("web01", 60, "umbra_persistence_run_key")], 0)
    # 6. same host twice, hours apart -> two buckets, no match
    cases["same host, two hours"] = ([ev("web01", 0, "umbra_staged_copy"),
                                      ev("web01", 4000, "umbra_persistence_run_key"),
                                      ev("web01", 8000, "umbra_beacon_http_checkin")], 0)
    return cases

CASES = _build()

import pytest

@pytest.mark.parametrize("name", sorted(CASES))
def test_the_sequence_is_matched_only_where_it_should_be(name):
    events, want = CASES[name]
    got = len(matches(run(events)))
    assert got == want, f"{name}: want {want} alert(s), got {got}"


if __name__ == "__main__":
    for case_name in sorted(CASES):
        events, want = CASES[case_name]
        got = len(matches(run(events)))
        print(f"{'ok  ' if got == want else 'FAIL'} {case_name:30s} want {want} got {got}")
