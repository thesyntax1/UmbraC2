#!/usr/bin/env python3
"""Which of our field names a real deployment actually has.

The rendered queries in defense/rendered/ name the fields *in the rule*:
`TargetImage`, `entity_body`, `PackageName`.  A stock Elastic or Splunk
deployment does not have those fields -- it has `process.executable`,
`http.request.body.bytes`, and whatever an EMM calls a package.  The gap
between the two is filled by a processing pipeline, and until it is filled
the queries match nothing, quietly.

This tool measures that gap instead of describing it.  For every rule, for
every pipeline that claims its logsource, it applies the pipeline with
pySigma's own machinery and reports, per field:

  mapped      the pipeline renamed it (and to what)
  unmapped    the pipeline left it alone -- the query will not match unless
              the deployment's index has this exact field name
  added       the pipeline added a field the rule did not name (a logsource
              condition such as event.dataset, which is usually wanted)

The output is defense/MAPPING.md, generated, with one line of deployment
advice per unmapped field.  `--check` fails when it is stale, which means the
document cannot drift away from what the pipelines do.

What this proves, and what it does not
-------------------------------------
Proven: which fields the pipelines know about, in the version pinned in
requirements-dev.txt, applied by pySigma.

NOT proven: that a given tenant's index has the *target* name.  A pipeline
translates Sysmon's `TargetImage` to ECS's `winlog.event_data.TargetImage`
because that is where Winlogbeat puts it; whether the events are there at all
is a question about Sysmon configuration, and no pipeline answers it.  That
is the first thing MAPPING.md says.
"""

from __future__ import annotations

import argparse
import glob
import os
import sys

# A pipeline that rejects a field cannot map it; the field stays as the rule
# named it, which is an honest "unmapped" result instead of a crash.  pySigma
# raises this when a backend (Splunk CIM for a web-proxy log source, for
# example) only knows a fixed field set and the rule names something else.
from sigma.exceptions import SigmaTransformationError

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGMA_DIR = os.path.join(ROOT, "defense", "sigma")
OUT = os.path.join(ROOT, "defense", "MAPPING.md")

PIPELINE_DIR = os.path.join(ROOT, "defense", "pipelines")

# Our own pipelines: the products pySigma does not cover (Linux auditd, an
# EMM's Android export).  They are YAML files under defense/pipelines/ so that
# an analyst can write one for their own telemetry without touching Python --
# the same file format SigmaHQ ships.
LOCAL_PIPELINES = {
    "umbra_linux_ecs": "OURS: Linux auditd/Sysmon-for-Linux to ECS (pySigma has none)",
    "umbra_android_ecs": "OURS: an EMM's Android export to ECS-adjacent names (pySigma has none)",
}

# Which pipelines are worth reporting, and what they are for.  The names are
# pySigma's; the sentence is what a deployment lead needs to decide between
# them.
PIPELINES = {
    "ecs_windows": "Elastic Common Schema, Windows events from Winlogbeat/Sysmon",
    "ecs_zeek_beats": "Elastic Common Schema, Zeek logs through Filebeat",
    "ecs_macos_esf": "Elastic Common Schema, macOS Endpoint Security Framework",
    "splunk_windows": "Splunk, Windows events from the Splunk Universal Forwarder",
    "splunk_cim": "Splunk Common Information Model",
}

# A field a pipeline adds back into the rule is usually a logsource condition,
# not a rename.  These are the ones that mean "this query is now scoped".
SCOPING = {"event.dataset", "index", "source", "sourcetype"}

# What to do about a field no pipeline maps.  The advice is per field because
# the failure modes differ: a Zeek body field is a *collection* problem, an
# Android field is an *export* problem, and a Windows raw field is a
# *pipeline contribution* problem.
ADVICE = {
    "entity_body": "Zeek does not export request bodies by default; enable "
                   "`HTTP::BODY` in local.zeek and map it to http.request.body.bytes",
    "id.orig_h": "Zeek's own field name; map to source.ip in the Filebeat pipeline",
    "PackageName": "comes from the EMM/MDM export; add a pipeline rule for your EMM's schema",
    "ComponentName": "same as PackageName: an EMM field, not an OS field",
    "Permissions": "same as PackageName",
    "qtype_name": "Zeek's dns.log field; map to dns.question.type",
    "CallTrace": "Sysmon field Winlogbeat keeps in winlog.event_data; check your pipeline version",
}

# Fields whose absence is expected and harmless: they exist for the analyst,
# not for the query.
INFORMATIONAL = {
    "ComputerName", "User", "Image", "ParentImage", "CommandLine",
    "TargetFilename", "TargetObject", "Details", "DestinationHostname",
    "DestinationIp", "DestinationPort", "uri", "host", "method", "User",
}


def field_names(rule):
    """Every field the rule's detection names, after a pipeline touched it."""
    out = set()
    for detection in rule.detection.detections.values():
        stack = list(detection.detection_items)
        while stack:
            item = stack.pop()
            field = getattr(item, "field", None)
            if field:
                out.add(field)
            for attr in ("items", "detection_items"):
                sub = getattr(item, attr, None)
                if sub:
                    stack.extend(sub)
    return out


def pipeline_logsources(pipeline):
    """The logsource conditions a pipeline applies to, read from its items.

    pySigma has no "does this pipeline claim this logsource" method, and
    applying a pipeline to a rule it does not claim is a no-op that looks
    exactly like a pipeline that mapped nothing -- which is the difference
    between "your deployment needs work" and "this pipeline is not for you".
    So the conditions are read out of the items themselves.
    """
    from sigma.processing.conditions import LogsourceCondition

    out = set()
    for item in pipeline.items:
        conditions = item.rule_conditions
        if isinstance(conditions, dict):
            conditions = list(conditions.values())
        for condition in conditions or []:
            if isinstance(condition, LogsourceCondition):
                out.add(condition.logsource)
    return out


def load_pipelines():
    """{name: (factory, description)} -- pySigma's, plus ours from YAML."""
    from sigma.plugins import InstalledSigmaPlugins
    from sigma.processing.pipeline import ProcessingPipeline

    out = {}
    for name, why in PIPELINES.items():
        installed = InstalledSigmaPlugins.autodiscover().pipelines.get(name)
        if installed is not None:
            out[name] = (installed, why)
    for name, why in LOCAL_PIPELINES.items():
        path = os.path.join(PIPELINE_DIR, name + ".yml")
        if not os.path.isfile(path):
            continue
        # A factory, not a shared instance: applying a pipeline mutates its
        # state, and a second rule measured through the same object would be
        # measured through the first rule's leftovers.
        out[name] = (lambda p=path: ProcessingPipeline.from_yaml(
            open(p, encoding="utf-8").read()), why)
    return out


def relevant_pipelines(logsource, rule):
    """The pipelines whose conditions cover a rule's logsource."""
    out = {}
    for name, (factory, why) in load_pipelines().items():
        pipeline = factory()
        claims = pipeline_logsources(pipeline)
        # `logsource in condition` is the same containment operator pySigma
        # uses to decide whether a transformation applies.
        if any(logsource in c for c in claims):
            out[name] = (pipeline, why)
    return out


def probe(target_field, rule, pipeline):
    """What one field becomes under a pipeline, measured with a probe rule.

    Diffing whole rules cannot tell a rename from an addition: three fields
    disappear and three different names appear, and which became which is a
    guess.  A probe rule that names exactly one field answers it exactly.
    """
    from sigma.rule import SigmaRule, SigmaDetection, SigmaDetectionItem, SigmaDetections
    from sigma.modifiers import SigmaString

    detection = SigmaDetection([SigmaDetectionItem(
        field=target_field, modifiers=[], value=[SigmaString("probe")])])
    probe_rule = SigmaRule(
        title="probe", logsource=rule.logsource,
        detection=SigmaDetections({"selection": detection},
                                  condition=["selection"]))
    try:
        pipeline.apply(probe_rule)
    except SigmaTransformationError:
        # The backend this pipeline targets does not know this field for the
        # rule's logsource: it cannot map it, so it stays as the rule named it
        # and is reported as unmapped -- the deployment's job.
        return {target_field}
    out = set()
    # Only the probe's own detection counts.  An `add_condition` scopes the
    # rule by adding a *new* detection (event.dataset: ...); folding that into
    # the answer would report every field as becoming event.dataset, which is
    # how this file was wrong for one commit.
    for name, det in probe_rule.detection.detections.items():
        if name != "selection":
            continue
        stack = list(det.detection_items)
        while stack:
            item = stack.pop()
            field = getattr(item, "field", None)
            if field:
                out.add(field)
            for attr in ("items", "detection_items"):
                sub = getattr(item, attr, None)
                if sub:
                    stack.extend(sub)
    return out


def measure():
    """[(rule file, logsource, {pipeline: (rename map, unmapped, added)})]"""
    import yaml
    from sigma.rule import SigmaRule
    from sigma.correlations import SigmaCorrelationRule

    results = []
    for path in sorted(glob.glob(os.path.join(SIGMA_DIR, "*.yml"))):
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
        if "correlation" in doc:
            # A correlation holds no fields of its own; it groups by
            # ComputerName and reads its members.  Measured through them.
            continue
        rule = SigmaRule.from_dict(doc)
        original = field_names(rule)
        per_pipeline = {}
        for name, (pipeline, why) in relevant_pipelines(rule.logsource, rule).items():
            renamed, left = {}, set()
            for field in original:
                became = probe(field, rule, pipeline)
                if became and became != {field}:
                    renamed[field] = became
                else:
                    left.add(field)
            after = set()
            for fields in renamed.values():
                after |= fields
            # Fields the pipeline injects regardless of the rule's own names
            # (logsource scoping such as event.dataset).  Measured by probing
            # the rule as a whole, which is the only way to see them.
            fresh = SigmaRule.from_dict(doc)
            try:
                pipeline.apply(fresh)
            except SigmaTransformationError:
                # Same backend rejection as the probe: nothing was added.
                added = set()
            else:
                added = field_names(fresh) - set().union(*renamed.values(), {None}) - left
            per_pipeline[name] = (renamed, left, added, why)
        results.append((os.path.basename(path), rule, per_pipeline))
    return results


def render(results):
    lines = [
        "# Field mapping: what a deployment still has to do",
        "",
        "The queries in [`rendered/`](rendered/) name the fields **in the rules**.",
        "A stock deployment does not have those names.  This file is what happens",
        "when you hand each rule to the processing pipelines that ship with",
        "pySigma, measured by `defense/tools/mapping.py` -- not described.",
        "",
        "Read it as a work list.  A field under *renamed* is done for you by the",
        "pipeline; a field under **unmapped** is the deployment's job, and until",
        "it is done that rule will not fire -- it will return nothing, without an",
        "error, which is the worst kind of quiet.",
        "",
        "Generated by `defense/tools/mapping.py --write`; `--check` in CI keeps it",
        "honest.",
        "",
        "> **What this does not say.** A pipeline maps a *name*, not the presence",
        "> of the event. `TargetImage` becomes `winlog.event_data.TargetImage`",
        "> because that is where Winlogbeat puts it; whether Sysmon is configured",
        "> to emit the event at all is a separate question, and it is the first",
        "> one to answer. See [`telemetry/telemetry-map.md`](telemetry/telemetry-map.md).",
        "",
        "## Pipelines measured",
        "",
        "| pipeline | what it is for | rules it applied to |",
        "|---|---|---|",
    ]
    counts = {name: 0 for name in list(PIPELINES) + list(LOCAL_PIPELINES)}
    for _name, _rule, per in results:
        for pipeline in per:
            counts[pipeline] += 1
    for name, why in sorted({**PIPELINES, **LOCAL_PIPELINES}.items()):
        if name not in counts:
            continue
        lines.append(f"| `{name}` | {why} | {counts[name]} |")

    lines += [
        "",
        "The `umbra_*` pipelines are ours, in [`pipelines/`](pipelines/): they",
        "cover the two products pySigma does not (Linux auditd, an EMM's Android",
        "export). They are YAML, not code, so a deployment can fork one for its",
        "own telemetry without touching the tools.",
        "",
        "## Rule by rule",
        "",
    ]
    total_unmapped = set()
    no_pipeline_products = set()
    for filename, rule, per in results:
        lines.append(f"### `{filename}`")
        lines.append("")
        lines.append(f"`{rule.logsource.category or rule.logsource.service or 'unset'}` "
                     f"/ `{rule.logsource.product or 'unset'}` -- {rule.title}")
        lines.append("")
        if not per:
            product = rule.logsource.product or "this product"
            no_pipeline_products.add(product)
            lines.append(f"**No shipped pipeline covers `{product}`.** Every field "
                         f"below is the deployment's, and the work is not a field "
                         f"rename: it is a pipeline that does not exist yet.")
            original = sorted(field_names(rule))
            lines.append("")
            lines.append("**unmapped:** " + ", ".join(f"`{f}`" for f in original))
            total_unmapped.update(original)
            lines.append("")
            continue
        for pipeline, (renamed, left, added, _why) in sorted(per.items()):
            lines.append(f"**`{pipeline}`**")
            lines.append("")
            if renamed:
                lines.append("- renamed by the pipeline: " + ", ".join(
                    f"`{f}` -> `{'`, `'.join(sorted(became))}`"
                    for f, became in sorted(renamed.items())))
            if left:
                keep = sorted(left - INFORMATIONAL)
                info = sorted(left & INFORMATIONAL)
                if keep:
                    unmapped = ", ".join(f"`{f}`" for f in keep)
                    lines.append(f"- **unmapped:** {unmapped}")
                    total_unmapped.update(keep)
                if info:
                    lines.append("- left as-is (a field an analyst reads, not one the "
                                 "query needs): " + ", ".join(f"`{f}`" for f in info))
            if added:
                scoping = sorted(f for f in added if f in SCOPING)
                other = sorted(f for f in added if f not in SCOPING)
                if scoping:
                    lines.append("- scoped by the pipeline: "
                                 + ", ".join(f"`{f}`" for f in scoping))
                if other:
                    lines.append("- added: " + ", ".join(f"`{f}`" for f in other))
            lines.append("")

    lines += [
        "## Products with no pipeline at all",
        "",
    ]
    if no_pipeline_products:
        lines.append("These are not field-level gaps: pySigma ships no pipeline for")
        lines.append("the product, so *nothing* the rule names is translated. A")
        lines.append("deployment on one of these either writes a pipeline or writes")
        lines.append("the query by hand from the `rendered/` version.")
        lines.append("")
        for product in sorted(no_pipeline_products):
            lines.append(f"- `{product}`")
    else:
        lines.append("None.")
    lines += [
        "",
        "## The unmapped fields, with what to do about each",
        "",
    ]
    if total_unmapped:
        lines += ["| field | what a deployment does about it |", "|---|---|"]
        for field in sorted(total_unmapped):
            advice = ADVICE.get(field)
            if advice is None:
                advice = ("contribute a mapping to the pipeline (or rename in your "
                          "index); no shipped pipeline knows this field")
            lines.append(f"| `{field}` | {advice} |")
        lines.append("")
        lines.append(f"{len(total_unmapped)} field(s) need work before every rule in "
                     f"this pack can fire on a stock deployment.")
    else:
        lines.append("None: every field the rules name is mapped by a shipped pipeline.")
    lines.append("")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="write defense/MAPPING.md")
    ap.add_argument("--check", action="store_true", help="fail when it is stale")
    args = ap.parse_args()
    if not (args.write or args.check):
        ap.error("choose --write or --check")

    try:
        import sigma  # noqa: F401
    except ImportError:
        print("mapping: pySigma is not installed (pip install -r requirements-dev.txt)",
              file=sys.stderr)
        return 2

    text = render(measure())
    if args.check:
        try:
            with open(OUT, encoding="utf-8") as handle:
                current = handle.read()
        except OSError:
            print(f"STALE {os.path.relpath(OUT, ROOT)}: missing")
            return 1
        if current != text:
            print(f"STALE {os.path.relpath(OUT, ROOT)}: stale (run --write)")
            return 1
        print(f"ok    {os.path.relpath(OUT, ROOT)} matches what the pipelines do")
        return 0
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(text)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
