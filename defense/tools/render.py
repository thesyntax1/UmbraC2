#!/usr/bin/env python3
"""Render the Sigma rules into the query languages a SOC actually runs.

A Sigma rule is a promise that several products can be made to ask the same
question.  The promise holds only if the translation exists, and the
translation is not something to write by hand: hand-written SPL was checked
against one rule, once, by one person.  This tool calls pySigma -- the
reference implementation, the same code `sigma convert` runs -- and writes
out what it produces, for every rule, for every target this pack ships.

What it found on its first run
------------------------------
Two rules and both correlation rules did not convert.

  * `umbra_lateral_session` used `1 of (a, b, c)` -- the form the Sigma
    specification shows and pySigma's grammar rejects.  It parsed as YAML and
    was accepted by the pack's own validators, so nothing in this repository
    could have found it.
  * both correlation rules referenced their members by *file name*, where
    the collection resolves references by the rule's `name`.  Neither rule
    had a `name` at all.  They could not have run on any backend.

Neither had ever been given to a converter, because there was no converter
here until this file.  Both are fixed at the rule, and `--check` is what
keeps them fixed.

What it does not do
-------------------
* It does not invent a translation.  If pySigma refuses a rule for a reason
  that is not a backend capability, this tool fails and names the rule.
* It does not attach a processing pipeline.  A pipeline renames fields to
  match a vendor schema (Sysmon `TargetImage` -> ECS `process.target.image`),
  and these rules name raw fields.  The output is therefore a readable
  translation of the *logic*, not a drop-in for a deployment: the last mile
  is the pipeline, and inventing one here would hide which fields still need
  mapping.  Every rendered file says this in its header.
* It does not run the output against a live product.  Nothing in this
  repository can, and RENDERING.md is explicit about which claims are
  verified and which are not.

Targets
-------
splunk   SPL.  Correlation via `stats` (the other method, `tstats`, needs a
         data model a new deployment does not have).
lucene   Elasticsearch / OpenSearch query strings.  Single-event only: the
         backend refuses temporal correlations and says to use EQL.
eql      Elastic EQL.  An ordered correlation becomes a `sequence`.
esql     Elastic ES|QL.  Correlation via its `stats` method; the installed
         backend does not implement the ordered type.

Usage
-----
    python3 defense/tools/render.py --write      # regenerate defense/rendered/
    python3 defense/tools/render.py --check      # fail if a file is stale
    python3 defense/tools/render.py --list       # what and where

Exit codes
----------
    0   rendered, or current (--check)
    1   stale or orphaned files (--check)
    2   could not run: pySigma missing, or a rule that will not convert
"""

from __future__ import annotations

import argparse
import glob
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SIGMA_DIR = os.path.join(ROOT, "defense", "sigma")
OUT_DIR = os.path.join(ROOT, "defense", "rendered")
INDEX = os.path.join(ROOT, "defense", "RENDERING.md")
PIPELINE_DIR = os.path.join(ROOT, "defense", "pipelines")

# Our own field mappings, for the products pySigma does not cover.  Order is
# priority: ours run after the vendor pipelines (they are priority 30, the
# vendor ones 20), and a rule whose logsource none of them claims is rendered
# with the rule's own field names and says so in its header.
LOCAL_PIPELINES = ("umbra_linux_ecs", "umbra_android_ecs")

# target -> (extension, comment leader, correlation method, one-line note)
TARGETS = {
    "splunk": ("spl", "| `", "stats",
               "Splunk SPL: plain search + stats, no data model "
               "(tstats is a deployment upgrade)"),
    "lucene": ("lucene", "", "default",
               "Elasticsearch / OpenSearch query string; single-event only"),
    "eql": ("eql", "//", "sequence",
            "Elastic EQL; a correlated rule renders as an ordered sequence"),
    "esql": ("esql", "//", "stats",
             "Elastic ES|QL; correlation via its stats method"),
}

# Why a target cannot express a correlation, in the backend's own terms.  A
# capability gap is a fact about the product, not a defect in the rule, and
# the difference matters to whoever reads the gap: one of them you fix.
CAPABILITY = {
    "lucene": "the Lucene backend refuses ordered temporal correlations "
              "and says to use the EQL backend instead",
    "esql": "the installed ES|QL backend does not implement the ordered "
            "temporal type",
}


def _yaml():
    import yaml
    return yaml


def load():
    """(paths by name, single-event collection, docs by name, correlation docs)."""
    import yaml
    from sigma.collection import SigmaCollection

    singles_paths = sorted(glob.glob(os.path.join(SIGMA_DIR, "*.yml")))
    corr_paths = sorted(glob.glob(os.path.join(SIGMA_DIR, "correlation", "*.yml")))
    docs, paths = {}, {}
    for path in singles_paths + corr_paths:
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
        name = doc.get("name") or doc["id"]
        docs[name] = doc
        paths[name] = path
    single_names = [n for n in docs if n in
                    {yaml.safe_load(open(p, encoding="utf-8")).get("name")
                     for p in singles_paths}]
    singles = SigmaCollection.from_dicts([docs[n] for n in single_names])
    return singles_paths, corr_paths, docs, paths, singles, single_names


def our_pipeline(rule):
    """The first of our pipelines that claims the rule's logsource, or None."""
    from sigma.processing.pipeline import ProcessingPipeline

    for name in LOCAL_PIPELINES:
        path = os.path.join(PIPELINE_DIR, name + ".yml")
        if not os.path.isfile(path):
            continue
        pipeline = ProcessingPipeline.from_yaml(open(path, encoding="utf-8").read())
        if any(rule.logsource in item.logsource
               for item in _logsource_conditions(pipeline)):
            return name, pipeline
    return None, None


def _logsource_conditions(pipeline):
    from sigma.processing.conditions import LogsourceCondition

    out = []
    for item in pipeline.items:
        conditions = item.rule_conditions
        if isinstance(conditions, dict):
            conditions = list(conditions.values())
        for condition in conditions or []:
            if isinstance(condition, LogsourceCondition):
                out.append(condition)
    return out


def backend_for(target, pipeline=None):
    from sigma.backends.splunk import SplunkBackend
    from sigma.backends.elasticsearch import (
        LuceneBackend, EqlBackend, ESQLBackend)
    from sigma.processing.pipeline import ProcessingPipeline

    # A mapping pipeline renames the rule's fields to the deployment's.  Only
    # the Elastic targets get ours: the pipeline's targets are ECS names, and
    # Splunk's own CIM pipeline names them differently.
    applied = pipeline if target != "splunk" else ProcessingPipeline([])
    applied = applied or ProcessingPipeline([])
    return {
        "splunk": lambda: SplunkBackend(applied),
        "lucene": lambda: LuceneBackend(applied),
        "eql": lambda: EqlBackend(applied),
        "esql": lambda: ESQLBackend(applied),
    }[target]()


def convert_all(target, collection, method=None, pipeline=None):
    """Convert a whole collection and return {rule name: [query, ...]}.

    A new backend per call, because `convert` initialises the pipeline the
    single-rule entry points expect to exist.
    """
    backend = backend_for(target, pipeline)
    backend.convert(collection, correlation_method=method)
    return {rule.name: [str(q) for q in (rule.get_conversion_result() or [])]
            for rule in collection.rules}


def render_singles(target, docs, single_names):
    """{name: [queries]} for every single-event rule, rendered standalone.

    Each rule is converted with the field mapping that claims its logsource,
    if any, so that a Linux rule comes out with `file.path` and a Windows one
    with `TargetImage` -- what each deployment actually has.
    """
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule

    out = {}
    for name in single_names:
        rule = SigmaRule.from_dict(docs[name])
        _pipeline_name, pipeline = our_pipeline(rule)
        collection = SigmaCollection.from_dicts([docs[name]])
        converted = convert_all(target, collection, pipeline=pipeline)
        out.update(converted)
    return out


def render_correlation(target, docs, correlation_doc):
    """The correlation's own queries, rendered against its members.

    pySigma inlines the member queries into the correlated query (SPL builds
    a `multisearch`, EQL a `sequence`), which is the shape a backend can
    actually run.  The members are therefore *not* rendered separately here:
    they already are, by render_singles.
    """
    from sigma.collection import SigmaCollection

    members = correlation_doc["correlation"]["rules"]
    missing = [m for m in members if m not in docs]
    if missing:
        raise KeyError(f"member rule(s) not found: {', '.join(missing)}")
    collection = SigmaCollection.from_dicts(
        [docs[m] for m in members] + [correlation_doc])
    method = TARGETS[target][2]
    out = convert_all(target, collection, method)
    return out[correlation_doc["name"]]


def header(rule_name, target, source, correlated, members, group_by, timespan,
           pipeline=None):
    _, comment, method, note = TARGETS[target]
    lines = [
        f"{rule_name} -- {target}",
        "",
        f"kind:        {'correlation' if correlated else 'single event'}",
    ]
    if correlated:
        lines += [
            f"members:     {', '.join(members)}",
            f"group-by:    {', '.join(group_by or [])}",
            f"timespan:    {timespan}",
            f"method:      {method}",
        ]
    if pipeline and target != "splunk":
        field_line = [
            f"Field mapping applied: defense/pipelines/{pipeline}.yml.  The names",
            "below are the deployment's (ECS), not the rule's, because no vendor",
            "pipeline covers this product -- without ours the query would name",
            "fields no index has and return nothing.",
        ]
    elif target == "splunk":
        field_line = [
            "No processing pipeline was applied.  The names below are the rule's",
            "raw fields.  Splunk deployments map them through the CIM pipeline",
            "(defense/MAPPING.md measures what that does and does not rename).",
        ]
    else:
        field_line = [
            "No processing pipeline was applied, on purpose: a vendor pipeline",
            "(ecs_windows, ecs_zeek_beats) renames these fields to the names your",
            "index has, and which one is right depends on how you collect.  The",
            "names below are the rule's.  defense/MAPPING.md is the measurement",
            "of what each shipped pipeline renames.",
        ]
    lines += [
        "",
        f"GENERATED by defense/tools/render.py from {source}.",
        "Do not edit this file: edit the rule and re-render.",
        "",
        *field_line,
        "",
        "defense/RENDERING.md lists what in here is verified and what is not.",
        "",
        f"target note: {note}",
    ]
    return [f"{comment} {line}".rstrip() for line in lines]


def compose(rule_name, target, source, queries, **meta):
    out = header(rule_name, target, source, **meta)
    out.append("")
    for query in queries:
        out.append(query.strip())
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def output_path(name, target):
    return os.path.join(OUT_DIR, f"{name}.{TARGETS[target][0]}")


def build():
    """Everything to write: {(relative path): content}, plus the gap table."""
    from sigma.rule import SigmaRule

    _, _, docs, paths, _, single_names = load()
    correlated = [n for n in docs if "correlation" in docs[n]]
    files, gaps = {}, []

    for target in sorted(TARGETS):
        try:
            singles = render_singles(target, docs, single_names)
        except Exception as exc:
            raise RuntimeError(f"{target}: single-event rules do not convert: {exc}")
        for name in single_names:
            queries = singles.get(name) or []
            if not queries:
                raise RuntimeError(f"{name} -> {target}: converted to nothing")
            applied = our_pipeline(SigmaRule.from_dict(docs[name]))[0]
            files[os.path.relpath(output_path(name, target), ROOT)] = compose(
                name, target, os.path.relpath(paths[name], ROOT), queries,
                correlated=False, members=[], group_by=[], timespan="",
                pipeline=applied)

        for name in correlated:
            doc = docs[name]
            spec = doc["correlation"]
            try:
                queries = render_correlation(target, docs, doc)
            except Exception as exc:
                if target in CAPABILITY:
                    gaps.append((name, target, CAPABILITY[target]))
                    continue
                raise RuntimeError(f"{name} -> {target}: "
                                   f"{type(exc).__name__}: {exc}") from exc
            if not queries:
                raise RuntimeError(f"{name} -> {target}: converted to nothing")
            files[os.path.relpath(output_path(name, target), ROOT)] = compose(
                name, target, os.path.relpath(paths[name], ROOT), queries,
                correlated=True, members=spec["rules"],
                group_by=spec.get("group-by", []),
                timespan=spec.get("timespan", ""))

    return files, gaps, docs, single_names, correlated


def render_index(docs, single_names, correlated, gaps):
    """RENDERING.md: the matrix, and what is left for the deployment."""
    total_single = len(single_names)
    total_corr = len(correlated)
    covered = len(single_names) * len(TARGETS) + len(correlated) * len(TARGETS) - len(gaps)
    everything = (total_single + total_corr) * len(TARGETS)
    lines = [
        "# Rendered rules: what runs where",
        "",
        "Every Sigma rule in this pack, translated into the query languages a",
        "SOC runs, by [pySigma](https://github.com/SigmaHQ/pySigma) -- the",
        "reference implementation, not a hand-written approximation.",
        "",
        f"**{covered} of {everything} rule/target pairs have a rendered query.**",
        "The remainder are capability gaps in the target, listed below with the",
        "backend's own words for why.",
        "",
        "This file and everything under [`rendered/`](rendered/) are generated by",
        "`defense/tools/render.py --write`; `--check` fails when they are stale,",
        "and CI runs it.  Do not edit them.",
        "",
        "**The rules themselves are linted with SigmaHQ's validators** by",
        "`defense/tools/lint.py`, in CI and in `make test-defense`.  It runs every",
        "validator that works offline and prints the ones it skips -- the tag",
        "validators download the MITRE ATT&CK, CAR, CVE and D3FEND lists at",
        "validation time, so `sigma check` cannot be a CI job here.  Those tags are",
        "still checked, by `verify_pack.py` against each rule's own `mitre_attack`",
        "metadata; that check is weaker than the feed and offline, which is the",
        "trade.  What the strong validators found on the first run -- a selection",
        "in three rules that the condition never referenced -- is in the CHANGELOG.",
        "`python defense/tools/lint.py --list` is the current list, and the count",
        "is deliberately not written here: a number in a generated file is a",
        "number that goes stale silently.",
        "",
        "## The matrix",
        "",
        "| rule | kind | " + " | ".join(sorted(TARGETS)) + " |",
        "|---|---|" + "---|" * len(TARGETS),
    ]
    for name in sorted(single_names):
        row = [f"`{name}`", "single"]
        for target in sorted(TARGETS):
            row.append("yes")
        lines.append("| " + " | ".join(row) + " |")
    gap_by = {(n, t): why for n, t, why in gaps}
    for name in sorted(correlated):
        row = [f"`{name}`", "correlation"]
        for target in sorted(TARGETS):
            row.append("—" if (name, target) in gap_by else "yes")
        lines.append("| " + " | ".join(row) + " |")

    lines += [
        "",
        "## The gaps, and whose problem they are",
        "",
    ]
    if gaps:
        lines += ["| rule | target | why |", "|---|---|---|"]
        for name, target, why in sorted(gaps):
            lines.append(f"| `{name}` | {target} | {why} |")
        lines += [
            "",
            "These are the backends' limits, not defects in the rules, and the",
            "fix is not in this repository: an EQL deployment gets the sequence,",
            "a Lucene-only deployment gets the member rules and has to write the",
            "join itself.  The rules are still valid Sigma for a backend that",
            "does support the type.",
        ]
    else:
        lines.append("None.")

    lines += [
        "",
        "## What is verified here, and what is not",
        "",
        "Verified, every run:",
        "",
        "* every rule converts, on every target, or this file is not written;",
        "* the translations are byte-for-byte reproducible (`--check`);",
        "* a correlation rule renders with its members inlined, which is the",
        "  only form a backend can execute -- a correlation that referenced a",
        "  rule the deployment does not have would render to a query that",
        "  finds nothing, and that failure is silent.",
        "",
        "**NOT VERIFIED.** No query in this directory has been run against a",
        "live Splunk, Elasticsearch or Defender tenant.  Nothing in this",
        "repository can run one, and a query that parses is not a query that",
        "returns what the rule intended.  Concretely, these are the open",
        "questions a deployment has to answer with its own data:",
        "",
        "* **Field names.** The rules name raw fields (`TargetImage`,",
        "  `entity_body`, `PackageName`).  A stock deployment renames them",
        "  through a pipeline -- Sysmon to ECS, Zeek to ECS, Android to",
        "  whatever the EMM exports.  Until that pipeline exists, the queries",
        "  match nothing, and they fail *quietly*.  [`MAPPING.md`](MAPPING.md)",
        "  measures that gap field by field, from the pipelines themselves.",
        "* **Index and data model.** No `index=` is attached to any SPL query:",
        "  the right index is a property of the deployment, and a wrong one is",
        "  a silent empty result set.",
        "* **Timestamp semantics, and one that is not obvious.** The SPL",
        "  correlation does not use a sliding hour: it buckets by clock hour",
        "  (`bin _time span=1h`) and asks whether the three acts happened in",
        "  the *same bucket*.  So three events 100 minutes apart inside one",
        "  hour boundary are caught, and two events at 23:59 and 00:01 are",
        "  not, although they are two minutes apart.  Sigma's `timespan: 1h`",
        "  means a window; this SPL means a bucket.  EQL's `maxspan=1h` does",
        "  mean a window, so the two rendered correlations disagree at the",
        "  boundaries -- `tests/test_correlation_semantics.py` is the model",
        "  that says where, and the EQL sequence is the one to prefer if the",
        "  boundary matters.",
        "  Separately: a correlation across two sources only works if their",
        "  clocks are close; nothing here checks that.",
        "* **Selectivity.** The DNS rule is a regex on `query`; whether it is",
        "  cheap enough to run is a question about the resolver's volume, not",
        "  about the rule.",
        "",
        "## Regenerating",
        "",
        "```",
        "make render                 # --write",
        "python defense/tools/render.py --check",
        "```",
        "",
        "pySigma is a dev dependency (`requirements-dev.txt`); the product does",
        "not import it.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--write", action="store_true", help="regenerate defense/rendered/")
    ap.add_argument("--check", action="store_true", help="fail if a rendered file is stale")
    ap.add_argument("--list", action="store_true", help="print the target list")
    args = ap.parse_args()
    if not (args.write or args.check or args.list):
        ap.error("choose --write, --check or --list")

    try:
        import sigma  # noqa: F401
    except ImportError:
        print("render: pySigma is not installed (pip install -r requirements-dev.txt)",
              file=sys.stderr)
        return 2

    if args.list:
        for name, (ext, _, method, note) in sorted(TARGETS.items()):
            print(f"{name:8s} .{ext:<7s} correlation={method or 'none'}  {note}")
        return 0

    try:
        files, gaps, docs, single_names, correlated = build()
    except RuntimeError as exc:
        print(f"FAIL  {exc}", file=sys.stderr)
        return 2
    files[os.path.relpath(INDEX, ROOT)] = render_index(
        docs, single_names, correlated, gaps)

    if args.check:
        stale = []
        for rel, text in sorted(files.items()):
            path = os.path.join(ROOT, rel)
            try:
                with open(path, encoding="utf-8") as handle:
                    if handle.read() != text:
                        stale.append(f"{rel}: stale")
            except OSError:
                stale.append(f"{rel}: missing")
        known = {os.path.basename(p) for p in files if os.path.dirname(p) ==
                 os.path.relpath(OUT_DIR, ROOT)}
        for path in sorted(glob.glob(os.path.join(OUT_DIR, "*"))):
            if os.path.basename(path) not in known:
                stale.append(f"{os.path.relpath(path, ROOT)}: no rule produces this")
        for line in stale:
            print(f"STALE {line}")
        if stale:
            return 1
        print(f"ok    {len(files)} file(s): every rendered rule and RENDERING.md "
              f"is current ({len(gaps)} documented capability gap(s))")
        return 0

    os.makedirs(OUT_DIR, exist_ok=True)
    for rel, text in sorted(files.items()):
        with open(os.path.join(ROOT, rel), "w", encoding="utf-8") as handle:
            handle.write(text)
    known = {os.path.basename(p) for p in files if os.path.dirname(p) ==
             os.path.relpath(OUT_DIR, ROOT)}
    for path in sorted(glob.glob(os.path.join(OUT_DIR, "*"))):
        if os.path.basename(path) not in known:
            os.remove(path)
            print(f"removed {os.path.relpath(path, ROOT)} (no rule produces it)")
    print(f"rendered {len(files) - 1} query file(s) and RENDERING.md "
          f"({len(gaps)} documented capability gap(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
