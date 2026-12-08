"""The defence half of the console: the detection pack, exposed for a browser.

The C2 half talks to a running server over the operator protocol.  This half
reads files that are already in the repository, which is why it works with no
engagement, no token and no beacon: a defender who wants to know whether the
pack covers a technique should not have to stand up a C2 to find out.

Everything here returns JSON-able data and nothing here writes.  The two
tools that do write -- `render.py --write`, `mapping.py --write` -- are run
from the console, not from the browser, because generated files belong to the
commit that changed the rule.
"""

from __future__ import annotations

import io
import json
import os
import re
import sys
from contextlib import redirect_stdout
from typing import Any, Dict, List, Optional

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACK = os.path.join(ROOT, "defense")
IOCS = os.path.join(PACK, "iocs", "iocs.json")

sys.path.insert(0, os.path.join(PACK, "tools"))


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

RULE_DIRS = ("sigma", os.path.join("sigma", "correlation"), "yara")


def _yara_rules(path: str) -> List[Dict[str, Any]]:
    """The rule headers of a YARA file: name, tags, meta, condition, line."""
    out: List[Dict[str, Any]] = []
    text = open(path, encoding="utf-8").read()
    # `rule Name : tag1 tag2 { meta: ... condition: ... }` -- the condition is
    # everything between the `condition:` keyword and the closing brace of the
    # rule, which is enough to show and not enough to mis-parse a string.
    for match in re.finditer(r"^rule\s+(\w+)\s*(?::\s*([\w\s]+))?\{(.*?)^\}",
                             text, re.S | re.M):
        name, tags, body = match.group(1), (match.group(2) or "").split(), match.group(3)
        meta: Dict[str, str] = {}
        meta_block = re.search(r"meta:\s*(.*?)(?:\n\s*(?:strings|condition):)", body, re.S)
        if meta_block:
            for line in meta_block.group(1).splitlines():
                m = re.match(r'\s*(\w+)\s*=\s*"?(.*?)"?\s*$', line)
                if m:
                    meta[m.group(1)] = m.group(2)
        cond = re.search(r"condition:\s*(.*)$", body, re.S)
        line = text[:match.start()].count("\n") + 1
        out.append({
            "name": name,
            "tags": tags,
            "meta": meta,
            "condition": " ".join((cond.group(1) if cond else "").split()),
            "file": os.path.relpath(path, ROOT),
            "line": line,
        })
    return out


def _sigma_rule(path: str) -> Optional[Dict[str, Any]]:
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    if not isinstance(doc, dict):
        return None
    detection = doc.get("detection") or {}
    selections = {k: v for k, v in detection.items() if k != "condition"}
    return {
        "name": doc.get("name") or doc.get("title") or os.path.basename(path),
        "title": doc.get("title", ""),
        "id": str(doc.get("id", "")),
        "status": doc.get("status", ""),
        "level": doc.get("level", ""),
        "description": doc.get("description", ""),
        "logsource": doc.get("logsource") or {},
        "tags": doc.get("tags") or [],
        "falsepositives": doc.get("falsepositives") or [],
        "fields": doc.get("fields") or [],
        "condition": (detection.get("condition") or []),
        "selections": selections,
        "correlation": doc.get("correlation"),
        "file": os.path.relpath(path, ROOT),
        "kind": "correlation" if doc.get("correlation") else "single",
    }


def rules() -> Dict[str, Any]:
    """Every rule in the pack, with enough of it to read and to search."""
    sigma: List[Dict[str, Any]] = []
    for sub in ("sigma", os.path.join("sigma", "correlation")):
        directory = os.path.join(PACK, sub)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.endswith((".yml", ".yaml")):
                rule = _sigma_rule(os.path.join(directory, name))
                if rule:
                    sigma.append(rule)
    yara: List[Dict[str, Any]] = []
    ydir = os.path.join(PACK, "yara")
    if os.path.isdir(ydir):
        for name in sorted(os.listdir(ydir)):
            if name.endswith(".yar"):
                for rule in _yara_rules(os.path.join(ydir, name)):
                    rule["file"] = os.path.relpath(os.path.join(ydir, name), ROOT)
                    yara.append(rule)
    levels = {}
    for rule in sigma:
        levels[rule["level"] or "unrated"] = levels.get(rule["level"] or "unrated", 0) + 1
    return {
        "sigma": sigma,
        "yara": yara,
        "counts": {
            "sigma": len(sigma),
            "yara": len(yara),
            "correlation": sum(1 for r in sigma if r["kind"] == "correlation"),
            "by_level": levels,
            "tags": sorted({t for r in sigma for t in r["tags"]}),
        },
    }


# ---------------------------------------------------------------------------
# Indicators
# ---------------------------------------------------------------------------

def iocs() -> Dict[str, Any]:
    data = json.load(open(IOCS, encoding="utf-8"))
    kinds: Dict[str, int] = {}
    confidence: Dict[str, int] = {}
    for item in data["indicators"]:
        kinds[item["kind"]] = kinds.get(item["kind"], 0) + 1
        confidence[item["confidence"]] = confidence.get(item["confidence"], 0) + 1
    return {
        "schema": data.get("schema"),
        "generated_by": data.get("generated_by"),
        "verified_on": data.get("verified_on"),
        "source_revision": data.get("source_revision"),
        "indicators": data["indicators"],
        "excluded_on_purpose": data.get("excluded_on_purpose", []),
        "kinds": data.get("indicator_kinds", []),
        "counts": {"total": len(data["indicators"]), "by_kind": kinds,
                   "by_confidence": confidence},
    }


# ---------------------------------------------------------------------------
# Tool runs: the same modules the command line uses
# ---------------------------------------------------------------------------

def run_tool(name: str, argv: List[str], _main=None) -> Dict[str, Any]:
    """Run one of the pack's tools in-process and capture what it said.

    In-process rather than a subprocess because these tools are imported by
    the tests anyway; the output is captured rather than streamed because a
    browser wants the finished answer, and the exit code is returned with it
    so the page can say pass or fail without parsing prose.
    """
    import importlib
    import inspect
    tool = importlib.import_module(name)
    entry = _main or getattr(tool, "main", None)
    buf = io.StringIO()
    code = 0
    try:
        with redirect_stdout(buf):
            if entry is None:
                code = 2
            elif len(inspect.signature(entry).parameters) == 0:
                # The pack's tools are scripts: their main() reads sys.argv,
                # so the only way to call one with arguments is to present
                # the argv it would have seen.  Restoring it matters -- the
                # console keeps running in the same process.
                saved = sys.argv
                sys.argv = [name] + list(argv)
                try:
                    code = entry()
                finally:
                    sys.argv = saved
            else:
                code = entry(list(argv))
    except SystemExit as exc:                 # argparse's --help and --list
        code = int(exc.code or 0)
    return {"tool": name, "argv": argv, "exit": code, "output": buf.getvalue()}


GATES = {
    "lint": ("lint", []),
    "verify": ("verify_pack", ["--check"]),
    "constants": ("check_constants", ["--check"]),
    "coverage": ("coverage", ["--check"]),
    "render": ("render", ["--check"]),
    "mapping": ("mapping", ["--check"]),
    "self-test": ("scan", ["--self-test"]),
}


def gate(name: str) -> Dict[str, Any]:
    if name not in GATES:
        raise KeyError(name)
    module, argv = GATES[name]
    result = run_tool(module, list(argv))
    result["name"] = name
    result["ok"] = result["exit"] == 0
    return result


def gates() -> Dict[str, Any]:
    out = []
    for name in GATES:
        try:
            out.append(gate(name))
        except Exception as exc:              # noqa: BLE001 - one broken gate must not hide the rest
            out.append({"name": name, "ok": False, "exit": -1,
                        "output": f"{type(exc).__name__}: {exc}"})
    return {"gates": out, "ok": all(g["ok"] for g in out),
            "passed": sum(1 for g in out if g["ok"]), "total": len(out)}


# ---------------------------------------------------------------------------
# The documents: coverage, telemetry, mapping, rendering
# ---------------------------------------------------------------------------

def _markdown_table(text: str) -> List[Dict[str, str]]:
    """The rows of every markdown table in a document, by header."""
    rows: List[Dict[str, str]] = []
    header: List[str] = []
    for line in text.splitlines():
        if not line.strip().startswith("|"):
            header = []
            continue
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if not header:
            header = cells
            continue
        if set("".join(cells)) <= set("-: "):
            continue
        if len(cells) == len(header):
            rows.append({h: c for h, c in zip(header, cells)})
    return rows


def coverage() -> Dict[str, Any]:
    path = os.path.join(PACK, "COVERAGE.md")
    text = open(path, encoding="utf-8").read()
    rows = _markdown_table(text)
    # COVERAGE.md has two tables: the summary, whose header is `verdict`, and
    # the per-kind one, whose header is `task kind`.  Counting both counted
    # "23" as a verdict and reported 113 rows for 108 kinds, so they are kept
    # apart here.
    per_kind = [r for r in rows if "task kind" in r]
    summary = [r for r in rows if "verdict" in r and "task kind" not in r]
    verdicts: Dict[str, int] = {}
    for row in per_kind:
        verdicts[row["verdict"]] = verdicts.get(row["verdict"], 0) + 1
    return {"file": os.path.relpath(path, ROOT), "rows": per_kind,
            "summary": summary, "counts": verdicts, "total": len(per_kind)}


def telemetry() -> Dict[str, Any]:
    path = os.path.join(PACK, "telemetry", "telemetry-map.md")
    text = open(path, encoding="utf-8").read()
    return {"file": os.path.relpath(path, ROOT), "text": text,
            "rows": _markdown_table(text)}


def mapping() -> Dict[str, Any]:
    path = os.path.join(PACK, "MAPPING.md")
    text = open(path, encoding="utf-8").read()
    return {"file": os.path.relpath(path, ROOT), "text": text,
            "rows": _markdown_table(text)}


def rendering() -> Dict[str, Any]:
    """The rendered queries themselves, so the page can show the query and not a link."""
    path = os.path.join(PACK, "RENDERING.md")
    directory = os.path.join(PACK, "rendered")
    queries: Dict[str, Dict[str, str]] = {}
    if os.path.isdir(directory):
        for name in sorted(os.listdir(directory)):
            stem, _, ext = name.rpartition(".")
            if stem:
                queries.setdefault(stem, {})[ext] = open(
                    os.path.join(directory, name), encoding="utf-8").read()
    return {"file": os.path.relpath(path, ROOT),
            "docs": open(path, encoding="utf-8").read(),
            "queries": queries, "targets": sorted({e for q in queries.values() for e in q})}


# ---------------------------------------------------------------------------
# Scanning
# ---------------------------------------------------------------------------

def scan(paths: List[str], follow: bool = False, max_size: int = 64 * 1024 * 1024,
         only: str = "") -> Dict[str, Any]:
    """The scanner, called the way its own main() calls it.

    The page gets the same numbers the command line prints: files walked,
    hits, the rule and level of each, and the files that could not be read.
    """
    import yara
    import scan as scanmod

    rules = scanmod.load_rules(yara, only or None)
    hits: List[Dict[str, Any]] = []
    problems: List[str] = []
    scanned = 0
    for path in scanmod.walk(paths, follow, max_size, False):
        scanned += 1
        file_hits, problem = scanmod.scan_file(rules, path)
        hits.extend(file_hits)
        if problem:
            problems.append(problem)
    hits.sort(key=lambda h: (-{"critical": 4, "high": 3, "medium": 2, "low": 1}.get(
        h.get("level", ""), 0), h.get("rule", ""), h.get("file", "")))
    return {"scanned": scanned, "hits": hits, "problems": problems,
            "by_rule": _count(hits, "rule"), "by_level": _count(hits, "level")}


def _count(rows: List[Dict[str, Any]], key: str) -> Dict[str, int]:
    out: Dict[str, int] = {}
    for row in rows:
        out[str(row.get(key, ""))] = out.get(str(row.get(key, "")), 0) + 1
    return out


def ledger(path: str) -> Dict[str, Any]:
    """Verify a seized audit ledger without reading it first."""
    import audit_ledger
    return {"path": path, **run_tool("audit_ledger", ["verify", path])}
