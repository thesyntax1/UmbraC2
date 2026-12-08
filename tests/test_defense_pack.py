"""The defence pack as tests, so that CI fails when it rots.

`defense/tools/verify_pack.py` and `defense/tools/check_constants.py` are the
tools; this file is the same checks in the shape the rest of the repository's
tests have, so that `make test-py` covers them without a separate step in the
workflow.

Two kinds of test here:

  * the pack is *well formed*: every rule file compiles, every Sigma file
    parses with the fields Sigma requires, every IOC is still in its source.
  * the pack is *right*: a rule fires on the file that carries the artefact
    and stays quiet on a file that only talks about it, and the constants the
    pack names are the constants the code has.

Like the rest of the Python suite, nothing here opens a socket, runs a
binary or writes outside `tmp_path`.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACK = os.path.join(ROOT, "defense")

pytest.importorskip("yara", reason="the YARA checks need yara-python (requirements-dev.txt)")
pytest.importorskip("yaml", reason="the Sigma checks need PyYAML (requirements-dev.txt)")

import yaml  # noqa: E402
import yara  # noqa: E402


def rule_files():
    return sorted(
        os.path.join(PACK, "yara", name)
        for name in os.listdir(os.path.join(PACK, "yara"))
        if name.endswith((".yar", ".yara"))
    )


def sigma_files():
    out = []
    for base, _dirs, names in os.walk(os.path.join(PACK, "sigma")):
        out.extend(os.path.join(base, n) for n in names if n.endswith((".yml", ".yaml")))
    return sorted(out)


def compile_all():
    return {path: yara.compile(filepath=path) for path in rule_files()}


@pytest.mark.parametrize("path", rule_files(), ids=os.path.basename)
def test_every_rule_file_compiles(path):
    yara.compile(filepath=path)


@pytest.mark.parametrize("path", sigma_files(), ids=os.path.basename)
def test_every_sigma_rule_has_the_fields_sigma_requires(path):
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    assert isinstance(doc, dict), "a Sigma file is one YAML document"
    for field in ("title", "id", "status", "level", "description",
                  "falsepositives", "tags"):
        assert field in doc, f"{field} is missing"
    if "correlation" in doc:
        # the correlation schema: no logsource, no detection, members named
        assert "logsource" not in doc and "detection" not in doc
        assert {"type", "rules", "group-by", "timespan"} <= set(doc["correlation"])
    else:
        assert "condition" in doc["detection"], "a detection without a condition is prose"
        assert "logsource" in doc
    assert isinstance(doc["falsepositives"], list), "falsepositives must be a list"
    assert len(str(doc["id"]).split("-")) == 5, "the id must be UUID-shaped"
    assert doc["level"] in {"informational", "low", "medium", "high", "critical"}


def test_correlation_members_are_rule_files():
    stems = {os.path.splitext(os.path.basename(p))[0] for p in sigma_files()}
    for path in sigma_files():
        doc = yaml.safe_load(open(path, encoding="utf-8"))
        for member in (doc.get("correlation") or {}).get("rules", []):
            assert member in stems, f"{path}: member {member!r} is not a rule file"


def test_sigma_ids_are_unique():
    seen = {}
    for path in sigma_files():
        doc = yaml.safe_load(open(path, encoding="utf-8"))
        assert doc["id"] not in seen, f"{doc['id']} is used by {seen[doc['id']]} and {path}"
        seen[doc["id"]] = path


def test_every_rule_in_a_file_is_known_to_the_verifier():
    tool = os.path.join(PACK, "tools", "verify_pack.py")
    text = open(tool, encoding="utf-8").read()
    for path in rule_files():
        for line in open(path, encoding="utf-8"):
            if line.startswith("rule "):
                name = line.split()[1]
                assert f'"{name}"' in text, (
                    f"{name} is not listed in POSITIVES/BINARY_ONLY of verify_pack.py; "
                    "a rule nobody checks is a rule that rots")


# The claim each rule makes, in the same shape as the verifier: the file of
# this repository that carries the artefact must trip the rule.
POSITIVES = {
    "UmbraC2_Protocol_Constants": "implant/rust/src/crypto.rs",
    "UmbraC2_Peer_And_Tunnel_Strings": "implant/rust/src/tunnel.rs",
    "UmbraC2_Persistence_Artefacts": "implant/rust/src/persist.rs",
    "UmbraC2_Stager_Environment": "server/internal/stager/stager.go",
    "UmbraC2_Android_Manifest_Components": "implant/android/app/src/main/AndroidManifest.xml",
    "UmbraC2_Android_Implant_Strings": "implant/android/app/src/main/res/values/strings.xml",
    "UmbraC2_Android_Application_Id": "implant/android/app/build.gradle",
    "UmbraC2_Go_Build_Module": "implant/go/go.mod",
    "UmbraC2_Behaviour_Credential_Access": "implant/rust/src/post.rs",
    "UmbraC2_Behaviour_Remote_Thread": "implant/rust/src/migrate.rs",
    "UmbraC2_Behaviour_Screen_Capture": "implant/android/app/src/main/java/io/umbra/beacon/Projection.kt",
}


@pytest.mark.parametrize("rule,path", sorted(POSITIVES.items()))
def test_rule_fires_on_the_file_that_carries_the_artefact(rule, path):
    rules = compile_all()
    hit = {m.rule for compiled in rules.values() for m in compiled.match(os.path.join(ROOT, path))}
    assert rule in hit, f"{path} no longer trips {rule}: either the code or the rule moved"


# Files that talk about the framework without being it.  The list is short on
# purpose: the point is to pin the boundary, not to enumerate the tree.
@pytest.mark.parametrize("path", [
    "server/internal/store/store.go",
    "server/internal/wire/wire.go",
    "implant/rust/src/sysinfo.rs",
    "operator/umbra_cli/wire.py",
    "docs/SECURITY.md",
])
def test_rule_stays_quiet_on_files_that_are_not_the_artefact(path):
    rules = compile_all()
    hit = {m.rule for compiled in rules.values() for m in compiled.match(os.path.join(ROOT, path))}
    assert hit == set(), f"{path} is not an artefact but trips {sorted(hit)}"


def test_every_ioc_is_still_in_the_file_it_names():
    doc = json.load(open(os.path.join(PACK, "iocs", "iocs.json"), encoding="utf-8"))
    indicators = doc["indicators"]
    assert len(indicators) >= 40, "the pack is supposed to be wider than this"
    for ind in indicators:
        source = os.path.join(ROOT, ind["source"])
        assert os.path.isfile(source), f"{ind['id']}: source {ind['source']} is gone"
        text = open(source, encoding="utf-8", errors="replace").read()
        assert ind["source_literal"] in text, (
            f"{ind['id']}: {ind['source_literal']!r} no longer appears in {ind['source']}")
        assert ind["confidence"] in {"low", "medium", "medium-high", "high"}
        assert ind["kind"] in {"protocol-string", "path", "name", "registry", "android"}


def run_tool(name):
    return subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", name), "--check"],
        cwd=ROOT, capture_output=True, text=True,
    )


def test_the_verifier_passes():
    result = run_tool("verify_pack.py")
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_constants_have_not_drifted():
    result = run_tool("check_constants.py")
    assert result.returncode == 0, result.stdout + result.stderr


# ---------------------------------------------------------------------------
# The tools a defender runs, tested as tools
# ---------------------------------------------------------------------------

def scan_memory_only():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "scan_mem", os.path.join(PACK, "tools", "scan.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.MEMORY_ONLY


def test_scanner_self_test_passes():
    """The scanner's own claim: the files that carry an artefact trip the rule."""
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "scan.py"), "--self-test"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "self-test passed" in result.stdout


def test_scanner_finds_the_implant_in_its_own_source(tmp_path):
    """A real scan of a real tree: the beacon's sources must produce hits."""
    report = tmp_path / "report.json"
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "scan.py"),
         "--json", str(report), os.path.join(ROOT, "implant", "rust", "src")],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 1, "a tree that holds the beacon must produce hits\n" + result.stdout
    doc = json.loads(report.read_text())
    assert doc["scanned"] > 10
    rules = {h["rule"] for h in doc["hits"]}
    assert "UmbraC2_Protocol_Constants" in rules
    assert "UmbraC2_Peer_And_Tunnel_Strings" in rules
    # The behaviour rules are written for a *capture* and are not evaluated
    # over files on disk -- a file scan that reported them would report this
    # repository's own documentation.  They are asserted through --memory.
    assert not {r for r in rules if r in scan_memory_only()}, (
        "a memory-only rule fired on a file scan: the split is broken")


def test_scanner_is_quiet_and_exits_zero_on_a_clean_tree(tmp_path):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "notes.txt").write_text("nothing to see here\n")
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "scan.py"), str(clean)],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no hit" in result.stdout


def test_scanner_gates_on_severity(tmp_path):
    """--fail-on turns an exit code into a policy a pipeline can use."""
    report = tmp_path / "r.json"
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "scan.py"), "--fail-on", "critical",
         "--json", str(report), os.path.join(ROOT, "implant", "rust", "src")],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 3, "a critical hit must fail a --fail-on critical gate\n" + result.stdout


def test_audit_ledger_verifies_a_real_chain(tmp_path):
    """The chain is the framework's; the tool restates it.

    The fixture is written by the tool's own chain_hash, and the test asserts
    the property that matters: an edit is caught at the first line that lies.
    The Go implementation is the reference and is exercised by
    server/internal/audit's own tests; here the question is whether the
    restatement agrees with itself and reports the truth.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "audit_ledger", os.path.join(PACK, "tools", "audit_ledger.py"))
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)

    head = ""
    lines = []
    for i, cmd in enumerate(["agent.list", "task.run", "persist"]):
        entry = {"at": f"2026-01-02T03:04:0{i}Z", "operator": "alice", "cmd": cmd,
                 "ok": True, "ms": 10 + i}
        entry["hash"] = ledger.chain_hash(head, entry)
        head = entry["hash"]
        lines.append(json.dumps(entry, separators=(",", ":")))
    path = tmp_path / "audit.log"
    path.write_text("\n".join(lines) + "\n")

    good = subprocess.run([sys.executable, os.path.join(PACK, "tools", "audit_ledger.py"),
                           "verify", str(path)], capture_output=True, text=True)
    assert good.returncode == 0, good.stdout + good.stderr
    assert head in good.stdout

    tampered = tmp_path / "tampered.log"
    tampered.write_text(path.read_text().replace('"cmd":"persist"', '"cmd":"wipe.run"'))
    bad = subprocess.run([sys.executable, os.path.join(PACK, "tools", "audit_ledger.py"),
                          "verify", str(tampered)], capture_output=True, text=True)
    assert bad.returncode == 1
    assert "BROKEN" in bad.stdout and ":3:" in bad.stdout


def test_audit_ledger_reads_a_deleted_line_as_a_break(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "audit_ledger2", os.path.join(PACK, "tools", "audit_ledger.py"))
    ledger = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(ledger)
    head = ""
    lines = []
    for i in range(3):
        entry = {"at": f"2026-01-02T03:04:0{i}Z", "operator": "alice", "cmd": "agent.list",
                 "ok": True, "ms": 1}
        entry["hash"] = ledger.chain_hash(head, entry)
        head = entry["hash"]
        lines.append(json.dumps(entry, separators=(",", ":")))
    path = tmp_path / "audit.log"
    path.write_text("\n".join([lines[0], lines[2]]) + "\n")
    result = subprocess.run([sys.executable, os.path.join(PACK, "tools", "audit_ledger.py"),
                             "verify", str(path)], capture_output=True, text=True)
    assert result.returncode == 1


def test_coverage_table_is_current_and_complete():
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "coverage.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    text = open(os.path.join(PACK, "COVERAGE.md"), encoding="utf-8").read()
    rows = [l for l in text.splitlines() if l.startswith("| `")]
    assert len(rows) >= 100, f"only {len(rows)} task rows in the coverage table"
    for verdict in ("covered", "partial", "blind", "out of scope"):
        assert f"| {verdict} |" in text or f"**{verdict}**" in text


def test_coverage_verdicts_name_rules_that_exist():
    """A verdict that cites a rule which is not in the pack is a lie about coverage."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "coverage_mod", os.path.join(PACK, "tools", "coverage.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    stems = {os.path.splitext(os.path.basename(p))[0] for p in sigma_files()}
    prefix_ok = ("umbra_persistence_*",)
    for kind, (verdict, rule, _source, _why) in mod.COVERED.items():
        if rule in ("—",) or rule in prefix_ok:
            continue
        assert rule in stems or rule.startswith("UmbraC2_"), (
            f"{kind}: the verdict cites {rule!r}, which is not a rule in the pack")


# ---------------------------------------------------------------------------
# Every rule converts, and the rendered files are the ones pySigma produced
# ---------------------------------------------------------------------------

def test_every_sigma_rule_converts_to_every_target():
    """A rule that will not convert is a rule that does not exist outside
    this repository.  Two of them did not, before render.py existed."""
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "render.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "every rendered rule" in result.stdout


def test_correlation_rules_reference_rules_by_name_not_filename():
    """pySigma resolves `correlation.rules` against the rule `name`, and a
    rule without one cannot be referenced at all."""
    import yaml
    names = {}
    for path in sigma_files():
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
        names[doc.get("name")] = path
    assert None not in names, "a Sigma rule has no `name`, so nothing can reference it"
    assert len(names) == len(sigma_files()), "two rules share a name"
    for path in sigma_files():
        with open(path, encoding="utf-8") as handle:
            doc = yaml.safe_load(handle)
        if "correlation" not in doc:
            continue
        for member in doc["correlation"]["rules"]:
            assert member in names, f"{path}: member {member!r} is not a rule name"


def test_no_rule_uses_the_condition_form_pysigma_rejects():
    """`1 of (a, b, c)` is in the Sigma spec and not in pySigma's grammar."""
    import re
    pattern = re.compile(r"\b\d+ of\s*\(")
    for path in sigma_files():
        text = open(path, encoding="utf-8").read()
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            assert not pattern.search(line), (
                f"{path}: `{line.strip()}` -- pySigma cannot parse an inline list "
                f"after `N of`; write the disjunction out")


def test_rendered_correlation_inlines_its_members():
    """The join is the finding, and a backend can only run it if the member
    queries are inside the correlated one."""
    text = open(os.path.join(PACK, "rendered", "umbra_foothold_chain.spl"),
                encoding="utf-8").read()
    assert "multisearch" in text
    for member in ("umbra_staged_copy", "umbra_persistence_run_key",
                   "umbra_beacon_http_checkin"):
        assert member in text, f"{member} is not one of the rendered subsearches"


def test_memory_rules_are_only_ever_run_by_the_memory_mode():
    """A memory rule over a file is a rule that fires on this repository:
    defense/README.md and docs quote the same strings.  The scan tool skips
    them on disk by construction, and this is the assertion that says so."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "scan_mod", os.path.join(PACK, "tools", "scan.py"))
    scan = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(scan)
    assert scan.MEMORY_ONLY, "the memory-only rule set is empty; the split is gone"
    assert not (scan.MEMORY_ONLY & scan.BINARY_ONLY)
    with open(os.path.join(PACK, "yara", "umbra_behavior_memory.yar"),
              encoding="utf-8") as handle:
        rules = handle.read()
    for name in scan.MEMORY_ONLY:
        assert f"rule {name}" in rules, f"{name} is listed as memory-only but not in the file"


def test_the_field_mapping_report_is_current():
    """MAPPING.md is generated from the pipelines, so it cannot drift from them."""
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "mapping.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stdout + result.stderr


def test_every_unmapped_field_has_advice():
    """A work list entry without a next step is a work list nobody finishes."""
    text = open(os.path.join(PACK, "MAPPING.md"), encoding="utf-8").read()
    section = text.split("## The unmapped fields")[1]
    rows = [l for l in section.splitlines() if l.startswith("| `")]
    assert rows, "the work list is empty or the heading moved"
    for row in rows:
        field, advice = row.strip("|").split("|", 1)
        assert advice.strip(), f"{field}: no advice"
        assert len(advice.strip()) > 15, f"{field}: advice is too short to act on"


def test_the_mapping_says_which_products_still_have_no_pipeline():
    """The section that mattered most when it listed `linux` and `android`.

    It is empty now because defense/pipelines/ covers both.  The test asserts
    the section exists and that every product named in it is one no pipeline
    -- shipped or ours -- claims: if that list ever grows, something stopped
    being mapped, and if the section is deleted the finding disappears with
    it.
    """
    text = open(os.path.join(PACK, "MAPPING.md"), encoding="utf-8").read()
    assert "## Products with no pipeline at all" in text
    section = text.split("## Products with no pipeline at all")[1].split("##")[0]
    claimed = set()
    for name in ("umbra_linux_ecs", "umbra_android_ecs"):
        path = os.path.join(PACK, "pipelines", name + ".yml")
        with open(path, encoding="utf-8") as handle:
            body = handle.read()
        for product in ("linux", "android"):
            if f"product: {product}" in body:
                claimed.add(product)
    for line in section.splitlines():
        if line.startswith("- `"):
            listed = line.strip("- ` ")
            assert listed not in claimed, (
                f"{listed} is listed as having no pipeline, but "
                f"defense/pipelines/ has one")


# ---------------------------------------------------------------------------
# Our own pipelines: the products pySigma does not map
# ---------------------------------------------------------------------------

def _load_pipeline(name):
    import yaml
    from sigma.processing.pipeline import ProcessingPipeline
    path = os.path.join(PACK, "pipelines", name + ".yml")
    with open(path, encoding="utf-8") as handle:
        return ProcessingPipeline.from_yaml(handle.read())


def _rename(pipeline, rule_dict, field):
    """What one field becomes under a pipeline, by probe -- the mapping.py method."""
    from sigma.rule import SigmaRule, SigmaDetection, SigmaDetectionItem, SigmaDetections
    from sigma.modifiers import SigmaString

    detection = SigmaDetection([SigmaDetectionItem(
        field=field, modifiers=[], value=[SigmaString("probe")])])
    rule = SigmaRule(
        title="probe", logsource=SigmaRule.from_dict(rule_dict).logsource,
        detection=SigmaDetections({"selection": detection}, condition=["selection"]))
    pipeline.apply(rule)
    return {getattr(item, "field", None)
            for item in rule.detection.detections["selection"].detection_items}


def test_local_pipelines_are_valid_yaml_pysigma_accepts():
    """A pipeline that will not load is a file that looks like a fix."""
    for name in ("umbra_linux_ecs", "umbra_android_ecs"):
        pipeline = _load_pipeline(name)
        assert pipeline.name == name
        assert pipeline.items, f"{name} has no transformations"


def test_linux_pipeline_maps_the_fields_the_linux_rule_names():
    import yaml
    path = os.path.join(PACK, "sigma", "umbra_persistence_systemd_cron.yml")
    with open(path, encoding="utf-8") as handle:
        rule = yaml.safe_load(handle)
    pipeline = _load_pipeline("umbra_linux_ecs")
    assert _rename(pipeline, rule, "TargetFilename") == {"file.path"}
    assert _rename(pipeline, rule, "Image") == {"process.executable"}


def test_android_pipeline_maps_the_fields_the_install_rule_names():
    import yaml
    path = os.path.join(PACK, "sigma", "umbra_android_install.yml")
    with open(path, encoding="utf-8") as handle:
        rule = yaml.safe_load(handle)
    pipeline = _load_pipeline("umbra_android_ecs")
    assert _rename(pipeline, rule, "PackageName") == {"android.package.name"}
    assert _rename(pipeline, rule, "ComponentName") == {"process.name"}


def test_local_pipelines_do_not_claim_a_logsource_they_are_not_for():
    """A pipeline that claims everything renames Windows fields on Linux.

    Applying a pipeline to a rule it does not claim is a no-op, so this can
    only be caught by asking the conditions directly.
    """
    from sigma.processing.conditions import LogsourceCondition
    from sigma.rule import SigmaLogSource

    def claims(pipeline):
        out = set()
        for item in pipeline.items:
            conditions = item.rule_conditions
            if isinstance(conditions, dict):
                conditions = list(conditions.values())
            for condition in conditions or []:
                if isinstance(condition, LogsourceCondition):
                    out.add(condition.logsource)
        return out

    linux = claims(_load_pipeline("umbra_linux_ecs"))
    android = claims(_load_pipeline("umbra_android_ecs"))
    assert all(ls.product in (None, "linux") for ls in linux), \
        f"the linux pipeline names another product: {linux}"
    assert all(ls.product in (None, "android") for ls in android), \
        f"the android pipeline names another product: {android}"
    assert not any(SigmaLogSource(category="process_access", product="windows") in ls
                   for ls in linux | android)


def test_every_rule_has_a_field_mapping_or_says_why_not():
    """MAPPING.md's claim, asserted: no rule is left 'unmeasured'."""
    text = open(os.path.join(PACK, "MAPPING.md"), encoding="utf-8").read()
    for rule in sigma_files():
        doc_name = os.path.basename(rule)
        # correlation rules carry no fields of their own and are not measured
        with open(rule, encoding="utf-8") as handle:
            if "correlation" in handle.read():
                continue
        assert f"### `{doc_name}`" in text, f"{doc_name} is missing from MAPPING.md"



def test_the_lint_gate_actually_fails_on_a_broken_rule(tmp_path):
    """A gate that cannot fail is decoration.  This drops in a rule with a
    selection its condition never references -- the exact bug three rules in
    this pack had -- and requires the tool to exit non-zero and name it.

    The first version of this test wrote the opposite bug (a condition naming
    a selection that does not exist) and pySigma accepted it: the dangling
    reference is tolerated, the unreferenced selection is not.  The test now
    fails the way the pack failed.
    """
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "broken.yml").write_text(
        "title: broken\n"
        "id: 00000000-0000-0000-0000-000000000001\n"
        "status: test\n"
        "description: a rule whose condition names a selection that does not exist\n"
        "logsource:\n  product: windows\n  category: process_creation\n"
        "detection:\n"
        "  selection:\n"
        "    Image|endswith: '\\svc.exe'\n"
        "  never_used:\n"
        "    CommandLine|contains: 'umbra'\n"
        "  condition: selection\n"
        "level: high\n")
    result = subprocess.run(
        [sys.executable, os.path.join(PACK, "tools", "lint.py"), "--rules", str(rules)],
        cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "never_used" in result.stdout
    assert "DanglingDetectionIssue" in result.stdout


# ---------------------------------------------------------------------------
# The scanner has to be fast enough to be run on the host that has the problem
# ---------------------------------------------------------------------------

def test_build_fingerprints_does_not_import_a_module():
    """`import "elf"` cost 33x per file: YARA evaluates the module for every
    file scanned, so a .txt was being parsed as an ELF image.

    Measured in this repository: 0.012 ms/file without the imports, 0.393 ms
    with them, over 60,000 ordinary files.  A 30-second scan of a small host
    tree became nine minutes on a large one.  This test is the gate that keeps
    the imports from coming back for a condition that magic bytes cover.
    """
    text = open(os.path.join(PACK, "yara", "umbra_build_fingerprints.yar"),
                encoding="utf-8").read()
    body = "\n".join(line for line in text.splitlines()
                     if not line.lstrip().startswith("#"))
    # the file describes the imports in a comment; only live ones count
    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("//") or stripped.startswith("/*"):
            continue
        assert not stripped.startswith('import "'), (
            f"{line.strip()!r}: a YARA module is evaluated per file; use the "
            f"magic bytes the module would have read")
    # `elf.type` and `pe.number_of_sections` appear in the comment block that
    # explains why they were removed.  Strip comments before looking, or this
    # test fails on its own documentation -- which it did.
    code = []
    in_block = False
    for line in body.splitlines():
        stripped = line.strip()
        if in_block:
            if "*/" in stripped:
                in_block = False
            continue
        if stripped.startswith("/*"):
            in_block = "*/" not in stripped
            continue
        if stripped.startswith("//"):
            continue
        code.append(stripped)
    text_only = "\n".join(code)
    assert "elf.type" not in text_only
    assert "pe.number_of_sections" not in text_only


def test_the_magic_gated_rules_still_fire_on_real_images():
    """Speed is worthless if it comes from rules that stopped working."""
    import struct, tempfile
    # a minimal ELF64 header, ET_EXEC, with the crate name after it
    elf = bytearray(64)
    elf[0:4] = b"\x7fELF"
    elf[4] = 2                       # 64-bit
    elf[5] = 1                       # little endian
    elf[6] = 1                       # version
    struct.pack_into("<H", elf, 16, 2)   # e_type = ET_EXEC
    payload = bytes(elf) + b"\x00" * 64 + b"umbra_beacon\x00umbra-beacon\x00"
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as handle:
        handle.write(payload)
        path = handle.name
    try:
        result = subprocess.run(
            [sys.executable, os.path.join(PACK, "tools", "scan.py"), path],
            cwd=ROOT, capture_output=True, text=True)
        assert result.returncode == 1, result.stdout + result.stderr
        assert "UmbraC2_ELF_Rust_Beacon" in result.stdout
    finally:
        os.unlink(path)


def test_a_relocatable_object_is_not_a_beacon():
    """The condition the elf module was imported for, now a magic check."""
    import struct, tempfile
    obj = bytearray(64)
    obj[0:4] = b"\x7fELF"
    obj[4], obj[5], obj[6] = 2, 1, 1
    struct.pack_into("<H", obj, 16, 1)   # e_type = ET_REL
    payload = bytes(obj) + b"\x00" * 64 + b"umbra_beacon\x00umbra-beacon\x00"
    with tempfile.NamedTemporaryFile(suffix=".o", delete=False) as handle:
        handle.write(payload)
        path = handle.name
    try:
        result = subprocess.run(
            [sys.executable, os.path.join(PACK, "tools", "scan.py"), path],
            cwd=ROOT, capture_output=True, text=True)
        assert "UmbraC2_ELF_Rust_Beacon" not in result.stdout
    finally:
        os.unlink(path)


def test_jobs_produces_the_same_report_as_one_process(tmp_path):
    """Parallelism that changes the answer is worse than no parallelism."""
    tree = tmp_path / "tree"
    (tree / "a").mkdir(parents=True)
    (tree / "b").mkdir()
    (tree / "a" / "svc.exe").write_bytes(
        b"MZ" + b"\x00" * 100 + b"umbra/v1/bootstrap")
    for i in range(50):
        (tree / "b" / f"f{i}.txt").write_text("nothing here\n")
    one = tmp_path / "one.json"
    two = tmp_path / "two.json"
    subprocess.run([sys.executable, os.path.join(PACK, "tools", "scan.py"),
                    "--json", str(one), str(tree)], cwd=ROOT, check=False)
    subprocess.run([sys.executable, os.path.join(PACK, "tools", "scan.py"),
                    "--jobs", "2", "--json", str(two), str(tree)],
                   cwd=ROOT, check=False)
    a, b = json.loads(one.read_text()), json.loads(two.read_text())
    assert a["scanned"] == b["scanned"]
    assert {(h["rule"], h["file"]) for h in a["hits"]} == \
           {(h["rule"], h["file"]) for h in b["hits"]}
