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
    directory = os.path.join(PACK, "sigma")
    return sorted(
        os.path.join(directory, name)
        for name in os.listdir(directory)
        if name.endswith((".yml", ".yaml"))
    )


def compile_all():
    return {path: yara.compile(filepath=path) for path in rule_files()}


@pytest.mark.parametrize("path", rule_files(), ids=os.path.basename)
def test_every_rule_file_compiles(path):
    yara.compile(filepath=path)


@pytest.mark.parametrize("path", sigma_files(), ids=os.path.basename)
def test_every_sigma_rule_has_the_fields_sigma_requires(path):
    doc = yaml.safe_load(open(path, encoding="utf-8"))
    assert isinstance(doc, dict), "a Sigma file is one YAML document"
    for field in ("title", "id", "status", "level", "description", "logsource",
                  "detection", "falsepositives", "tags"):
        assert field in doc, f"{field} is missing"
    assert "condition" in doc["detection"], "a detection without a condition is prose"
    assert isinstance(doc["falsepositives"], list), "falsepositives must be a list"
    assert len(str(doc["id"]).split("-")) == 5, "the id must be UUID-shaped"
    assert doc["level"] in {"informational", "low", "medium", "high", "critical"}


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
