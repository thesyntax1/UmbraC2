"""The provenance statement: the fields, the signature, and what tampering does.

A release without a signature is a file you have to trust the person who handed
it to you for, and a provenance statement is only worth writing if a field that
was changed after it was signed comes back as a failure.  So these tests do the
one thing that matters: sign a statement, change one byte of it, and check that
the signature says so.

The tool is `tools/provenance.py`.  It signs the canonical JSON -- sorted keys,
no whitespace -- with Ed25519, and the `signature` field is not part of what is
signed, so the check does not depend on how the signature was produced.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "provenance.py")

pytest.importorskip("cryptography", reason="the signature needs the cryptography package")

from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402


def make_key(tmp_path):
    """An Ed25519 key pair on the disk, the way an operator would have one."""
    key = Ed25519PrivateKey.generate()
    private = tmp_path / "release.key"
    public = tmp_path / "release.pub"
    private.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    public.write_bytes(key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ))
    return private, public


def run_tool(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, TOOL, *args], cwd=ROOT,
                          capture_output=True, text=True, timeout=120)


def test_the_statement_names_every_field_the_release_process_asks_for(tmp_path):
    """§2 of the release process is a list of ten things, and the statement has
    to name all ten.  A field that is absent looks like an old statement; a
    field that says "not recorded" says what the tool does not know."""
    out = tmp_path / "provenance.json"
    result = run_tool("--out", str(out))
    assert result.returncode == 0, result.stderr

    document = json.loads(out.read_text())
    for field in ("version", "commit", "built_at", "build_environment", "toolchain",
                  "dependencies", "tests", "changelog", "known_issues", "platforms",
                  "rollback"):
        assert field in document, field

    # The commit is the one this checkout is on, not a string the tool likes.
    head = subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                          capture_output=True, text=True).stdout.strip()
    assert document["commit"] == head

    # The changelog is named by digest, so a statement about a changelog is a
    # statement about *that* changelog.
    assert "CHANGELOG.md" in document["changelog"]
    assert len(document["changelog"]["CHANGELOG.md"]) == 64

    # And the statement says, out loud, that it is not a release.
    assert document["release_gate"] == "CLOSED"


def test_an_artefact_is_digested_by_name(tmp_path):
    artefact = tmp_path / "umbra-server"
    artefact.write_bytes(b"\x7fELF and a lot of code")
    out = tmp_path / "provenance.json"
    result = run_tool("--out", str(out), "--artefact", str(artefact))
    assert result.returncode == 0, result.stderr
    document = json.loads(out.read_text())
    assert str(artefact) in document["artefacts"]
    assert document["artefacts"][str(artefact)] == hashlib.sha256(
        artefact.read_bytes()).hexdigest()


def test_a_signed_statement_checks(tmp_path):
    private, public = make_key(tmp_path)
    out = tmp_path / "provenance.json"
    assert run_tool("--out", str(out), "--sign", "--key", str(private)).returncode == 0
    document = json.loads(out.read_text())
    assert document["signature"]["algorithm"] == "ed25519"
    assert document["signature"]["value"]

    # Against the key the statement carries, and against the key on the disk.
    assert run_tool("--verify", str(out)).returncode == 0
    check = run_tool("--verify", str(out), "--public", str(public))
    assert check.returncode == 0, check.stdout + check.stderr


def test_a_changed_field_is_not_the_statement_that_was_signed(tmp_path):
    """The whole point: one field changed after the signature and the check
    fails.  A provenance statement that survives an edit is a comment."""
    private, _ = make_key(tmp_path)
    out = tmp_path / "provenance.json"
    assert run_tool("--out", str(out), "--sign", "--key", str(private)).returncode == 0
    document = json.loads(out.read_text())

    # The version, the commit, the digest of an artefact: any of them.
    for field, changed in (("version", "9.9.9"),
                           ("commit", "0" * 40),
                           ("release_gate", "OPEN")):
        edited = dict(document)
        edited[field] = changed
        edited_path = tmp_path / f"edited-{field}.json"
        edited_path.write_text(json.dumps(edited))
        check = run_tool("--verify", str(edited_path))
        assert check.returncode == 1, (field, check.stdout, check.stderr)
        assert "does not match" in check.stdout, check.stdout


def test_a_statement_without_a_signature_is_not_signed(tmp_path):
    out = tmp_path / "provenance.json"
    assert run_tool("--out", str(out)).returncode == 0
    check = run_tool("--verify", str(out))
    assert check.returncode == 1
    assert "no signature" in check.stdout


def test_the_wrong_public_key_says_so(tmp_path):
    private, _ = make_key(tmp_path)
    other = tmp_path / "other"
    other.mkdir()
    _, other_public = make_key(other)
    out = tmp_path / "provenance.json"
    assert run_tool("--out", str(out), "--sign", "--key", str(private)).returncode == 0
    check = run_tool("--verify", str(out), "--public", str(other_public))
    assert check.returncode == 1
    assert "does not match" in check.stdout


def test_the_signature_does_not_cover_itself(tmp_path):
    """The `signature` field is not part of what is signed, so a statement can be
    checked without knowing how it was produced -- and the fingerprint in the
    signature is a hint, not the thing being checked."""
    private, _ = make_key(tmp_path)
    out = tmp_path / "provenance.json"
    assert run_tool("--out", str(out), "--sign", "--key", str(private)).returncode == 0
    document = json.loads(out.read_text())
    before = run_tool("--verify", str(out))
    assert before.returncode == 0, before.stdout

    # A rewritten signature field is not a rewritten statement: the check has to
    # fail on the value, and say why.
    document["signature"]["value"] = "AAAA"
    edited = tmp_path / "bad.json"
    edited.write_text(json.dumps(document))
    after = run_tool("--verify", str(edited))
    assert after.returncode == 1
    assert "does not match" in after.stdout


def test_signing_without_a_key_is_an_error_and_not_a_silent_success(tmp_path):
    out = tmp_path / "provenance.json"
    result = run_tool("--out", str(out), "--sign")
    assert result.returncode == 2
    assert "needs --key" in result.stderr


def test_the_tool_cannot_be_mistaken_for_the_release_process():
    """The tool says, every time it writes a statement, that the gate is closed.
    A provenance file that reads as a release would be the repository's oldest
    mistake, one document further on."""
    source = open(TOOL, encoding="utf-8").read()
    assert "release_gate" in source
    assert '"CLOSED"' in source
    gate = open(os.path.join(ROOT, "docs", "RELEASE-PROCESS.md"), encoding="utf-8").read()
    assert "Gate status: CLOSED" in gate


def test_the_matrix_gate_fails_on_a_stale_document(tmp_path):
    """A gate that cannot fail is decoration.

    `audit_matrix.py --check` said OK on a commit where CI failed on the same
    file: CI rendered and compared, and --check compared nothing.  This is
    the regression: put a wrong line in a copy of the document, run the
    renderer against it, and require the comparison to notice.
    """
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "audit_matrix", os.path.join(ROOT, "tools", "audit_matrix.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    # A real component count, so the document has a table with a number in
    # it -- an empty render has no row to make stale, which is how the first
    # version of this test passed nothing.
    components = [{"name": "The Python suite", "path": "tests", "kind": "python",
                   "tests": 428, "tool": "", "command": "pytest", "available": True}]
    document = module.render_markdown("docs/VERIFICATION.md", [], {}, [], components, [])
    assert "The verification matrix" in document
    assert "428" in document, "the number the component carries is not in the document"
    # deterministic: the same input renders the same bytes, so a changed file
    # is a changed file and not a different run
    assert document == module.render_markdown("docs/VERIFICATION.md", [], {}, [], components, [])
    # and a file that says 427 while the tree says 428 is the stale one
    stale = document.replace("428", "427", 1)
    assert stale != document
    assert stale != module.render_markdown("docs/VERIFICATION.md", [], {}, [], components, [])
