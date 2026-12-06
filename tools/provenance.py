#!/usr/bin/env python3
"""Build the provenance of a release, and sign it.

A release without provenance is a file you have to trust the person who handed
it to you for, and a release without a signature is a file anybody could have
built.  docs/RELEASE-PROCESS.md §2 names ten things an artefact has to state;
this tool collects the ones that can be collected from a checkout and a
toolchain, and signs the result.

    # the statement of this checkout
    python3 tools/provenance.py --out provenance.json

    # a statement about files, with a digest of each
    python3 tools/provenance.py --out provenance.json --artefact dist/umbra-server

    # sign it with a key that never leaves the machine
    python3 tools/provenance.py --out provenance.json --sign --key ~/.umbra/release.key

    # check a statement and its signature
    python3 tools/provenance.py --verify provenance.json --public release.pub

The signature is Ed25519 over the canonical JSON of the statement, which is the
same shape every "sign this" tool signs: sorted keys, no whitespace, UTF-8.  The
`signature` field is not part of what is signed, so a signature can be checked
without knowing how it was produced.

What this tool does **not** do, because it cannot from a checkout:

  * it does not prove the code is what the tag says (that is git's signature,
    and a signed tag is the tool for it);
  * it does not prove the build ran on the commit it names (that is a CI
    attestation, and GitHub's `attest-build-provenance` is the tool for it);
  * it does not make a release (docs/RELEASE-PROCESS.md §1 is the gate, and it
    is closed).

It makes the statement complete and the statement checkable.  A statement that
names the wrong commit is still a lie; a statement that can be checked is a lie
that can be caught.

Exit codes: 0 the statement was written (or the signature checked), 1 the
statement is not the one that was signed, 2 the question could not be answered.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import platform
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# The fields the release process asks for, in the order it asks for them.
# A field this tool cannot fill is written as "not recorded" rather than left
# out: an absent field looks like an old statement, an honest empty one looks
# like a statement that says what it does not know.
STATEMENT_FIELDS = (
    "version",
    "commit",
    "built_at",
    "build_environment",
    "toolchain",
    "dependencies",
    "tests",
    "changelog",
    "known_issues",
    "platforms",
    "rollback",
)


def run(args: list[str], cwd: str | None = None) -> str:
    """Run a command and return its first line, or "" when it cannot run."""
    try:
        result = subprocess.run(args, cwd=cwd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    if result.returncode != 0:
        return ""
    return (result.stdout or "").strip().splitlines()[0] if result.stdout.strip() else ""


def git(*args: str) -> str:
    return run(["git", *args], cwd=ROOT)


def digest(path: str) -> str:
    """The SHA-256 of a file, in the form every release page prints it."""
    h = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def file_digests(paths: list[str]) -> dict[str, str]:
    out = {}
    for path in paths:
        full = path if os.path.isabs(path) else os.path.join(ROOT, path)
        if os.path.isfile(full):
            out[path] = digest(full)
    return out


def version_of_tree() -> str:
    """The version the tree says it is: the Rust manifest is the one that has it."""
    manifest = os.path.join(ROOT, "implant", "rust", "Cargo.toml")
    try:
        with open(manifest, encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if line.startswith("version") and "=" in line:
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "not recorded"


def build_environment() -> dict:
    return {
        # CI, when it is CI.  The names are the ones GitHub sets.
        "ci": os.environ.get("GITHUB_ACTIONS") == "true",
        "run_id": os.environ.get("GITHUB_RUN_ID", ""),
        "runner": os.environ.get("RUNNER_OS", ""),
        "workflow": os.environ.get("GITHUB_WORKFLOW", ""),
        # ... and the machine, when it is not.
        "machine": platform.node(),
        "platform": platform.platform(),
    }


def toolchain() -> dict:
    go = run(["go", "version"]) or "not recorded"
    rustc = run(["rustc", "--version"]) or "not recorded"
    cargo = run(["cargo", "--version"]) or "not recorded"
    java = run(["java", "-version"]) or "not recorded"
    python = platform.python_version()
    return {
        "go": go,
        "rustc": rustc,
        "cargo": cargo,
        "java": java,
        "python": python,
    }


def dependencies() -> dict:
    """The lock files, by digest: the only honest way to name a dependency set."""
    return file_digests([
        "implant/rust/Cargo.lock",
        "requirements-dev.lock",
    ])


def statement(artefacts: list[str]) -> dict:
    repo = ROOT
    body = {
        "version": version_of_tree(),
        "commit": git("rev-parse", "HEAD") or "not recorded",
        "commit_short": git("rev-parse", "--short", "HEAD") or "not recorded",
        "branch": git("rev-parse", "--abbrev-ref", "HEAD") or "not recorded",
        "tree_clean": git("status", "--porcelain") == "",
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "build_environment": build_environment(),
        "toolchain": toolchain(),
        "dependencies": dependencies(),
        "tests": {
            # What CI cannot cover is the local commands of BUILD-EVIDENCE.md,
            # so the statement points at the file rather than copying it.
            "evidence": "docs/BUILD-EVIDENCE.md",
            "ci_workflow": ".github/workflows/ci.yml",
        },
        "changelog": file_digests(["CHANGELOG.md"]),
        "known_issues": "docs/VERIFICATION-MATRIX.md",
        "platforms": "what was executed, not what was written: see docs/BUILD-EVIDENCE.md",
        "rollback": "docs/BACKUP-RECOVERY.md §6",
        "artefacts": file_digests(artefacts),
        "release_gate": "CLOSED",
        "gate_document": "docs/RELEASE-PROCESS.md",
        "repository": repo if os.path.isdir(repo) else "",
    }
    return body


def canonical(body: dict) -> bytes:
    """The bytes a signature covers: sorted keys, no whitespace, UTF-8."""
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# the signature
# ---------------------------------------------------------------------------


def sign(body: dict, private_key_path: str) -> dict:
    """Sign the canonical statement with an Ed25519 key."""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError:
        raise SystemExit(
            "provenance: the signature needs the `cryptography` package "
            "(requirements-dev.lock).  The statement is still written; only "
            "the signature is missing."
        )
    with open(private_key_path, "rb") as handle:
        key = serialization.load_pem_private_key(handle.read(), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"provenance: {private_key_path} is not an Ed25519 key")
    signature = key.sign(canonical(body))
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return {
        "algorithm": "ed25519",
        "key_fingerprint": hashlib.sha256(public).hexdigest(),
        "public_key": base64.b64encode(public).decode("ascii"),
        "value": base64.b64encode(signature).decode("ascii"),
        "signed": "the canonical JSON of this statement without the `signature` field",
    }


def verify(document: dict, public_key_path: str = "") -> tuple[bool, str]:
    """Check a statement against its own signature, or against a public key.

    The signature covers the statement without its `signature` field, so the
    first thing this does is take that field out again.  A statement whose
    fields were edited after it was signed fails here, which is the whole point.
    """
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        return False, "the `cryptography` package is missing"

    signature = document.get("signature") or {}
    value = signature.get("value")
    if not value:
        return False, "the statement has no signature"
    body = {k: v for k, v in document.items() if k != "signature"}
    payload = canonical(body)

    if public_key_path:
        with open(public_key_path, "rb") as handle:
            key = serialization.load_pem_public_key(handle.read())
        if not isinstance(key, Ed25519PublicKey):
            return False, f"{public_key_path} is not an Ed25519 key"
    else:
        encoded = signature.get("public_key")
        if not encoded:
            return False, "the statement carries no public key to check it against"
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(encoded))

    try:
        key.verify(base64.b64decode(value), payload)
    except Exception as error:  # InvalidSignature and anything malformed
        return False, f"the signature does not match the statement: {error}"
    return True, f"the signature matches ({signature.get('algorithm', '?')})"


# ---------------------------------------------------------------------------
# the command line
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default="", help="where to write the statement")
    parser.add_argument("--artefact", action="append", default=[],
                        help="a file to digest and name in the statement (repeatable)")
    parser.add_argument("--sign", action="store_true", help="sign the statement")
    parser.add_argument("--key", default="", help="the Ed25519 private key, PEM")
    parser.add_argument("--verify", default="", help="a statement to check")
    parser.add_argument("--public", default="", help="the public key to check it with")
    args = parser.parse_args()

    if args.verify:
        try:
            with open(args.verify, encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, ValueError) as error:
            print(f"provenance: {args.verify}: {error}", file=sys.stderr)
            return 2
        ok, why = verify(document, args.public)
        print(f"provenance: {why}")
        return 0 if ok else 1

    body = statement(args.artefact)
    if args.sign:
        if not args.key:
            print("provenance: --sign needs --key", file=sys.stderr)
            return 2
        body["signature"] = sign(body, args.key)

    raw = json.dumps(body, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(raw)
        print(f"provenance: wrote {args.out}")
    else:
        sys.stdout.write(raw)

    # A statement that names fields it does not fill is a statement that lies
    # by omission, so every field the release process asks for is named here,
    # even when its value is "not recorded".
    missing = [f for f in STATEMENT_FIELDS if f not in body]
    if missing:
        print(f"provenance: the statement does not name {', '.join(missing)}", file=sys.stderr)
        return 1
    if body["release_gate"] == "CLOSED":
        print("provenance: the release gate is CLOSED; this statement is not a release")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
