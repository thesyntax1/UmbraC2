"""`scan.py --memory` against captures, not against files with strings in them.

The distinction is the whole point of this file.  A test that writes
"lsass.exe OpenProcess" into a text file and asserts a hit proves the rule
matches three strings.  It says nothing about whether the tool can read a
minidump -- read the right stream, the right descriptor, the right offset --
and getting that wrong produces a *clean* result on a dirty capture, which is
the one failure mode a detection tool must not have.

So the fixtures here are real minidumps, built by tests/minidump_builder.py.
That builder is checked against `minidump`, a library written by somebody
else, so the test is not code agreeing with itself.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import minidump_builder as mb  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCAN = os.path.join(ROOT, "defense", "tools", "scan.py")

CRED_STRINGS = (b"lsass.exe\x00OpenProcess\x00PROCESS_VM_READ\x00"
                b"PROCESS_QUERY_INFORMATION\x00CredEnumerateW\x00")
BENIGN = b"kernel32.dll\x00GetProcAddress\x00LoadLibraryW\x00\x00\x00\x00"


def run(*args):
    return subprocess.run([sys.executable, SCAN, *args], cwd=ROOT,
                          capture_output=True, text=True)


def capture(tmp_path, regions, modules=(), name="cap.dmp"):
    path = tmp_path / name
    path.write_bytes(mb.build(regions, modules))
    return str(path)


# ---------------------------------------------------------------------------
# The fixture is a real minidump
# ---------------------------------------------------------------------------

def test_the_fixture_parses_with_an_independent_library(tmp_path):
    """If this fails, the rest of the file is testing a private format."""
    minidump = pytest.importorskip(
        "minidump.minidumpfile", reason="pytest.importorskip")
    path = capture(
        tmp_path,
        [(0x7FF00000, CRED_STRINGS), (0x10000000, BENIGN)],
        [("C:\\Windows\\System32\\ntdll.dll", 0x7FF80000, 0x1000),
         ("C:\\Users\\Public\\svc.exe", 0x400000, 0x8000)])
    parsed = minidump.MinidumpFile.parse(path)
    assert parsed.header.NumberOfStreams == 2
    names = [m.name.rstrip("\x00") for m in parsed.modules.modules]
    assert names == ["C:\\Windows\\System32\\ntdll.dll",
                     "C:\\Users\\Public\\svc.exe"]
    segments = parsed.memory_segments_64 or parsed.memory_segments
    ranges = [(s.start_virtual_address, s.size) for s in segments.memory_segments]
    assert (0x7FF00000, len(CRED_STRINGS)) in ranges
    assert (0x10000000, len(BENIGN)) in ranges


# ---------------------------------------------------------------------------
# The mode finds what is in the capture
# ---------------------------------------------------------------------------

def test_a_credential_theft_capture_is_found_with_its_address(tmp_path):
    path = capture(tmp_path, [(0x7FF00000, CRED_STRINGS)])
    report = tmp_path / "r.json"
    result = run("--memory", "--json", str(report), path)
    assert result.returncode == 1, result.stdout + result.stderr
    assert "read as minidump" in result.stderr
    doc = json.loads(report.read_text())
    assert doc["mode"] == "memory"
    assert len(doc["hits"]) == 1
    hit = doc["hits"][0]
    assert hit["rule"] == "UmbraC2_Behaviour_Credential_Access"
    assert hit["kind"] == "minidump"
    # The address is the one inside the captured process, not the file offset.
    assert hit["strings"][0]["offset"] == 0x7FF00000
    assert hit["strings"][0]["data"].startswith("lsass.exe")


def test_a_clean_capture_is_clean(tmp_path):
    """The other direction: a dump with no artefact must not produce a hit."""
    path = capture(tmp_path, [(0x10000000, BENIGN)],
                   [("C:\\Windows\\System32\\kernel32.dll", 0x10000000, 0x1000)])
    result = run("--memory", path)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "no hit" in result.stdout


def test_an_address_is_attributed_to_its_module(tmp_path):
    path = capture(
        tmp_path,
        [(0x7FF80000, b"padding\x00" + CRED_STRINGS)],
        [("C:\\Windows\\System32\\ntdll.dll", 0x7FF80000, 0x1000)])
    report = tmp_path / "r.json"
    run("--memory", "--json", str(report), path)
    hit = json.loads(report.read_text())["hits"][0]
    assert hit["module"].startswith("ntdll.dll+0x")


def test_regions_are_scanned_separately_and_the_file_is_not(tmp_path):
    """A string split across two regions is not a string.

    YARA over the whole file would match it; over the capture it must not,
    because the process never held those bytes contiguously.  This is the
    difference between scanning a capture and scanning a file.
    """
    path = capture(tmp_path, [(0x1000, b"lsass.exe OpenPro"),
                              (0x5000, b"cess PROCESS_VM_READ")])
    result = run("--memory", path)
    assert result.returncode == 0, "a split string must not match:\n" + result.stdout


# ---------------------------------------------------------------------------
# Captures that are not minidumps, or are broken ones
# ---------------------------------------------------------------------------

def test_logcat_output_is_scanned_as_bytes(tmp_path):
    path = tmp_path / "logcat.txt"
    path.write_text(
        "10-26 03:04:01.123  1234  1234 I umbra   : native library not loaded\n"
        "10-26 03:04:02.001  1234  1234 I umbra   : beacon started\n")
    result = run("--memory", str(path))
    assert result.returncode == 1
    assert "read as raw" in result.stderr
    assert "UmbraC2_Behaviour_Android_Logcat" in result.stdout


def test_a_truncated_dump_is_read_raw_rather_than_refused(tmp_path):
    """Half a dump is still evidence; refusing it loses the case where the
    dump was truncated on purpose."""
    whole = mb.build([(0x7FF00000, CRED_STRINGS)],
                     [("C:\\Windows\\System32\\ntdll.dll", 0x7FF80000, 0x1000)])
    path = tmp_path / "cut.dmp"
    path.write_bytes(whole[:len(whole) // 3])
    result = run("--memory", str(path))
    assert result.returncode in (0, 1), result.stderr
    assert "read as raw" in result.stderr
    assert "Traceback" not in result.stderr


def test_an_empty_file_is_not_a_crash(tmp_path):
    path = tmp_path / "empty.dmp"
    path.write_bytes(b"")
    result = run("--memory", str(path))
    assert result.returncode == 0, result.stderr


def test_memory_mode_refuses_a_directory(tmp_path):
    result = run("--memory", str(tmp_path))
    assert result.returncode == 2
    assert "takes captures, not directories" in result.stderr


def test_memory_mode_needs_a_path():
    result = run("--memory")
    assert result.returncode == 2
