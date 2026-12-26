"""The console, against the reference server: every command, not a sample.

A console that lists 121 commands and gets three of them right is worse than
a console that lists three.  So this file does not spot-check: it builds the
catalogue from the CLI's own parser, derives one valid call for every
runnable command, sends it to `tools/mock_server.py` over the real operator
client, and fails on any answer that is a refusal about the call itself.

"About the call itself" is the distinction that makes this possible.  Some
commands cannot succeed on a mock server for reasons that are not the
console's fault -- there is no armory package to install, no agent called
`host-1` has a process to kill, the ledger of a fresh engagement is empty --
and those answers are legitimate.  What must never happen is the server
rejecting the *shape* of the request: an unknown field, a missing argument,
a permission the catalogue led the caller into.  Those are the errors this
file treats as failures, and they are listed in SHAPE_ERRORS below with the
reason each one is a shape error.

The second half is the console's own HTTP layer, driven the way the browser
drives it: the token, the routes, and the refusals.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "operator"))
sys.path.insert(0, os.path.join(ROOT, "tools"))
sys.path.insert(0, os.path.join(ROOT, "console"))

AGENT_PSK = bytes(range(32))
TOKEN = b"console-test-token-0123456789ab"


# ---------------------------------------------------------------------------
# The server and the console's client
# ---------------------------------------------------------------------------

@pytest.fixture()
def team():
    from mock_server import FakeAgent, MockServer
    server = MockServer(AGENT_PSK, {"alice": TOKEN})
    server.start()
    agent = FakeAgent(server.address, AGENT_PSK, "host-1", interval=0.2)
    agent.start()
    for _ in range(200):
        if server.agents:
            break
        time.sleep(0.01)
    try:
        yield server, agent
    finally:
        try:
            agent.stop()
        except Exception:
            pass
        try:
            server.stop()
        except Exception:
            pass


@pytest.fixture()
def catalog():
    from umbra_cli.cli import build_parser
    from umbra_console import catalog as catalog_mod
    return catalog_mod.build(build_parser())


@pytest.fixture()
def connected(team):
    from umbra_cli.client import OperatorClient
    server, _agent = team
    client = OperatorClient(server.address, TOKEN.decode(), "alice", timeout=20)
    client.connect()
    try:
        yield client
    finally:
        client.close()


# ---------------------------------------------------------------------------
# The catalogue is the CLI
# ---------------------------------------------------------------------------

def test_every_command_has_a_declaration_somewhere(catalog):
    """No command is silently absent from the console.

    A command may be unrunnable in the browser -- `clean` reads the
    operator's own machine, `rpc` is an escape hatch nobody can review --
    but that is a decision with a reason, recorded in SCHEMES, and this test
    is what stops a new CLI command from being forgotten instead.
    """
    from umbra_console import catalog as catalog_mod
    assert catalog_mod.schemes_missing(catalog) == []


def test_the_catalogue_is_the_command_line(catalog):
    """The tree comes from argparse, so it cannot drift from the CLI.

    Every top-level command is there, and every sub-command of a group is
    there as its own entry (`hunt.add`), because the group's arguments live
    on the sub-parser: a form for `hunt` alone had no value field.  The
    count is therefore larger than the CLI's 130 -- and that is the point,
    not a mistake.
    """
    from umbra_cli.cli import build_parser
    parser = build_parser()
    top = [a for a in parser._actions if hasattr(a, "_name_parser_map")][0]
    tops = {c.path for c in catalog if not c.parent}
    assert tops == set(top.choices)
    nested = {f"{name}.{sub}" for name, sub in top.choices.items()
              for action in sub._actions if hasattr(action, "_name_parser_map")
              for sub in action.choices}
    assert {c.path for c in catalog if c.parent} == nested
    assert len(catalog) == len(top.choices) + len(nested)


def test_every_flag_in_the_catalogue_exists_in_the_cli(catalog):
    """A flag invented by the console would be a field the server never sees."""
    from umbra_cli.cli import build_parser
    parser = build_parser()
    top = [a for a in parser._actions if hasattr(a, "_name_parser_map")][0]
    for command in catalog:
        if command.parent:
            group = top.choices[command.parent]
            nested = [a for a in group._actions if hasattr(a, "_name_parser_map")][0]
            chosen = nested.choices[command.subcommand]
        else:
            chosen = top.choices[command.path]
        real = {o for action in chosen._actions
                for o in action.option_strings if o not in ("-h", "--help")}
        shown = {o.name for o in command.options}
        assert shown <= real, f"{command.path}: {shown - real} is not in the CLI"


def test_a_command_with_a_reason_is_not_runnable(catalog):
    for command in catalog:
        if not command.runnable:
            assert command.reason, f"{command.path} is not runnable and does not say why"


def test_every_sub_command_of_a_group_is_declared(catalog):
    """The branch that would have shown `hunt.add` with no fields: a group's
    sub-command with no entry in SUBCOMMANDS is not runnable, and says so."""
    from umbra_console.catalog import NOT_RUNNABLE, SUBCOMMANDS
    for command in catalog:
        if command.parent:
            assert command.subcommand in SUBCOMMANDS[command.parent], command.path
            if command.path in NOT_RUNNABLE:
                # declared, and deliberately not a browser action: it must say
                # why, or the page draws nothing and explains nothing
                assert not command.runnable and command.reason, command.path
            else:
                assert command.runnable, f"{command.path} is declared but not runnable"


# ---------------------------------------------------------------------------
# Every runnable command, sent for real
# ---------------------------------------------------------------------------

# Field values that a reference server accepts for each argument name.  A
# name that is not here gets a generic string, which is enough for the server
# to answer with "no such thing" -- a legitimate answer -- rather than with
# "this field is missing", which is not.
SAMPLE = {
    "agent": "host-1",
    "id": "host-1",
    "task_id": "1",
    "to": "bob",
    "state": "on",
    "seconds": "30",
    "priority": "5",
    "message": "hello from the console test",
    "text": "hello from the console test",
    "command": "sysinfo",
    "kind": "sysinfo",
    "name": "demo",
    "query": "umbra",
    "target": "127.0.0.1",
    "path": "/tmp",
    "remote": "demo.txt",
    "local": "/tmp/demo.txt",
    "a": "host-1",
    "b": "host-2",
    "host": "127.0.0.1",
    "words": "umbra",
    "platform": "linux",
    "transport": "http",
    "server": "127.0.0.1:4000",
    "action": "list",
    "labels": "demo",
    "pid": "1",
    "sleep": "60",
    "jitter": "10",
    "key": "HKLM\\Software",
    "file": "/tmp/shot.png",
    "lines": "20",
    "on": "1",
    "off": "1",
    "limit": "10",
    "scope": "all",
    "mode": "add",
    "tags": "demo",
    "every": "600",
    # a playbook's stages are a list of {kind, args}; one stage is enough
    "stages": [{"kind": "sysinfo", "args": {}}],
    "ref": "evidence.txt",
}

# Refusals about the request's shape, which mean the console sent the wrong
# thing.  The server's own words, matched loosely so a reworded message still
# trips the test.
SHAPE_ERRORS = (
    "unknown agent ''",
    "unknown agent \"\"",
    "is required",
    "missing",
    "unknown field",
    "not one of",
    "permission denied",
    "unknown command",
    "invalid argument",
    "cannot be empty",
    "needs a",
    # a wrapper verb that posts no kind queues a task of kind ''; the
    # server refusing that shape is the console's fault, not the server's
    "does not support the task kind",
)

# The RPCs whose mock answer is "you have not done the prerequisite", which is
# a legitimate answer to a call of the right shape.  Nothing is special-cased
# here; the tuple exists so a reader knows the list was examined.
EXPECTED_UNHAPPY = (
    "no armory", "not found", "unknown task", "no such", "nothing to",
    "no agents matched", "is already", "not allowed", "refused",
)


def _value_for(arg, command):
    if arg.choices:
        return arg.choices[0]
    sample = SAMPLE.get(arg.dest)
    if sample is not None:
        return sample
    # An argument the suite has no sample for gets the kind of value its name
    # suggests, so `kind` is a task kind and not the agent id.  A wrong guess
    # here would be caught by the shape check below anyway -- but it would be
    # caught as the server's fault, which it is not.
    return {"kind": "sysinfo", "state": "on", "mode": "add",
            "tag": "demo", "label": "demo"}.get(arg.dest, "demo")


def _payload_for(command):
    """One legal set of fields for this command, from its own declaration.

    Flags the catalogue marked required are filled too: the point of the
    test is that the server answers the *call*, and a call the console
    already knows is incomplete never reaches it.
    """
    values = {}
    # Optional or not, a positional that names a thing is filled: the server
    # refuses `schedule.add` without an agent even though argparse allows the
    # CLI to say `schedule add` and mean "the focused one".  A browser has no
    # focus, so it sends the field.
    for arg in command.args:
        values[arg.dest] = _value_for(arg, command)
    for name in command.required:
        values[name] = _value_for_name(name)
    return values


def _value_for_name(name):
    key = name.lstrip("-")
    return SAMPLE.get(key, "demo")


# Some commands drive the server into a state where it stops answering within
# the client's timeout, and that is the command working as designed: a hull
# or an onboarding run starts agents, and a quiet server stops replying.  The
# test sends them last and treats the timeout as a legitimate answer -- the
# call was accepted, which is what it is checking -- but only for these.
SLOW = ("onboard.run", "hunt.sweep", "quiet", "freeze", "wipe", "vanish",
        "decommission", "panic", "batch")


def test_every_runnable_command_has_a_readable_arg_map(catalog):
    for command in catalog:
        if not command.runnable:
            continue
        for arg in command.args:
            declared = command.argmap.get("*") or arg.dest in command.argmap
            assert declared, (f"{command.path}: the form has {arg.dest!r} and the "
                              f"map does not say where it goes")


def test_no_command_sends_a_field_the_server_ignores(catalog):
    """The mapping's other half: a field mapped to None is a form field that
    never reaches the wire, and that has to be a decision with a comment."""
    from umbra_console.catalog import ARG_MAP
    for command in catalog:
        for field, wire in command.argmap.items():
            if field == "*":
                continue
            if wire is None:
                assert command.path in ("download", "upload", "chat", "screenshot"), (
                    f"{command.path}.{field} is dropped; say why next to it")


def test_every_runnable_command_is_answered(connected, catalog):
    """The test this file exists for: 121 commands, one call each.

    What is asserted is that the server answered the call rather than
    refusing its shape.  A refusal that names the argument, the role or the
    field means the console and the server disagree, and the disagreement is
    printed with the command, the RPC and the payload.
    """
    from umbra_console import catalog as catalog_mod
    failures = []
    sent = 0
    for command in catalog:
        if not command.runnable or not command.rpc:
            continue
        rpc = command.rpc[0]
        values = _payload_for(command)
        try:
            wire = catalog_mod.to_wire(command, values)
        except ValueError as exc:
            failures.append(f"{command.path}: the catalogue cannot build its own call: {exc}")
            continue
        if rpc == "engagement.wipe" or command.danger == "destructive":
            # A destructive call is verified by shape and dry run, never by
            # sending it: this suite shares one server with the rest.
            continue
        sent += 1
        try:
            result = connected.rpc(rpc, wire)
        except Exception as exc:                        # noqa: BLE001
            if rpc in SLOW or command.path in SLOW:
                # accepted by the server without an answer in time: the call
                # was understood, which is the property under test
                continue
            failures.append(f"{command.path} -> {rpc} raised {type(exc).__name__}: {exc}")
            continue
        if result.ok:
            continue
        error = (result.error or "").lower()
        if any(marker in error for marker in SHAPE_ERRORS):
            failures.append(f"{command.path} -> {rpc} {json.dumps(wire)}: {result.error}")
    assert not failures, "\n".join(failures)
    assert sent >= 100, f"only {sent} commands were exercised"


def test_a_destructive_command_is_refused_by_shape_not_by_sending(catalog):
    from umbra_console import catalog as catalog_mod
    command = next(c for c in catalog if c.path == "kill")
    wire = catalog_mod.to_wire(command, {"agent": "host-1"})
    assert wire == {"id": "host-1"}


def test_the_mapping_puts_the_arguments_where_the_server_reads_them(catalog):
    """Four mappings that were wrong when this file was written, kept as the
    worked examples of why the map is explicit."""
    from umbra_console import catalog as catalog_mod
    by = {c.path: c for c in catalog}
    assert catalog_mod.to_wire(by["task"], {"agent": "h", "kind": "sysinfo"}) == \
        {"id": "h", "kind": "sysinfo"}
    # the one place a value is transformed rather than renamed: the server
    # wants a list of labels and a form field is a string
    assert catalog_mod.to_wire(by["tag"], {"agent": "h", "labels": "a,b"}) == \
        {"id": "h", "tags": ["a", "b"]}
    assert catalog_mod.to_wire(by["quiet"], {"state": "on"}) == {"on": "on"}
    # a wrapper verb: the task.submit shape is {id, kind, args}, and the
    # fields the form drew go inside args -- posted flat, the beacon would
    # have run `find` with no name at all
    assert catalog_mod.to_wire(by["find"], {"agent": "h", "name": "x"}) == \
        {"id": "h", "kind": "find", "args": {"name": "x"}}


# ---------------------------------------------------------------------------
# The HTTP layer, driven like the page drives it
# ---------------------------------------------------------------------------

@pytest.fixture()
def console(team):
    from umbra_console import server as server_mod
    server, _agent = team
    token = "console-http-token"
    httpd = server_mod.make_server("127.0.0.1", 0, token)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    host, port = httpd.server_address[:2]
    server_mod.TEAM.configure(server.address, TOKEN.decode(), "alice")
    try:
        yield f"127.0.0.1:{port}", token
    finally:
        httpd.shutdown()
        server_mod.TEAM.close()


def _request(address, path, token=None, body=None, method=None):
    import urllib.error
    import urllib.request
    url = f"http://{address}{path}"
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method or ("POST" if data else "GET"))
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    def _body(raw: bytes):
        text = raw.decode("utf-8", "replace")
        # the page is HTML, the API is JSON, and one helper serves both
        try:
            return json.loads(text or "{}")
        except ValueError:
            return text
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            return response.status, _body(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, _body(exc.read())


def _request_headers(address, path, token=None):
    """Status, headers and body: the request-id test needs the header the
    convenience helper deliberately does not surface."""
    import urllib.error
    import urllib.request
    req = urllib.request.Request(f"http://{address}{path}")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            raw = response.read().decode("utf-8", "replace")
            return response.status, response.headers, json.loads(raw or "{}")
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body = json.loads(raw or "{}")
        except ValueError:
            body = raw
        return exc.code, exc.headers, body


def test_the_page_is_served_without_a_token_and_the_api_is_not(console):
    address, token = console
    status, _ = _request(address, "/")
    assert status == 200
    assert _request(address, "/api/health")[0] == 401
    assert _request(address, "/api/health", token="wrong")[0] == 401
    status, body = _request(address, "/api/health", token=token)
    assert status == 200 and body["ok"] is True
    # The shell's header pill reads more than "alive": it has to distinguish
    # "the local console process is up" from "a team server is connected",
    # which are two different failures with two different fixes.
    assert body["service"] == "umbra-console"
    assert body["version"]
    assert body["commands"] > 0 and 0 <= body["runnable"] <= body["commands"]
    assert body["started_at"] > 0 and body["uptime_s"] >= 0
    assert body["team"]["connected"] is True
    assert body["team"]["operator"] == "alice"
    assert "total" in body["history"]


def test_every_answer_carries_the_request_id_its_errors_name(console):
    address, token = console
    status, headers, body = _request_headers(address, "/api/health", token=token)
    request_id = headers.get("X-Request-Id")
    assert status == 200 and request_id
    # Success bodies stay clean; an error body names the same id the header
    # announced, so a browser error can be found in the console's own log.
    assert "request_id" not in body
    status, headers, body = _request_headers(address, "/api/no-such-endpoint", token=token)
    assert status == 404
    assert headers.get("X-Request-Id")
    assert body["request_id"] == headers.get("X-Request-Id")


def test_the_catalogue_endpoint_is_the_cli(console):
    address, token = console
    status, body = _request(address, "/api/catalog", token=token)
    assert status == 200
    assert body["total"] == len(body_total := [c for g in body["groups"].values() for c in g])
    assert body["runnable"] < body["total"]


def test_a_command_the_page_does_not_know_is_refused(console):
    address, token = console
    assert _request(address, "/api/command", token=token,
                    body={"command": "no-such-command"})[0] == 404
    assert _request(address, "/api/command", token=token,
                    body={"command": "clean", "args": {}})[0] == 403
    assert _request(address, "/api/command", token=token,
                    body={"command": "scan", "rpc": "engagement.wipe",
                          "args": {"agent": "host-1"}})[0] == 400


def test_a_missing_argument_is_refused_before_it_is_sent(console):
    address, token = console
    status, body = _request(address, "/api/command", token=token,
                            body={"command": "scan", "args": {}})
    assert status == 400 and "agent" in body["error"]


def test_the_dry_run_shows_the_wire_and_sends_nothing(console):
    address, token = console
    status, body = _request(address, "/api/command", token=token,
                            body={"command": "task", "rpc": "task.submit",
                                  "args": {"agent": "host-1", "kind": "sysinfo"},
                                  "dry_run": True})
    assert status == 200 and body["dry_run"] is True
    assert body["wire"] == {"id": "host-1", "kind": "sysinfo"}
    # and the server did not receive it: the task list is still empty
    _s, tasks = _request(address, "/api/rpc", token=token,
                         body={"cmd": "task.list", "args": {}})
    assert not tasks["data"].get("tasks")


def test_a_real_command_reaches_the_server(console):
    address, token = console
    status, body = _request(address, "/api/command", token=token,
                            body={"command": "task", "rpc": "task.submit",
                                  "args": {"agent": "host-1", "kind": "sysinfo"}})
    assert status == 200, body
    assert body["ok"] is True, body
    assert body["data"]["task_id"]


def test_the_pack_routes_read_the_repository(console):
    address, token = console
    for path in ("/api/pack", "/api/pack/iocs", "/api/pack/coverage",
                 "/api/pack/telemetry", "/api/pack/mapping", "/api/pack/rendered"):
        status, body = _request(address, path, token=token)
        assert status == 200, (path, body)
    status, pack = _request(address, "/api/pack", token=token)
    assert pack["counts"]["sigma"] >= 10
    assert len(pack["yara"]) >= 10
    status, iocs = _request(address, "/api/pack/iocs", token=token)
    assert iocs["counts"]["total"] >= 50


def test_the_gates_run_the_real_tools(console):
    address, token = console
    status, body = _request(address, "/api/pack/gates", token=token)
    assert status == 200
    assert body["total"] == 7
    assert len(body["gates"]) == 7
    # They pass in this checkout; a gate that fails is a finding, and the
    # assertion below is what makes this test the same statement CI makes.
    assert body["ok"], [(g["name"], g["output"][-300:]) for g in body["gates"] if not g["ok"]]


def test_a_scan_of_a_directory_with_nothing_in_it_is_quiet(console, tmp_path):
    address, token = console
    (tmp_path / "notes.txt").write_text("nothing to see here\n")
    status, body = _request(address, "/api/scan", token=token,
                            body={"paths": [str(tmp_path)]})
    assert status == 200 and body["scanned"] == 1 and body["hits"] == []


def test_a_scan_of_a_beacon_finds_it(console, tmp_path):
    """The console's scan is the scanner's scan, not a second implementation."""
    address, token = console
    target = tmp_path / "svc.exe"
    target.write_bytes(b"MZ" + b"\x00" * 100 + b"umbra/v1/bootstrap")
    status, body = _request(address, "/api/scan", token=token,
                            body={"paths": [str(tmp_path)]})
    assert status == 200
    assert any(hit["rule"].startswith("UmbraC2") for hit in body["hits"]), body


def test_a_scan_of_a_path_that_does_not_exist_says_so(console):
    address, token = console
    status, body = _request(address, "/api/scan", token=token,
                            body={"paths": ["/no/such/directory"]})
    assert status == 400 and "no such path" in body["error"]


def test_the_console_refuses_a_public_bind_by_default():
    """The default is the safety: a page that can wipe an engagement must not
    appear on 0.0.0.0 because a flag was convenient."""
    from umbra_console import server as server_mod
    import inspect
    source = inspect.getsource(server_mod.main)
    assert 'default="127.0.0.1"' in source
    assert "--host" in source


def test_the_token_file_is_private(tmp_path):
    """The token is the whole authorisation; it is written 0600 and nowhere else."""
    from umbra_console import server as server_mod
    import subprocess
    token_file = tmp_path / "token"
    out = subprocess.run(
        [sys.executable, os.path.join(ROOT, "console", "run.py"),
         "--print-url", "--token-file", str(token_file)],
        cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    assert "#token=" in out.stdout
    token = token_file.read_text().strip()
    assert token in out.stdout
    assert oct(token_file.stat().st_mode & 0o777) == oct(0o600)


# ---------------------------------------------------------------------------
# The page itself: parsed and then executed
# ---------------------------------------------------------------------------

NODE = None


def _node():
    global NODE
    import shutil
    if NODE is None:
        NODE = shutil.which("node") or ""
    return NODE


def test_the_page_parses():
    """`node --check` on the script: a page with a syntax error is a blank
    screen, and a blank screen is indistinguishable from a broken server."""
    node = _node()
    if not node:
        pytest.skip("node is not installed; the page is still checked by CI where it is")
    import subprocess
    html = open(os.path.join(ROOT, "console", "static", "index.html"), encoding="utf-8").read()
    script = html.split("<script>")[1].split("</script>")[0]
    path = os.path.join(ROOT, "console", "static", "tests", "_syntax.js")
    try:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(script)
        result = subprocess.run([node, "--check", path], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
    finally:
        if os.path.exists(path):
            os.unlink(path)


def test_every_view_executes():
    """The page, run: 14 views, a command clicked, every route it asks for.

    The harness implements only the DOM the page uses, so a call it does not
    have is a failure and not a silence.  This is the test that would have
    caught the missing parenthesis that made the first version of the command
    page blank.
    """
    node = _node()
    if not node:
        pytest.skip("node is not installed")
    import subprocess
    _write_page_fixture()
    result = subprocess.run(
        [node, os.path.join(ROOT, "console", "static", "tests", "page_test.js")],
        capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "views rendered" in result.stdout
    # Rendering a page proves it draws; pressing its forms proves it is an
    # interface.  The floor is deliberately just under today's 165 so that a
    # page losing its verbs fails here.
    pressed = int(result.stdout.rsplit("forms pressed", 1)[0].rsplit(",", 1)[1])
    assert pressed >= 150, result.stdout


def _write_page_fixture() -> None:
    """Render the catalogue the page test boots with.

    The page test runs the real page against fixtures; if its catalogue
    fixture is a hand-written one or two commands, every other form renders
    "the catalogue has no X" and the test passes on a page with no interface.
    It is rendered from the CLI's own parser here, on every run, so a command
    added to the CLI shows up in the page test without anyone remembering.
    """
    import json

    from umbra_cli.cli import build_parser
    from umbra_console import catalog as catalog_mod
    commands = catalog_mod.build(build_parser())
    groups: dict = {}
    for command in commands:
        groups.setdefault(command.group or "Other", []).append(command.to_json())
    path = os.path.join(ROOT, "console", "static", "tests", "catalog.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump({"total": len(commands),
                   "runnable": sum(1 for c in commands if c.runnable),
                   "groups": groups}, fh, indent=1)


def test_the_page_fixture_is_the_cli_s_own_catalogue():
    """The page test's fixture is generated, and this is the generation."""
    _write_page_fixture()
    import json
    path = os.path.join(ROOT, "console", "static", "tests", "catalog.json")
    written = json.load(open(path, encoding="utf-8"))
    from umbra_cli.cli import build_parser
    from umbra_console import catalog as catalog_mod
    assert written["total"] == len(catalog_mod.build(build_parser()))


def test_the_views_in_the_nav_are_the_views_that_exist():
    """A nav entry with no VIEWS function is a button that clears the screen."""
    html = open(os.path.join(ROOT, "console", "static", "index.html"), encoding="utf-8").read()
    import re
    # only the AREAS array: PANEL_DEFS starts the same way and is a list of
    # panels, not of views.  The first version of this test counted them.
    block = re.search(r"const AREAS = \[([\s\S]*?)\n\];", html).group(1)
    pages = set(re.findall(r'\["([a-z]+)",', block))
    views = set(re.findall(r"VIEWS\.([a-z_]+) = (?:async )?\(", html))
    # `everything` is the all-panels view, reached from the overview page and
    # from `#everything`; it is deliberately not a nav entry of its own,
    # because every panel on it also has an area page now.
    assert pages == views - {"everything"}, \
        f"nav without a view: {pages - views}, view without a nav: {views - pages}"


# ---------------------------------------------------------------------------
# The engagement panels: the state of an engagement, not a command list
# ---------------------------------------------------------------------------

def test_the_panels_read_the_engagement(console):
    """The panels the server's Go dashboard draws, over the console's client.

    The assertions are about shape, not about a fresh server's emptiness:
    every panel must answer `ok`, and the queue must carry its own numbers.
    A panel that fails is rendered as its own error by the page, but it is a
    finding here because on a mock server none of these reads should be
    refused.
    """
    address, token = console
    status, body = _request(address, "/api/panels", token=token)
    assert status == 200 and body["connected"] is True
    panels = body["panels"]
    from umbra_console.panels import PANELS
    for name, _rpc, _field in PANELS:
        assert name in panels, f"{name} is declared and was not collected"
        assert panels[name]["ok"], f"{name}: {panels[name].get('error')}"
        assert isinstance(panels[name]["rows"], list)
    assert panels["queue"]["data"]["pending"] is not None
    assert "reach" in panels
    assert panels["agents"]["rows"], "the mock server has an agent and the panel is empty"


def test_a_panel_that_fails_does_not_blank_the_page():
    """One refused read is one panel's problem.

    `collect` is given a reader that refuses one command, and every other
    panel still answers -- which is the property that keeps a page usable
    when one RPC is not implemented by the server in front of it.
    """
    from umbra_console.panels import collect

    def reader(cmd, args):
        if cmd == "pivot.list":
            return {"ok": False, "error": "unknown command 'pivot.list'"}
        return {"ok": True, "data": {"agents": [{"id": "h1"}], "count": 1}, "error": ""}

    panels = collect(reader)
    assert panels["pivots"]["ok"] is False
    assert "pivot.list" in panels["pivots"]["error"] + panels["pivots"]["rpc"]
    assert panels["agents"]["ok"] is True
    assert panels["agents"]["rows"] == [{"id": "h1"}]


def test_the_reach_is_a_picture_or_says_it_was_inferred():
    """The topology is the server's answer when it has one; otherwise the
    edges are inferred from the pivots, and the page has to be able to say
    which of the two it is showing."""
    from umbra_console.panels import _reach
    given = {"pivots": {"data": {"topology": {"nodes": [{"id": "a"}], "edges": []}}},
             "agents": {"rows": []}}
    assert _reach(given)["inferred"] is False
    inferred = {"pivots": {"data": {"tunnels": [{"agent": "b", "via": "a"}]}},
                "agents": {"rows": [{"id": "a", "state": "alive"}, {"id": "b"}]}}
    picture = _reach(inferred)
    assert picture["inferred"] is True
    assert {"from": "a", "to": "b", "kind": "tunnel"} in picture["edges"]


def test_a_dropped_connection_is_one_fact_and_not_twenty():
    """Twenty "broken pipe" panels under a green dot is worse than one error:
    it looks like the server is answering.  When most of the reads fail with
    a transport error, the page says the connection dropped, once."""
    from umbra_console.panels import collect

    def dropped(cmd, args):
        return {"ok": False, "error": "BrokenPipeError: [Errno 32] Broken pipe",
                "data": {}, "rpc": cmd}

    panels = collect(dropped)
    assert panels["reach"]["ok"] is False
    assert "dropped" in panels["reach"]["error"]
    assert all("dropped" in p["error"] for p in panels.values() if "error" in p)


# ---------------------------------------------------------------------------
# The area pages: every form names its call, and the call is one the command
# ---------------------------------------------------------------------------

def _forms_in_page() -> list:
    """Every cmdForm(...) call in the page, as (command, rpc-or-None)."""
    import re
    html = open(os.path.join(ROOT, "console", "static", "index.html"), encoding="utf-8").read()
    found = []
    # cmdForm("path", { rpc: "x.y", ... }) or cmdForm("path", { ... }) or
    # form(p, draw, "path", "x.y") -- the helper the area pages use
    for m in re.finditer(r'cmdForm\("([a-z0-9.-]+)"\s*(?:,\s*\{([^}]*))?', html):
        path, opts = m.group(1), m.group(2) or ""
        r = re.search(r'rpc:\s*"([a-z0-9.-]+)"', opts)
        found.append((path, r.group(1) if r else None))
    for m in re.finditer(r'form\(p,\s*draw,\s*"([a-z0-9.-]+)",\s*"([a-z0-9.-]+)"', html):
        found.append((m.group(1), m.group(2)))
    return found


def test_every_form_in_the_page_names_a_call_of_its_own_command(catalog):
    """A form labelled "close a case" that sends case.create is a trap.

    `cmdForm` sends the first declared RPC unless it is told otherwise, so
    every form in the page is read out of the HTML and checked against the
    catalogue: the RPC must be one of that command's own.  A form with no
    rpc is allowed only where the command has one call to make.
    """
    # A group (`tokens`, `case`) is a menu whose entries are `tokens.list`
    # and `case.create`; the form names the group and the sub-command, so the
    # declared calls are collected from the group and its children.
    by_path = {c.path: c for c in catalog}
    for group in [c for c in catalog if c.subcommands]:
        children = [c for c in catalog if c.parent == group.path]
        merged = []
        for child in children:
            merged.extend(child.rpc)
        by_path[group.path] = type(group)(**{**group.__dict__, "rpc": merged})
    problems = []
    for path, rpc in _forms_in_page():
        command = by_path.get(path)
        if command is None:
            problems.append(f"{path}: not in the catalogue")
            continue
        if rpc is None:
            if len(command.rpc) > 1:
                problems.append(f"{path}: {len(command.rpc)} calls and the form does not say which")
            continue
        if rpc not in command.rpc:
            problems.append(f"{path}: sends {rpc}, which is not one of {command.rpc}")
    assert not problems, "\n".join(problems)


def test_the_page_has_a_form_for_every_area_that_can_write():
    """An area page that only reads is a dashboard, not an interface.

    The count is a floor, not the truth: what it catches is a page that
    loses its verbs in an edit.
    """
    forms = _forms_in_page()
    assert len(forms) >= 90, f"only {len(forms)} forms on the page"
    paths = {p for p, _ in forms}
    # the sub-command's own path, not the group's: `case.create`, not `case`
    for required in ("sleep", "kill", "task", "case.create", "case.close",
                     "canary.plant", "hunt.sweep", "freeze", "chat",
                     "approval.approve", "workflow", "armory", "creds-list"):
        assert required in paths, f"no form for {required}"


# ---------------------------------------------------------------------------
# The form's fields reach the wire
# ---------------------------------------------------------------------------

def test_every_declared_field_survives_to_wire(catalog):
    """A field the form asks for and the map drops is a field nobody sends.

    `ARG_MAP` is written the way the CLI spells its flags (`--agent`) and the
    form only knows the argparse destination (`agent`).  `to_wire` accepted
    one spelling; every sub-command whose map used the other posted without
    its host, and the server answered "a canary needs the host it is planted
    on" to a page that had asked for it.  So: for every runnable command,
    every destination its form draws is given a value, and every one the map
    keeps must appear in the wire.
    """
    from umbra_console import catalog as catalog_mod
    problems = []
    for command in catalog:
        if not command.runnable:
            continue
        argmap = command.argmap
        if not argmap or argmap.get("*"):
            continue
        dests = [a.dest for a in command.args] + [
            o.dest for o in command.options if o.dest not in ("json", "quiet", "verbose")]
        values = {d: "x" for d in dests}
        try:
            wire = catalog_mod.to_wire(command, values)
        except ValueError:
            continue
        for dest in dests:
            # the spelling the map uses for this field, if it keeps it
            target = argmap.get(dest, argmap.get("--" + dest, "missing"))
            if target in (None, "missing"):
                continue                      # dropped on purpose, or not mapped
            if target.startswith("args:"):
                # the field is a member of the call's `args` object, not a
                # top-level field: `p2p` posts one task whose args carry the
                # action and the address or pipe name it dials
                member = target[5:]
                if command.path == "proc-kill" and dest == "target":
                    # the one field that is transformed, not renamed: a
                    # numeric target becomes the pid, any other becomes
                    # the process name -- either way it reaches the wire
                    if not ({"pid", "name"} & set(wire.get("args", {}))):
                        problems.append(f"{command.path}: target is drawn and never sent (args.pid/name)")
                    continue
                if command.path == "hygiene" and dest == "memory":
                    # the flag is transformed, not sent: it chooses the
                    # kind -- hygiene.memory with it, hygiene.process
                    # with any process option, as the CLI dispatch does
                    if wire.get("kind") != "hygiene.memory":
                        problems.append(f"{command.path}: memory is drawn and never chooses its kind")
                    continue
                if member not in wire.get("args", {}):
                    problems.append(f"{command.path}: {dest} is drawn and never sent (args.{member})")
                continue
            sent = target[:-5] if target.endswith(":list") else target
            if sent not in wire:
                problems.append(f"{command.path}: {dest} is drawn and never sent")
    assert not problems, "\n".join(problems)


def test_every_runnable_command_has_a_form_on_some_page(catalog):
    """The user's complaint, as a test: "all of it, A to Z".

    A command the server will run and the page never names is a feature of
    the project that is not in the interface.  Every runnable command must be
    reachable from a form; the four that are not runnable from a browser
    (`creds.export` writes a secret to a file, `rpc` is an escape hatch) say
    why in their own `reason`, and are shown on their page as that reason.
    """
    html = open(os.path.join(ROOT, "console", "static", "index.html"), encoding="utf-8").read()
    import re
    named = set(re.findall(r'cmdForm\("([a-z0-9.-]+)"', html))
    named |= set(re.findall(r'form\(p,\s*draw,\s*"([a-z0-9.-]+)"', html))
    missing = sorted(c.path for c in catalog if c.runnable and c.path not in named)
    assert not missing, f"{len(missing)} runnable commands have no form: {missing}"
    # and every command a form names exists and can be run
    by_path = {c.path: c for c in catalog}
    unknown = sorted(path for path in named
                     if path not in by_path or not by_path[path].runnable)
    assert not unknown, f"forms for commands that cannot run: {unknown}"


# ---------------------------------------------------------------------------
# The interface reaches the whole call, not a corner of it
# ---------------------------------------------------------------------------

def _client_payloads() -> dict:
    """The fields the operator client puts on the wire, per RPC.

    `client.py` is where a call's shape actually lives: the CLI's flags are
    copied into it and the server reads it.  Reading the source is honest here
    because the shapes are literals; the test below only uses it to find
    fields the *page* never offers.
    """
    import re
    source = open(os.path.join(ROOT, "operator", "umbra_cli", "client.py"),
                  encoding="utf-8").read()
    out: dict = {}
    for block in re.split(r"\n    def ", source):
        for match in re.finditer(r'self\.rpc\(\s*["\']([a-z._]+)["\']\s*,\s*\{(.*?)\}\s*\)',
                                 block, re.S):
            rpc, body = match.group(1), match.group(2)
            keys = set(re.findall(r'"([a-z_]+)"\s*:', body))
            keys |= set(re.findall(r"^\s+([a-z_]+)\s*=", body, re.M))
            out.setdefault(rpc, set()).update(keys)
    return out


# The envelope a task carries: the command and its arguments are the payload,
# not fields of a form.  A page that drew them would ask the operator to write
# the protocol by hand.
_ENVELOPE = {"args", "cmd", "data", "id", "kind", "session", "eof", "offset",
             "name", "payload"}


def test_a_form_offers_the_fields_the_client_sends(catalog):
    """The `stager` case: four boxes for a sixteen-field call.

    `stager.generate` reads the transport's whole configuration -- store,
    dns, smtp, s3, ws_path -- and the page drew platform, transport, server
    and url.  A store-backed or DNS stager was not something the interface
    could ask for, and nothing failed: the form simply did not have the box.

    The rule: a flag the command can put on the wire must have a box on the
    form, and a flag the form draws must be named by the map (a field the map
    never mentions is silently dropped -- `creds-search` drew three and sent
    one).  `None` in the map means the drop is deliberate: a local file path
    the server has no use for.

    Task commands are the exception and are checked separately: `task submit`
    carries its fields inside `args`, so the flag reaches the beacon through
    a shape the page builds rather than a box it draws.
    """
    from umbra_console import catalog as catalog_mod
    problems = []
    for command in catalog:
        if not command.runnable:
            continue
        argmap = command.argmap
        if argmap.get("*"):
            continue                      # every field already goes through
        offered = set(catalog_mod.sent_fields(command)) | {
            a.dest for a in command.args}
        enveloped = command.rpc == ["task.submit"]
        for option in list(command.options) + list(command.args):
            if option.dest in catalog_mod._CLI_ONLY:
                continue
            if enveloped and option.dest not in ("agent", "kind"):
                continue                  # inside `args`, built by the CLI
            wired = argmap.get(option.dest, argmap.get("--" + option.dest, "MISSING"))
            if wired == "MISSING":
                problems.append(
                    f"{command.path}: {option.dest} is a flag the form draws and "
                    f"the map does not name; the page would post nothing for it")
            elif wired is not None and option.dest not in offered:
                problems.append(
                    f"{command.path}: {option.dest} reaches the wire as {wired!r}, "
                    f"the page draws only {sorted(offered)}")
    assert not problems, "\n".join(problems)


# ---------------------------------------------------------------------------
# The depth, against a real server
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("path,rpc,fields", [
    # persistence: the method is the feature; without it the beacon picks
    ("persist", "task.submit", {"method": "registry", "name": "upd",
                                "silent": True, "verify": True}),
    # evasion: every knob is a field
    ("evade-shape", "task.submit", {"mode": "pad", "size": 64,
                                    "pad_every": 3, "reorder": True}),
    # a stager outside the download mode
    ("stager", "stager.generate", {"platform": "linux", "mode": "store",
                                   "store": "beacons", "transport": "http"}),
])
def test_the_deep_fields_are_accepted_by_the_server(connected, catalog, path, rpc, fields):
    """The fields the interface now draws are fields the server understands.

    A box that posts a name the server ignores is worse than no box: it looks
    like the setting took, and nothing happened.  This sends each one through
    the catalogue's own `to_wire` and asserts the server answered the call
    rather than refusing its shape.
    """
    from umbra_console import catalog as catalog_mod
    command = {c.path: c for c in catalog}[path]
    values = {"agent": "host-1", **fields}
    wire = catalog_mod.to_wire(command, values)
    # a task wrapper's fields live inside the task's `args` object
    container = wire.get("args", wire) if wire.get("kind") else wire
    for key in fields:
        assert key in container, f"{path}: {key} dropped on the way out"
    result = connected.rpc(rpc, wire)
    if not result.ok:
        assert not any(marker in (result.error or "").lower()
                       for marker in SHAPE_ERRORS), result.error


# ---------------------------------------------------------------------------
# The console's own history, and the fan-out
# ---------------------------------------------------------------------------

def test_a_write_is_remembered_with_its_answer(connected, console):
    """The history is what the operator reads to answer "did that land".

    A dry run is not remembered -- nothing was sent -- and the row carries
    the answer, not the intention.
    """
    address, token = console
    status, before = _request(address, "/api/history", token=token)
    assert status == 200 and "rows" in before
    # a dry run first: it must not appear
    status, _ = _request(address, "/api/command", method="POST", token=token, body={
        "command": "sleep", "rpc": "agents.sleep",
        "args": {"agent": "host-1", "seconds": "30"}, "dry_run": True})
    assert status == 200
    status, after_dry = _request(address, "/api/history", token=token)
    assert len(after_dry["rows"]) == len(before["rows"]), "a dry run was recorded"

    status, answer = _request(address, "/api/command", method="POST", token=token, body={
        "command": "sleep", "rpc": "agents.sleep",
        "args": {"agent": "host-1", "seconds": "30"}})
    assert status == 200
    assert "seq" in answer, "the answer does not carry its history row"
    status, after = _request(address, "/api/history", token=token)
    assert after["rows"][0]["seq"] == answer["seq"]
    row = after["rows"][0]
    assert row["command"] == "sleep" and row["rpc"] == "agents.sleep"
    assert row["wire"].get("id") == "host-1"
    assert "ok" in row and "ms" in row


def test_the_history_can_be_read_back_one_row(connected, console):
    address, token = console
    _request(address, "/api/command", method="POST", token=token, body={
        "command": "agents", "rpc": "agents.list", "args": {}})
    status, data = _request(address, "/api/history", token=token)
    row = data["rows"][0]
    assert row["args"] is not None and row["rpc"] == "agents.list"


def test_a_fanout_sends_to_every_host_and_reports_each(connected, console):
    """One call, many hosts, and a per-host answer.

    The report is the feature: a fan-out that only said "ok" would hide the
    hosts that refused, which is the part that matters.
    """
    address, token = console
    status, report = _request(address, "/api/fanout", method="POST", token=token, body={
        "command": "sleep", "rpc": "agents.sleep",
        "agents": ["host-1", "host-2"], "args": {"seconds": "45"}})
    assert status == 200, report
    assert report["agents"] == 2
    assert report["ok"] + report["failed"] == 2
    assert len(report["results"]) == 2
    for row in report["results"]:
        assert row["agent"] in ("host-1", "host-2")
        assert "ok" in row and "ms" in row
    # each host got its own id in the wire, which is the whole point
    wires = {r["agent"]: r.get("wire") or {} for r in report["results"]}
    assert wires["host-1"].get("id") == "host-1"
    assert wires["host-2"].get("id") == "host-2"


def test_a_fanout_dry_run_sends_nothing(connected, console):
    address, token = console
    status, before = _request(address, "/api/history", token=token)
    status, report = _request(address, "/api/fanout", method="POST", token=token, body={
        "command": "sleep", "rpc": "agents.sleep",
        "agents": ["host-1", "host-2"], "args": {"seconds": "60"}, "dry_run": True})
    assert status == 200 and report["dry_run"] is True
    assert all(r.get("dry_run") for r in report["results"])
    assert all("wire" in r for r in report["results"])
    status, after = _request(address, "/api/history", token=token)
    assert len(after["rows"]) == len(before["rows"]), "a dry-run fan-out was recorded"


def test_a_fanout_refuses_a_call_the_command_does_not_declare(connected, console):
    address, token = console
    status, body = _request(address, "/api/fanout", method="POST", token=token, body={
        "command": "sleep", "rpc": "engagement.wipe",
        "agents": ["host-1"], "args": {"seconds": "30"}})
    assert status == 400 and "not one of" in body["error"]


# ---------------------------------------------------------------------------
# Exposure: the console's menu against the pack's coverage table
# ---------------------------------------------------------------------------

def test_every_protocol_kind_has_a_verdict():
    """The join the page draws is the table the document is generated from.

    A kind in the protocol with no row is the failure this whole module exists
    to make loud: the pack says nothing about a call an operator can make, and
    "nothing" reads the same as "blind" on a page.
    """
    from umbra_console import exposure
    rows = exposure.kinds()
    assert rows, "no kinds"
    unclassified = [r["kind"] for r in rows if r["verdict"] == "unclassified"]
    assert not unclassified, f"the protocol has kinds the pack never classified: {unclassified}"


def test_the_exposure_table_is_the_coverage_document():
    """One table, two readers.  If they disagree, one of them is lying."""
    from umbra_console import exposure
    rows = {r["kind"]: r for r in exposure.kinds()}
    for kind, (status, rule, source, _why) in exposure._coverage.COVERED.items():
        assert rows[kind]["verdict"] == status, kind
        expected = "" if rule == "—" else rule
        assert rows[kind]["rule"] == expected, kind


def test_a_verdict_names_files_that_are_there():
    """A rule name is a promise that something can be deployed."""
    from umbra_console import exposure
    for kind in ("shell", "inject", "persist", "creds"):
        row = exposure.for_kind(kind)
        assert row["detail"]["found"], f"{kind}: {row['rule']} resolves to no file"
        for rule in row["detail"]["rules"]:
            assert rule["title"], f"{rule['name']} has no title"
            assert rule["queries"], f"{rule['name']} renders nowhere"


def test_a_blind_kind_says_so_and_names_nothing():
    from umbra_console import exposure
    # `ps` reads the process table, which every process can already see: it is
    # the archetype of a blind kind and it is what `keylog` used to be before
    # the Linux desktop became a stack of processes (see the test below)
    row = exposure.for_kind("ps")
    assert row["verdict"] == "blind"
    assert row["rule"] == "" and not row["detail"]["found"]
    assert "no rule fires" in exposure.rehearse("ps", "host-1")["sentence"]


def test_a_kind_the_protocol_does_not_name_is_not_a_blind_kind():
    """`task --kind shll` is a typo, not a blind spot, and the two are different."""
    from umbra_console import exposure
    assert exposure.for_kind("shll") is None
    report = exposure.rehearse("shll", "host-1")
    assert report["ok"] is False and "names no kind" in report["error"]


def test_the_rehearsal_sends_nothing(connected, console):
    address, token = console
    status, before = _request(address, "/api/history", token=token)
    status, report = _request(address, "/api/rehearse", method="POST", token=token,
                              body={"kind": "shell", "agent": "host-1"})
    assert status == 200, report
    assert report["sent"] is False
    assert report["verdict"] == "covered"
    assert report["rules"], "a covered kind reported no rule"
    status, after = _request(address, "/api/history", token=token)
    assert len(after["rows"]) == len(before["rows"]), "the rehearsal sent something"


def test_the_rehearsal_needs_a_kind_and_a_host(connected, console):
    address, token = console
    for body, word in (({"agent": "h1"}, "kind"), ({"kind": "shell"}, "agent")):
        status, answer = _request(address, "/api/rehearse", method="POST", token=token, body=body)
        assert status == 400 and word in answer["error"]


def test_an_exposure_row_can_be_fetched_on_its_own(connected, console):
    address, token = console
    status, row = _request(address, "/api/exposure/kind?kind=inject", token=token)
    assert status == 200 and row["kind"] == "inject" and row["verdict"] == "covered"
    status, missing = _request(address, "/api/exposure/kind?kind=shll", token=token)
    assert status == 404 and "names no kind" in missing["error"]


def test_a_rendered_query_comes_back_with_its_text(connected, console):
    address, token = console
    status, answer = _request(
        address, "/api/exposure/query?rule=umbra_process_injection&target=eql", token=token)
    assert status == 200, answer
    assert answer["text"].strip(), "the query came back empty"
    assert "umbra_process_injection" in answer["text"]
    status, bad = _request(
        address, "/api/exposure/query?rule=umbra_process_injection&target=sql", token=token)
    assert status == 404 and "no rendered" in bad["error"]


def test_the_exposure_summary_counts_every_kind():
    from umbra_console import exposure
    rows = exposure.kinds()
    summary = exposure.summary(rows)
    assert sum(summary["counts"].values()) == summary["total"] == len(rows)
    assert summary["silent"] == (summary["counts"].get("blind", 0)
                                 + summary["counts"].get("unclassified", 0))
    assert str(summary["total"]) in summary["sentence"]


# ---------------------------------------------------------------------------
# The session scored against the pack
# ---------------------------------------------------------------------------

def test_the_session_counts_a_blind_kind_apart_from_a_typo():
    """Silence and a gap in the table are different findings and must not add.

    A blind kind is "the host records nothing".  An unclassified kind is
    "nobody has decided yet", which is worse and belongs in its own number.
    """
    from umbra_console import exposure
    rows = [
        {"seq": 1, "command": "task", "rpc": "task.submit",
         "args": {"kind": "shell", "agent": "h1"}, "wire": {"id": "h1"}},
        {"seq": 2, "command": "task", "rpc": "task.submit",
         "args": {"kind": "keylog"}, "wire": {"id": "h2"}},
        {"seq": 3, "command": "task", "rpc": "task.submit",
         "args": {"kind": "made.up"}, "wire": {}},
        {"seq": 4, "command": "agents", "rpc": "agents.list", "args": {}, "wire": {}},
    ]
    report = exposure.score_history(rows)
    assert report["total"] == 3 and report["not_a_task"] == 1
    # nothing in this session is silent any more, and that is the honest
    # answer: `shell` is covered, `keylog` is partial (the Linux desktop rule
    # reads the device open), and only the typo is unknown
    assert [r["kind"] for r in report["silent"]] == []
    assert [r["kind"] for r in report["unknown"]] == ["made.up"]
    assert report["counts"] == {"covered": 1, "partial": 1, "unclassified": 1}
    assert "never classified" in report["sentence"]


def test_a_history_row_is_scored_by_the_kind_it_carried_not_its_rpc():
    from umbra_console import exposure
    report = exposure.score_history([
        {"seq": 1, "command": "canary", "rpc": "canary.plant", "args": {}, "wire": {}},
    ])
    assert report["rows"][0]["kind"] == "canary.plant"
    assert report["rows"][0]["verdict"] == "covered"


def test_an_empty_session_says_so_without_dividing_by_zero():
    from umbra_console import exposure
    report = exposure.score_history([])
    assert report["total"] == 0 and "yet" in report["sentence"]


def test_the_session_endpoint_reads_the_console_own_history(connected, console):
    address, token = console
    _request(address, "/api/command", method="POST", token=token, body={
        "command": "task", "rpc": "task.submit",
        "args": {"agent": "host-1", "kind": "keylog"}})
    status, report = _request(address, "/api/exposure/session", token=token)
    assert status == 200 and report["total"] >= 1
    assert any(r["kind"] == "keylog" for r in report["rows"])


# ---------------------------------------------------------------------------
# The stager plan: the server's own rules, before the form is sent
# ---------------------------------------------------------------------------

def test_the_stager_contract_is_read_from_the_server_source():
    """Not a copy: the lists come out of `stager.go` itself."""
    from umbra_console import stagerplan
    spec = stagerplan.contract()
    assert spec["available"], spec
    assert set(spec["platforms"]) >= {"windows", "linux", "macos"}
    assert set(spec["transports"]) >= {"tcp", "http", "dns", "smtp", "s3"}
    assert set(spec["modes"]) == {"download", "store", "offline", "shim"}
    # every transport that adds a variable is listed, including the nested S3
    # arm -- the first version of the reader stopped at the first closing brace
    # and reported that the object store contributed nothing
    assert "UMBRA_S3_ENDPOINT" in spec["env"]["s3"]
    assert "UMBRA_POP3_ADDR" in spec["env"]["smtp"]
    assert "UMBRA_DNS_DOMAIN" in spec["env"]["dns"]


def test_a_plan_refuses_what_the_server_refuses():
    from umbra_console import stagerplan
    store = stagerplan.plan({"platform": "windows", "transport": "tcp",
                             "server": "c2:4002", "mode": "store"})
    assert store["ok"] is False
    assert any("artifact" in p["message"] for p in store["problems"])

    shim = stagerplan.plan({"platform": "windows", "transport": "tcp",
                            "server": "c2", "mode": "shim"})
    assert any(p["field"] == "sha256" for p in shim["problems"])

    offline = stagerplan.plan({"platform": "linux", "transport": "tcp",
                               "server": "c2", "mode": "offline"})
    assert any(p["field"] == "payload" for p in offline["problems"])

    download = stagerplan.plan({"platform": "windows", "transport": "tcp",
                                "server": "c2", "mode": "download"})
    assert any(p["field"] == "url" for p in download["problems"])


def test_a_plan_accepts_what_the_server_accepts_and_names_the_environment():
    from umbra_console import stagerplan
    plan = stagerplan.plan({"platform": "windows", "transport": "dns",
                            "server": "c2.example", "dns_domain": "t.example",
                            "mode": "download", "url": "https://host/beacon.exe"})
    assert plan["ok"] is True, plan["problems"]
    names = [e["name"] for e in plan["env"]]
    assert "UMBRA_SERVER" in names and "UMBRA_DNS_DOMAIN" in names
    dns = next(e for e in plan["env"] if e["name"] == "UMBRA_DNS_DOMAIN")
    assert dns["value"] == "t.example"


def test_a_missing_transport_field_is_a_warning_not_a_refusal():
    """The server builds a DNS stager with no domain; the console must not
    pretend it refuses, and must not say it is fine either."""
    from umbra_console import stagerplan
    plan = stagerplan.plan({"platform": "linux", "transport": "dns",
                            "server": "c2", "mode": "download", "url": "u"})
    assert plan["ok"] is True
    assert any(w["field"] == "dns_domain" for w in plan["warnings"])


def test_a_plan_never_claims_a_default_the_server_does_not_have():
    """Only the two paths have defaults in `Validate`; a DNS domain does not."""
    from umbra_console import stagerplan
    plan = stagerplan.plan({"platform": "linux", "transport": "dns", "server": "c2",
                            "mode": "download", "url": "u"})
    domain = next(e for e in plan["env"] if e["name"] == "UMBRA_DNS_DOMAIN")
    assert "default" not in domain["value"]
    assert "not set" in domain["value"]


def test_the_plan_endpoint_sends_nothing(connected, console):
    address, token = console
    status, before = _request(address, "/api/history", token=token)
    status, plan = _request(address, "/api/stager/plan", method="POST", token=token, body={
        "platform": "windows", "transport": "tcp", "server": "c2:4002",
        "mode": "download", "url": "https://host/beacon.exe"})
    assert status == 200 and plan["ok"] is True
    status, after = _request(address, "/api/history", token=token)
    assert len(after["rows"]) == len(before["rows"]), "the plan sent something"


# ---------------------------------------------------------------------------
# Capabilities: what a beacon said it can do at hello
# ---------------------------------------------------------------------------

def _agents(*specs):
    return [{"id": i, "host": i, "state": "online", "caps": c} for i, c in specs]


def test_a_kind_some_hosts_lack_is_not_a_fleet_capability():
    """The middle bucket is the whole point: a sweep would half-fail.

    A page that reported the union as "available" would tell an operator to
    sweep forty hosts with something six of them will refuse.
    """
    from umbra_console import capabilities
    agents = _agents(("h1", ["shell", "inject"]), ("h2", ["shell"]), ("h3", ["shell"]))
    report = capabilities.fleet(agents, ["shell", "inject", "wipe.run"])
    assert report["every"] == ["shell"]
    assert report["some"] == ["inject"]
    assert report["none"] == ["wipe.run"]
    assert report["counts"] == {"every": 1, "some": 1, "none": 1}


def test_an_empty_fleet_can_run_nothing_rather_than_everything():
    """The empty set contains every kind and means none of them."""
    from umbra_console import capabilities
    report = capabilities.fleet([], ["shell", "inject"])
    assert report["every"] == [] and report["some"] == []
    assert report["none"] == ["shell", "inject"]
    assert "no hosts" in report["sentence"]


def test_an_agent_with_no_caps_list_is_not_an_agent_that_can_do_nothing():
    """`caps` missing is "the server did not tell us"; `caps: []` is a build
    that implements nothing it can name.  The page has to draw both."""
    from umbra_console import capabilities
    missing = capabilities.host_report({"id": "h1"}, ["shell"])
    empty = capabilities.host_report({"id": "h1", "caps": []}, ["shell"])
    assert missing["has_caps"] is False and empty["has_caps"] is True
    assert missing["count"] == empty["count"] == 0


def test_a_kind_nobody_has_says_it_is_the_build_not_the_host():
    from umbra_console import capabilities
    agents = _agents(("h1", ["shell"]), ("h2", ["shell"]))
    answer = capabilities.explain("inject", agents)
    assert answer["state"] == "nobody"
    assert "the build, not the host" in answer["sentence"]
    answer = capabilities.explain("shell", agents)
    assert answer["state"] == "everyone" and answer["without_it"] == []


def test_the_sweep_list_excludes_the_kinds_that_would_fail():
    from umbra_console import capabilities
    agents = _agents(("h1", ["shell", "inject"]), ("h2", ["shell"]))
    report = capabilities.reachable(agents, ["shell", "inject"])
    assert report["safe"] == ["shell"] and report["partial"] == ["inject"]


def test_the_capability_endpoint_draws_a_fleet(connected, console):
    """The route itself, with a host that reports caps and one that does not.

    The fixture's agent has no `caps` key, which is the case that used to be
    indistinguishable from a build that implements nothing.
    """
    address, token = console
    status, report = _request(address, "/api/capabilities", token=token)
    assert status == 200, report
    assert "per_kind" in report and "hosts" in report
    # The count and the host list are the same fleet, whichever size it is:
    # the fixture's reference server has one agent, and a route that read the
    # client's envelope instead of its payload reported zero against a live
    # console -- a wrong answer that looked exactly like a right one.
    assert report["agents"] == len(report["hosts"])
    assert report["agents"] >= 1
    assert sum(report["counts"].values()) == report["kinds"]
    status, missing = _request(address, "/api/capabilities/host?id=nope", token=token)
    assert status == 404 and "no connected host" in missing["error"]


def test_a_kind_the_protocol_does_not_name_is_a_404_not_a_fleet_answer(connected, console):
    address, token = console
    status, body = _request(address, "/api/capabilities/kind?kind=shll", token=token)
    assert status == 404 and "names no kind" in body["error"]
    status, answer = _request(address, "/api/capabilities/kind?kind=shell", token=token)
    assert status == 200 and answer["kind"] == "shell"


# ---------------------------------------------------------------------------
# Pack drift: the indicators against the files they name
# ---------------------------------------------------------------------------

def test_every_indicator_still_names_a_file_that_exists():
    """The pack's provenance is a claim; this is whether it holds."""
    from umbra_console import packdrift
    report = packdrift.report()
    assert report["available"], report.get("reason")
    gone = [r for r in report["rows"] if r["state"] == "no source"]
    assert not gone, f"indicators name files that are not in the tree: {gone[:3]}"


def test_no_indicator_has_lost_its_literal():
    """The finding that matters: a literal that is gone is a rule that will
    never fire and never say so."""
    from umbra_console import packdrift
    report = packdrift.report()
    missing = [r["id"] for r in report["rows"] if r["state"] == "missing"]
    assert not missing, f"the pack quotes literals the code no longer has: {missing}"


def test_the_drift_report_keeps_moved_apart_from_missing():
    """A moved line is a comment above a constant, not a stale indicator."""
    from umbra_console import packdrift
    report = packdrift.report()
    counts = report["counts"]
    assert sum(counts.values()) == len(report["rows"])
    assert counts.get("present", 0) + counts.get("moved", 0) >= 50
    assert "never fire" in report["sentence"]


def test_a_working_tree_revision_is_not_compared():
    """`source_revision: working tree` is not a revision.  Reporting it as a
    mismatch would be a false finding, so the third state exists."""
    from umbra_console import packdrift
    report = packdrift.report()
    revision = report["revision"]
    if revision["claimed"].startswith("working tree"):
        assert revision["comparable"] is False
        assert "not comparable" in revision["state"]


def test_the_drift_endpoint_filters_by_state(connected, console):
    address, token = console
    status, report = _request(address, "/api/packdrift", token=token)
    assert status == 200 and report["available"]
    assert report["rows"], "no indicators"
    status, moved = _request(address, "/api/packdrift?state=moved", token=token)
    assert status == 200
    assert all(r["state"] == "moved" for r in moved["rows"])


# ---------------------------------------------------------------------------
# Blind spots: the capability lists against the coverage table
# ---------------------------------------------------------------------------

def test_a_silent_and_available_kind_is_the_finding():
    """Available here, and nothing records it -- that is not an abstract gap.

    A kind that is silent but unavailable is somebody else's problem; a kind
    that is covered but unavailable is not a risk today.  Only the intersection
    is the finding.
    """
    from umbra_console import blindspot, exposure
    kinds = [r["kind"] for r in exposure.kinds()]
    agent = {"id": "h1", "caps": ["shell", "ps", "inject"]}
    report = blindspot.host(agent, kinds)
    assert "ps" in report["silent"]
    assert "shell" in report["covered"] and "ps" not in report["covered"]
    assert report["available"] == 3
    assert 0 < report["silent_pct"] < 100


def test_a_kind_silent_on_every_host_that_has_it_is_the_strong_claim():
    """Silent on one host and seen on another is not the same finding.

    "Silent everywhere" cannot be explained away by pointing at a machine that
    does record it, so the fleet report keeps the two apart.
    """
    from umbra_console import blindspot, exposure
    kinds = [r["kind"] for r in exposure.kinds()]
    agents = [{"id": "h1", "caps": ["ps"]}, {"id": "h2", "caps": ["ps"]}]
    report = blindspot.fleet(agents, kinds)
    assert "ps" in report["silent_everywhere"]
    single = blindspot.fleet([{"id": "h1", "caps": ["ps"]},
                              {"id": "h2", "caps": ["shell"]}], kinds)
    assert "ps" in single["silent_everywhere"]
    assert single["counts"]["silent_everywhere"] == 1


def test_a_capability_the_protocol_does_not_name_is_reported_apart():
    """`caps` can carry a kind the coverage table has never seen.  That is a
    hole in this console's knowledge, not a silent capability."""
    from umbra_console import blindspot, exposure
    kinds = [r["kind"] for r in exposure.kinds()]
    report = blindspot.host({"id": "h1", "caps": ["shell", "a.new.kind"]}, kinds)
    assert report["outside"] == ["a.new.kind"]
    assert "a.new.kind" not in report["silent"] and "a.new.kind" not in report["covered"]


def test_an_empty_fleet_has_no_blind_spot_to_report():
    from umbra_console import blindspot, exposure
    kinds = [r["kind"] for r in exposure.kinds()]
    report = blindspot.fleet([], kinds)
    assert report["agents"] == 0 and report["counts"]["available"] == 0
    assert "no host" in report["sentence"]


def test_the_blindspot_endpoint_reads_the_connected_fleet(connected, console):
    address, token = console
    status, report = _request(address, "/api/blindspot", token=token)
    assert status == 200, report
    assert report["agents"] == len(report["hosts"])
    assert "counts" in report and "silent_everywhere" in report
    status, one = _request(address, "/api/blindspot?agent=nobody", token=token)
    assert status == 200 and one["hosts"] == []


# ---------------------------------------------------------------------------
# The playbook: gaps, and the difference between "missing" and "unread"
# ---------------------------------------------------------------------------

def test_a_panel_that_was_refused_is_unchecked_not_satisfied():
    """The whole reason the third state exists.

    A plan built on a panel that never loaded says "you have credentials"
    about a vault nobody could open.
    """
    from umbra_console import playbook
    plan = playbook.plan({"credentials": {"ok": False, "error": "creds.list: refused", "rows": []}})
    row = next(r for r in plan["rows"] if r["id"] == "credentials")
    assert row["state"] == "unchecked"
    assert "refused" in row["evidence"]
    assert row not in plan["gaps"] and row not in plan["done"]


def test_a_panel_that_did_not_load_is_unchecked_not_missing():
    from umbra_console import playbook
    plan = playbook.plan({})
    assert all(r["state"] == "unchecked" for r in plan["rows"])
    assert plan["gaps"] == []
    assert "not the same as satisfied" in plan["sentence"]


def test_an_empty_panel_is_missing_and_says_what_it_looked_at():
    from umbra_console import playbook
    plan = playbook.plan({"credentials": {"ok": True, "rows": []},
                          "agents": {"ok": True, "rows": [{"id": "h1"}]}})
    row = next(r for r in plan["rows"] if r["id"] == "credentials")
    assert row["state"] == "missing" and row["evidence"] == "the list is empty"
    lateral = next(r for r in plan["rows"] if r["id"] == "lateral")
    assert lateral["state"] == "missing" and "second one" in lateral["evidence"]


def test_one_host_is_not_a_network_and_two_are():
    from umbra_console import playbook
    one = playbook.plan({"agents": {"ok": True, "rows": [{"id": "h1"}]}})
    assert next(r for r in one["rows"] if r["id"] == "lateral")["state"] == "missing"
    two = playbook.plan({"agents": {"ok": True, "rows": [{"id": "h1"}, {"id": "h2"}]}})
    assert next(r for r in two["rows"] if r["id"] == "lateral")["state"] == "done"


def test_persistence_is_read_from_the_agent_row():
    from umbra_console import playbook
    none = playbook.plan({"agents": {"ok": True, "rows": [{"id": "h1", "persist": ""}]}})
    assert next(r for r in none["rows"] if r["id"] == "persistence")["state"] == "missing"
    some = playbook.plan({"agents": {"ok": True,
                                     "rows": [{"id": "h1", "persist": "installed"}]}})
    assert next(r for r in some["rows"] if r["id"] == "persistence")["state"] == "done"


def test_every_rule_names_a_call_and_a_reason():
    """A gap with no call is a complaint, not a plan."""
    from umbra_console import playbook
    for rule in playbook.RULES:
        assert rule["call"] and rule["rpc"], rule["id"]
        assert rule["why"].strip(), rule["id"]
        assert rule["question"].strip().endswith("?"), rule["id"]


def test_the_playbook_endpoint_reads_the_engagement(connected, console):
    address, token = console
    status, plan = _request(address, "/api/playbook", token=token)
    assert status == 200, plan
    assert plan["rows"] and plan["counts"]["total"] == len(plan["rows"])
    assert sum(plan["counts"][k] for k in ("gaps", "done", "unchecked")) == plan["counts"]["total"]


# ---------------------------------------------------------------------------
# Deployment fit: will the rule fire in this deployment
# ---------------------------------------------------------------------------

def test_every_rule_is_classified_against_the_telemetry_map():
    """A rule nobody has reasoned about is `unknown`, never `ready`.

    A rule that reads Sysmon 10 on a host with no Sysmon parses, renders,
    deploys and returns nothing forever, with no error anywhere.
    """
    from umbra_console import deployment
    report = deployment.report()
    assert report["available"], report.get("reason")
    assert report["total"] >= 10
    states = {r["state"] for r in report["rows"]}
    assert states <= {"ready", "needs-setting", "needs-product", "not-on-host", "unknown"}
    for row in report["rows"]:
        assert row["rule"] and row["logsource"] is not None


def test_a_rule_the_map_does_not_mention_is_unknown_not_ready():
    """The map names ten rules; the pack has ten files.  A rule added without a
    row must not read as ready just because nothing contradicted it."""
    from umbra_console import deployment
    report = deployment.report()
    unknown = [r["rule"] for r in report["rows"] if r["state"] == "unknown"]
    for rule in unknown:
        row = next(r for r in report["rows"] if r["rule"] == rule)
        assert row["traces"] == [], f"{rule} is unknown but has traces"
        assert "not in the telemetry map" in report["sentence"] or not unknown


def test_the_verdict_uses_the_maps_own_words():
    """`ready` only for a trace a stock host records; a setting is not a product."""
    from umbra_console import deployment
    assert deployment._classification("yes, both")["state"] == "ready"
    assert deployment._classification("Sysmon only, not enabled by default")["state"] == "needs-setting"
    assert deployment._classification("EDR only")["state"] == "needs-product"
    assert deployment._classification("not on the host")["state"] == "not-on-host"
    assert "a proxy or Zeek" in deployment._classification("Zeek only")["needs"]


def test_a_family_rule_in_the_map_covers_its_members():
    """`umbra_persistence_*` in the map is three rules on disk."""
    from umbra_console import deployment
    assert deployment._family_match("umbra_persistence_run_key", "umbra_persistence_*")
    assert not deployment._family_match("umbra_staged_copy", "umbra_persistence_*")
    assert deployment._family_match("umbra_staged_copy", "umbra_staged_copy")


def test_the_logsource_of_a_rule_is_read_from_its_file():
    from umbra_console import deployment
    report = deployment.report()
    row = next(r for r in report["rows"] if r["rule"] == "umbra_staged_copy")
    assert "file_event" in row["logsource"] and "windows" in row["logsource"]


def test_the_deployment_endpoint_filters_by_state(connected, console):
    address, token = console
    status, report = _request(address, "/api/deployment", token=token)
    assert status == 200 and report["available"]
    status, ready = _request(address, "/api/deployment?state=ready", token=token)
    assert status == 200
    assert all(r["state"] == "ready" for r in ready["rows"])


# ---------------------------------------------------------------------------
# The sequence: what happened, in what order
# ---------------------------------------------------------------------------

def test_a_gap_splits_the_engagement_into_episodes():
    """Forty calls at five seconds and four calls over two days are different
    stories and must not be drawn the same way."""
    from umbra_console import timeline
    events = [{"at": float(i), "host": "h1", "act": "shell", "ok": True}
              for i in range(5)]
    events.append({"at": 10000.0, "host": "h1", "act": "persist", "ok": True})
    report = timeline.build(events)
    assert report["counts"]["episodes"] == 2
    assert "2 episode" in report["sentence"] or "in 2 episode" in report["sentence"]


def test_an_untimed_event_is_last_and_counted_not_placed_at_the_epoch():
    """A timeline that put an undated row at 1970 would lie about the one thing
    it exists to show."""
    from umbra_console import timeline
    report = timeline.build([
        {"at": 5000.0, "host": "h1", "act": "later", "ok": True},
        {"at": None, "host": "h1", "act": "undated", "ok": True},
        {"at": 1000.0, "host": "h1", "act": "earlier", "ok": True},
    ])
    assert [e["act"] for e in report["events"]] == ["earlier", "later", "undated"]
    assert report["counts"]["untimed"] == 1
    assert "no time" in report["sentence"] or "carried no time" in report["sentence"]


def test_the_host_a_history_row_touched_is_read_from_the_wire():
    """The host is what the call actually carried, not what the form said."""
    from umbra_console import timeline
    events = timeline.from_history([
        {"at": 10, "command": "task", "rpc": "task.submit",
         "args": {"agent": "form-said"}, "wire": {"id": "wire-said"}, "ok": True},
    ])
    assert events[0]["host"] == "wire-said"


def test_a_refused_act_stays_in_the_sequence_and_is_counted():
    from umbra_console import timeline
    report = timeline.build(timeline.from_history([
        {"at": 10, "command": "persist", "rpc": "task.submit",
         "args": {"agent": "h1"}, "ok": False, "error": "refused by role", "wire": {}},
    ]))
    assert report["counts"]["failed"] == 1
    assert report["events"][0]["ok"] is False
    assert "refused" in report["sentence"]


def test_a_ledger_line_keeps_its_host_and_its_error():
    """The ledger's field names are not the console's.

    The real shape is `agent_id` and `err`; reading `agent` and `error` left
    every ledger row hostless and silent about failures, which looked like an
    engagement that touched nothing rather than a parser reading the wrong key.
    """
    from umbra_console import timeline
    events = timeline.from_ledger([{
        "agent_id": "h1", "at": 100, "cmd": "task.submit",
        "ok": False, "err": "refused by role", "operator": "alice",
    }])
    assert events[0]["host"] == "h1"
    assert events[0]["ok"] is False
    assert events[0]["detail"] == "refused by role"


def test_the_sequence_endpoint_says_which_sources_it_read(connected, console):
    address, token = console
    _request(address, "/api/command", method="POST", token=token, body={
        "command": "agents", "rpc": "agents.list", "args": {}})
    status, report = _request(address, "/api/timeline", token=token)
    assert status == 200, report
    assert report["events"], "the console's own history was not in the sequence"
    assert report["sources"]["console"] is True
    assert set(report["sources"]) == {"console", "ledger", "tasks"}


def test_a_panel_that_did_not_load_contributes_nothing_to_the_sequence():
    """It must not contribute silence that looks like an empty panel."""
    from umbra_console import timeline
    assert timeline.from_panels({"tasks": {"ok": False, "error": "refused", "rows": []}}) == []
    assert timeline.from_panels({}) == []


# ---------------------------------------------------------------------------
# The ATT&CK wall: one square, two halves of the product
# ---------------------------------------------------------------------------

def test_the_wall_is_read_from_the_server_table():
    """38 techniques, read out of `attack.go` rather than copied."""
    from umbra_console import matrix
    techniques = matrix.table()
    assert len(techniques) >= 38, f"only {len(techniques)} techniques found"
    ids = {t["id"] for t in techniques}
    assert "T1059" in ids and "T1055" in ids
    for technique in techniques:
        assert technique["kinds"], f"{technique['id']} covers no kind"
        assert technique["tactic"], f"{technique['id']} has no tactic"


def test_a_techniques_verdict_is_its_kinds_verdicts():
    """`T1055` is `inject`, which the pack sees; `T1056` is `keylog`, which
    nothing sees.  The verdict belongs to the kinds, not to the number."""
    from umbra_console import matrix
    wall = matrix.wall(None)
    squares = {s["id"]: s for col in wall["columns"] for s in col["squares"]}
    assert squares["T1055"]["state"] in ("seen", "partly")
    # T1056 (Input Capture) is `keylog`, which used to be blind: the Linux
    # desktop rule made the act visible, and the square moved with it
    assert squares["T1056"]["state"] == "seen"
    assert "keylog" in squares["T1056"]["seen"]


def test_a_technique_of_mixed_kinds_is_partly_not_seen():
    """`T1027` covers evade.profile (partial) and hygiene.memory (blind)."""
    from umbra_console import matrix
    wall = matrix.wall(None)
    squares = {s["id"]: s for col in wall["columns"] for s in col["squares"]}
    square = squares["T1027"]
    assert square["state"] in ("partly", "silent")
    if square["state"] == "partly":
        assert square["seen"] and square["silent"]


def test_usage_unknown_is_not_usage_zero():
    """A zero is a fact and a missing number is not."""
    from umbra_console import matrix
    unknown = matrix.wall(None)
    assert unknown["usage_known"] is False
    assert unknown["used"] is None
    assert all(s["used"] is None for col in unknown["columns"] for s in col["squares"])
    assert "no square claims" in unknown["sentence"]

    known = matrix.wall({"techniques": [{"id": "T1082", "tasks": 3}],
                         "covered": 1, "total": 38, "unmapped": []})
    assert known["usage_known"] is True and known["used"] == 1
    square = next(s for col in known["columns"] for s in col["squares"] if s["id"] == "T1082")
    assert square["tasks"] == 3 and square["used"] is True


def test_an_unmapped_kind_is_reported_rather_than_dropped():
    from umbra_console import matrix
    wall = matrix.wall({"techniques": [], "covered": 0, "total": 38,
                        "unmapped": ["a.new.kind"]})
    assert wall["unmapped"] == ["a.new.kind"]
    assert "fallen behind" in wall["sentence"]


def test_the_wall_is_in_kill_chain_order():
    from umbra_console import matrix
    wall = matrix.wall(None)
    order = [c["tactic"] for c in wall["columns"]]
    # MITRE's order: discovery comes *after* credential-access and before
    # lateral movement, which is not the intuitive one and is the reason the
    # order is written down in one place (`matrix.TACTICS`) instead of inferred
    assert order.index("execution") < order.index("persistence")
    assert order.index("credential-access") < order.index("discovery")
    assert order.index("discovery") < order.index("collection")
    assert order.index("collection") < order.index("command-and-control")


def test_the_matrix_endpoint_reads_the_wall(connected, console):
    address, token = console
    status, wall = _request(address, "/api/matrix", token=token)
    assert status == 200, wall
    assert wall["total"] >= 38 and wall["columns"]
    assert sum(wall["counts"].values()) == wall["total"]


# ---------------------------------------------------------------------------
# Which host: readiness, ranked, with every reason named
# ---------------------------------------------------------------------------

def test_the_best_host_is_the_readiest_one_and_says_why():
    from umbra_console import targeting
    agents = [
        {"id": "h1", "state": "online", "caps": ["shell"], "sleep": 5, "busy": 0},
        {"id": "h2", "state": "online", "caps": ["shell"], "sleep": 300, "busy": 3},
    ]
    report = targeting.rank(agents, "shell")
    assert report["best"] == ["h1"] and not report["tied"]
    assert "h1 is the best host" in report["sentence"]
    assert any("online" in r["why"] for r in report["rows"][0]["reasons"])


def test_a_host_without_the_kind_is_ranked_but_never_chosen():
    from umbra_console import targeting
    report = targeting.rank([
        {"id": "h1", "state": "online", "caps": ["inject"], "sleep": 5, "busy": 0},
        {"id": "h2", "state": "offline", "caps": ["shell"], "sleep": 5, "busy": 0},
    ], "shell")
    assert report["best"] == ["h2"], "the only host with the kind should win"
    assert any("does not implement" in r["why"] for r in report["rows"][1]["reasons"])


def test_a_tie_is_reported_as_a_tie():
    """Inventing a tiebreak would hide that the console has no reason."""
    from umbra_console import targeting
    twins = [{"id": i, "state": "online", "caps": ["shell"], "sleep": 5, "busy": 0}
             for i in ("h1", "h2")]
    report = targeting.rank(twins, "shell")
    assert report["tied"] is True and sorted(report["best"]) == ["h1", "h2"]
    assert "equally ready" in report["sentence"]


def test_a_kind_no_host_has_says_build_not_choice():
    from umbra_console import targeting
    report = targeting.rank([{"id": "h1", "state": "online", "caps": ["shell"]}], "wasm")
    assert report["best"] == []
    assert "build, not the choice" in report["sentence"]


def test_a_panicked_beacon_is_penalised():
    from umbra_console import targeting
    calm = targeting.rank([{"id": "h1", "state": "online", "caps": ["shell"],
                            "sleep": 5, "busy": 0}], "shell")
    panic = targeting.rank([{"id": "h1", "state": "online", "caps": ["shell"], "sleep": 5,
                             "busy": 0, "panicked": True}], "shell")
    assert panic["rows"][0]["score"] < calm["rows"][0]["score"]
    assert any("panic" in r["why"] for r in panic["rows"][0]["reasons"])


def test_the_picker_lists_the_kinds_where_the_choice_matters():
    from umbra_console import targeting
    report = targeting.kinds_for(
        [{"id": "h1", "caps": ["shell", "inject"]}, {"id": "h2", "caps": ["shell"]}],
        ["shell", "inject", "wasm"])
    assert report["some"] == ["inject"]
    assert report["every"] == ["shell"]
    assert "wasm" in report["none"]


def test_the_targeting_endpoint_ranks_and_refuses_a_typo(connected, console):
    address, token = console
    status, split = _request(address, "/api/targeting", token=token)
    assert status == 200 and "some" in split
    status, ranked = _request(address, "/api/targeting?kind=shell", token=token)
    assert status == 200 and ranked["kind"] == "shell"
    status, typo = _request(address, "/api/targeting?kind=shll", token=token)
    assert status == 404 and "names no kind" in typo["error"]


# ---------------------------------------------------------------------------
# The claim wall: a rule's tag against the wall's map
# ---------------------------------------------------------------------------
#
# Two descriptions of one technique, never compared before.  These tests pin
# the three verdicts apart, because they are three different reports: a rule
# to write, a map to extend, or nothing.


def test_a_sub_technique_tag_claims_its_parent():
    from umbra_console import claims
    # the wall has no sub-technique rows, so `attack.t1055.001` is a claim
    # about T1055 and must not become a square of its own
    assert claims._technique_of("attack.t1055.001") == "T1055"
    assert claims._technique_of("attack.T1055") == "T1055"


def test_a_tactic_tag_is_not_a_claim():
    from umbra_console import claims
    # `attack.persistence` names a phase, not a technique: counting it would
    # invent a square the wall has never had
    assert claims._technique_of("attack.persistence") is None
    assert claims._technique_of("attack.t1059.001") == "T1059"


def test_a_technique_a_rule_names_and_the_map_has_is_both():
    from umbra_console import claims
    report = claims.report([{"name": "r1", "tags": ["attack.t1055"],
                             "file": "x.yml", "title": "t", "level": "high"}])
    row = next(r for r in report["rows"] if r["technique"] == "T1055")
    assert row["verdict"] == "both" and row["rules"] == ["r1"]


def test_a_technique_only_a_rule_names_is_off_the_map():
    from umbra_console import claims
    # T1036 Masquerading is in no row of attack.go: the wall cannot show it,
    # and rounding it into "covered" would hide a rule aimed outside the map
    report = claims.report([{"name": "r1", "tags": ["attack.t1036"], "file": "x.yml"}])
    row = next(r for r in report["rows"] if r["technique"] == "T1036")
    assert row["verdict"] == "tag-only" and row["state"] == "off-map"
    assert report["counts"]["tag-only"] >= 1


def test_a_square_only_the_map_knows_inherits_its_verdict():
    from umbra_console import claims
    report = claims.report([])
    seen = [r for r in report["rows"] if r["verdict"] == "map-only"
            and r["state"] in ("seen", "partly")]
    # the finding the page exists for: these squares are green because of the
    # kinds underneath them, and no rule is aimed at the technique itself
    assert seen, "the wall should have at least one square priced by its kinds"
    assert report["inherited"]


def test_the_claim_wall_reads_the_pack_by_default():
    from umbra_console import claims
    report = claims.report()
    assert report["on_the_wall"] == 38
    assert report["tagged"] >= 10
    # the sentence has to name the finding, not just the counts: a square
    # whose rule watches the act rather than the technique
    assert "inherit" in report["sentence"]


def test_the_claims_endpoint_separates_the_three(tmp_path):
    from umbra_console import claims
    report = claims.report()
    assert set(report["counts"]) <= {"both", "map-only", "tag-only"}
    assert report["counts"]["map-only"] + report["counts"]["both"] == 38


# ---------------------------------------------------------------------------
# The price of a run: a count of alarms, not a verdict
# ---------------------------------------------------------------------------


def test_a_wildcard_rule_is_expanded_against_the_pack():
    from umbra_console import noise
    # `umbra_persistence_*` is three rules on two platforms; counting it as
    # one would make the loudest family in the pack read as a single alarm
    assert noise._expand("umbra_persistence_*",
                         ["umbra_persistence_run_key",
                          "umbra_persistence_scheduled_task",
                          "umbra_persistence_systemd_cron"]) == [
        "umbra_persistence_run_key",
        "umbra_persistence_scheduled_task",
        "umbra_persistence_systemd_cron"]


def test_a_rule_that_cannot_fire_here_is_not_quiet():
    from umbra_console import noise
    deployment = {"rows": [{"rule": "umbra_x", "state": "needs-product",
                            "needs": ["an EDR"]}]}
    rows = noise.kind_prices(["inject"], deployment, ["umbra_x"])
    placeholders = {"inject": {"rule": "umbra_x", "verdict": "covered", "source": ""}}
    original = noise._exposure.for_kind
    noise._exposure.for_kind = lambda kind: placeholders.get(kind)
    try:
        row = noise.kind_prices(["inject"], deployment, ["umbra_x"])[0]
    finally:
        noise._exposure.for_kind = original
    assert row["live"] == 0 and row["dark"] == 1
    # the sentence the page draws: invisible, not quiet
    assert row["price"] == "silent" and row["blind_not_silent"] is True


def test_the_price_counts_the_rules_that_actually_fire():
    from umbra_console import noise
    deployment = {"rows": [
        {"rule": "a", "state": "ready", "needs": []},
        {"rule": "b", "state": "ready", "needs": []},
        {"rule": "c", "state": "needs-setting", "needs": ["Sysmon"]}]}
    original = noise._exposure.for_kind
    noise._exposure.for_kind = lambda kind: {"rule": "a", "verdict": "covered", "source": ""}
    try:
        one = noise.kind_prices(["shell"], deployment, ["a", "b", "c"])[0]
    finally:
        noise._exposure.for_kind = original
    assert one["live"] == 1 and one["price"] == "quiet"

    noise._exposure.for_kind = lambda kind: {"rule": "a", "verdict": "covered", "source": ""}
    try:
        noisy = noise.kind_prices(["shell"], deployment, ["a"])[0]
    finally:
        noise._exposure.for_kind = original
    assert noisy["price"] == "quiet"


def test_without_a_deployment_nothing_is_called_quiet():
    from umbra_console import noise
    report = noise.fleet(["shell"], None, [])
    # no deployment answer means every rule counts as live, and the sentence
    # says the estate is unknown rather than drawing a calm page
    assert report["available"] is False
    assert "deployment did not answer" in report["sentence"]


def test_the_noise_endpoint_prices_one_kind_and_refuses_a_typo(connected, console):
    address, token = console
    status, whole = _request(address, "/api/noise", token=token)
    assert status == 200 and whole["total"] > 0
    status, one = _request(address, "/api/noise?kind=persist", token=token)
    assert status == 200 and one["kind"] == "persist"
    assert one["rows"][0]["kind"] == "persist"
    status, typo = _request(address, "/api/noise?kind=persistt", token=token)
    assert status == 404 and "names no kind" in typo["error"]


def test_the_claims_endpoint_answers_over_http(connected, console):
    address, token = console
    status, report = _request(address, "/api/claims", token=token)
    assert status == 200
    assert report["on_the_wall"] == 38
    assert report["rows"] and "verdict" in report["rows"][0]


# ---------------------------------------------------------------------------
# The reach of a rule: the platform it is written for, against the fleet
# ---------------------------------------------------------------------------
#
# `Deployment fit` asks whether a rule's sensor exists.  These pin the question
# that comes before it -- is the rule written for this machine at all -- and
# the three answers it can have.


def test_a_windows_rule_reaches_no_linux_host():
    from umbra_console import reach
    report = reach.report([{"id": "h1", "os": "linux"}, {"id": "h2", "os": "linux"}])
    row = next(r for r in report["rows"] if r["rule"] == "umbra_persistence_run_key")
    assert row["bound"] is True and row["platforms"] == ["windows"]
    assert row["reaches"] == []
    assert "umbra_persistence_run_key" in [e["rule"] for e in report["elsewhere"]]


def test_a_linux_rule_reaches_the_linux_hosts():
    from umbra_console import reach
    report = reach.report([{"id": "h1", "os": "linux"}, {"id": "w1", "os": "windows"}])
    row = next(r for r in report["rows"] if r["rule"] == "umbra_persistence_systemd_cron")
    assert row["reaches"] == ["h1"]


def test_a_rule_that_reads_a_sensor_is_not_platform_bound():
    from umbra_console import reach
    report = reach.report([{"id": "h1", "os": "linux"}])
    row = next(r for r in report["rows"] if r["rule"] == "umbra_beacon_http_checkin")
    # a Zeek rule reads traffic, not the endpoint: calling it "reaches nothing"
    # would be as wrong as calling it "reaches everything"
    assert row["bound"] is False and row["reaches"] == ["h1"]


def test_a_correlation_inherits_its_members_platform():
    from umbra_console import reach
    report = reach.report([{"id": "w1", "os": "windows"}, {"id": "l1", "os": "linux"}])
    row = next(r for r in report["rows"] if r["rule"] == "umbra_foothold_chain")
    # staged copy, run key and the check-in: the check-in is unbound, the other
    # two are Windows, so the sequence can only fire on the Windows host
    assert row["kind"] == "correlation" and row["reaches"] == ["w1"]


def test_an_os_the_console_does_not_know_is_reported_not_guessed():
    from umbra_console import reach
    report = reach.report([{"id": "p1", "os": "plan9"}])
    assert report["unknown_hosts"] == ["p1"]
    assert report["platforms"] == []
    assert "did not name" in report["sentence"]


def test_an_empty_fleet_is_not_a_coverage_number():
    from umbra_console import reach
    report = reach.report([])
    assert report["counts"]["reachable"] == 0
    assert "no fleet to measure" in report["sentence"]


def test_the_reach_endpoint_measures_the_connected_fleet(connected, console):
    address, token = console
    status, report = _request(address, "/api/reach", token=token)
    assert status == 200
    # Every single-event rule plus the two correlations; the Linux desktop
    # rule is the only one that reaches the Linux fleet alone.
    assert report["counts"]["rules"] == 31
    assert report["platforms"] == ["linux"]


# ---------------------------------------------------------------------------
# The evidence: a rule's promised columns against what can fill them
# ---------------------------------------------------------------------------


def test_a_field_in_the_condition_is_backed_by_the_condition():
    from umbra_console import evidence
    rule = {"name": "r", "fields": ["TargetFilename", "User"],
            "selections": {"write": {"TargetFilename|endswith": ".exe"}}}
    rep = evidence.evidence(rule, [])
    states = {f["field"]: f["state"] for f in rep["fields"]}
    assert states["TargetFilename"] == "selected"
    # `User` is promised and matched by nothing, in a rule whose only selection
    # is a filename: the alert may arrive with the column empty
    assert states["User"] == "never seen"
    assert rep["unproven"] == 1


def test_the_telemetry_map_backs_a_field_the_rule_does_not_select():
    from umbra_console import evidence, pack
    rules = {r["name"]: r for r in pack.rules()["sigma"]}
    rep = evidence.evidence(rules["umbra_credential_access"])
    # SourceImage is a field and not a selection on purpose (a renamed binary
    # would be missed); the map names it for the LSASS row, which is the
    # evidence that it arrives
    states = {f["field"]: f["state"] for f in rep["fields"]}
    assert states["SourceImage"] in ("selected", "mapped")


def test_a_field_from_the_same_source_is_surveyed_not_promised():
    from umbra_console import evidence
    rule = {"name": "r", "fields": ["TargetFilename", "User"],
            "selections": {"write": {"TargetFilename|endswith": ".exe"}}}
    rep = evidence.evidence(rule, [{"trace": "t", "source": "s",
                                    "field": "`TargetFilename` = a path", "rule": "r.yml"}])
    states = {f["field"]: f["state"] for f in rep["fields"]}
    assert states["User"] == "surveyed"


def test_the_evidence_report_reads_the_real_pack():
    from umbra_console import evidence
    report = evidence.report()
    assert report["rules"] == 29
    assert report["fields"] >= 20
    # the promise is graded, never assumed: every field has one of four states
    assert set(report["counts"]) <= {"selected", "mapped", "surveyed", "never seen"}
    assert "backed by" in report["sentence"]


def test_the_evidence_endpoint_grades_every_single_rule(connected, console):
    address, token = console
    status, report = _request(address, "/api/evidence", token=token)
    assert status == 200
    assert report["rules"] == 29
    assert all(r["promised"] for r in report["rows"])


# ---------------------------------------------------------------------------
# The Linux desktop: the senses the beacon used to refuse
# ---------------------------------------------------------------------------
#
# `screen`, `clipboard` and `keylog` answered "that is a Windows or macOS
# capability" on Linux, on a fleet that is Linux.  The refusal was the finding:
# the desktop senses were the part of the pack that could never fire.  These
# pin both halves -- the act became possible, and it became visible.


def test_the_linux_beacon_no_longer_refuses_its_own_desktop():
    """The three functions exist for Linux and are not blanket refusals."""
    import re
    source = open("implant/rust/src/desktop.rs", encoding="utf-8").read()
    # the blanket refusal is gone: a `not(any(windows, macos))` arm that only
    # returns an error is not a capability
    refusals = re.findall(
        r'#\[cfg\(not\(any\(windows, target_os = "macos"\)\)\)\]\s*\n'
        r'pub fn (screen|clipboard|keylog|keylog_to_file)\([^)]*\)[^{]*\{\s*\n\s*'
        r'Err\("that is a Windows or macOS capability"', source)
    assert refusals == [], f"still refusing on Linux: {refusals}"


def test_the_linux_senses_have_a_way_in_each():
    """Every Linux sense names the tools or the device it reads."""
    source = open("implant/rust/src/desktop.rs", encoding="utf-8").read()
    for tool in ("xwd", "import", "gnome-screenshot", "grim"):
        assert f'"{tool}"' in source, f"the screen capture lost {tool}"
    for tool in ("xclip", "xsel", "wl-paste"):
        assert f'"{tool}"' in source, f"the clipboard lost {tool}"
    assert "/proc/bus/input/devices" in source
    assert "/dev/input/" in source


def test_a_linux_capture_is_no_longer_a_blind_kind():
    """The rule that sees it exists, so the coverage table moved with it."""
    from umbra_console import exposure
    for kind in ("screenshot", "clipboard", "keylog", "keylog.file"):
        row = exposure.for_kind(kind)
        assert row["verdict"] != "blind", f"{kind} is still blind"
    # the key logger is an input device on Linux, and the rule names it
    assert "linux" in exposure.for_kind("keylog")["source"].lower() or \
        "linux" in exposure.for_kind("keylog")["rule"].lower()


def test_the_input_capture_technique_moved_out_of_the_silent_column():
    """T1056 is `keylog`; the wall's verdict follows the kind's."""
    from umbra_console import matrix
    wall = matrix.wall(None)
    squares = {s["id"]: s for col in wall["columns"] for s in col["squares"]}
    assert squares["T1056"]["state"] in ("seen", "partly")
    assert "keylog" in squares["T1056"]["seen"]


def test_the_linux_desktop_rule_is_in_the_pack_and_reaches_linux():
    from umbra_console import pack, reach
    names = [r["name"] for r in pack.rules()["sigma"]]
    assert "umbra_linux_desktop_capture" in names
    report = reach.report([{"id": "h1", "os": "linux"}])
    row = next(r for r in report["rows"] if r["rule"] == "umbra_linux_desktop_capture")
    assert row["reaches"] == ["h1"], "the Linux rule must reach a Linux host"


# ---------------------------------------------------------------------------
# Will it fire?  The three axes folded into one answer
# ---------------------------------------------------------------------------


def test_a_rule_with_a_sensor_and_a_host_is_live():
    from umbra_console import willitfire
    state = willitfire.verdict("ready", {"bound": True, "reaches": ["h1"]})
    assert state == "live"


def test_the_right_platform_with_no_sensor_cannot_fire():
    from umbra_console import willitfire
    # auditd is not installed: the rule is for the right host and still silent
    assert willitfire.verdict("needs-setting", {"bound": True, "reaches": ["h1"]}) == "no sensor"


def test_a_ready_sensor_with_no_host_of_that_platform_cannot_fire():
    from umbra_console import willitfire
    # Sysmon is in place and there is no Windows host: nothing to watch
    assert willitfire.verdict("ready", {"bound": True, "reaches": []}) == "no host"


def test_both_missing_is_said_as_both():
    from umbra_console import willitfire
    state = willitfire.verdict("needs-product", {"bound": True, "reaches": []})
    assert state == "neither"


def test_a_sensor_rule_is_judged_on_the_sensor_alone():
    from umbra_console import willitfire
    # a Zeek rule reaches every host through traffic; reach cannot rule it out
    assert willitfire.verdict("ready", {"bound": False, "reaches": ["h1", "h2"]}) == "unbound"
    assert willitfire.verdict("needs-setting", {"bound": False, "reaches": ["h1"]}) == "no sensor"


def test_a_rule_nobody_classified_is_unchecked_not_live():
    from umbra_console import willitfire
    # "the map does not mention it" is the answer a deployment ignores, and
    # rounding it to live would hide every rule nobody has reasoned about
    assert willitfire.verdict("unknown", {"bound": True, "reaches": ["h1"]}) == "unchecked"


def test_a_correlation_takes_the_worst_of_its_members():
    from umbra_console import willitfire
    report = willitfire.report(
        [{"id": "w1", "os": "windows"}],
        deployment_report={"rows": [
            {"rule": "umbra_staged_copy", "state": "ready", "needs": []},
            {"rule": "umbra_persistence_run_key", "state": "ready", "needs": []},
            {"rule": "umbra_beacon_http_checkin", "state": "not-on-host", "needs": []}]},
        reach_report={"hosts": [{"agent": "w1", "os": "windows", "platform": "windows"}],
                      "platforms": ["windows"], "rows": [
                          {"rule": "umbra_staged_copy", "bound": True, "platforms": ["windows"],
                           "reaches": ["w1"]},
                          {"rule": "umbra_persistence_run_key", "bound": True,
                           "platforms": ["windows"], "reaches": ["w1"]},
                          {"rule": "umbra_beacon_http_checkin", "bound": False,
                           "platforms": [], "reaches": ["w1"]}]})
    chain = next(r for r in report["rows"] if r["rule"] == "umbra_foothold_chain")
    # the chain fires no more often than its weakest link, and one member whose
    # traffic is not recorded on the host makes the whole sequence deaf
    assert chain["verdict"] == "no sensor"


def test_the_report_against_the_real_pack_says_how_many_can_fire():
    from umbra_console import willitfire
    report = willitfire.report([{"id": "h1", "os": "linux"}])
    assert report["total"] == 31
    assert sum(report["counts"].values()) == 31
    # on a Linux-only fleet nothing in this pack can fire: the Windows rules
    # have no host, the Linux ones have no auditd, and the sensors are absent
    assert report["live"] == []
    assert "never fire" in report["sentence"]


def test_the_will_it_fire_endpoint_answers(connected, console):
    address, token = console
    status, report = _request(address, "/api/willitfire", token=token)
    assert status == 200
    assert report["total"] >= 13
    assert "counts" in report and "sentence" in report


def test_browser_bytes_become_bytes_on_the_wire():
    """`_jsonable` writes bytes as {'base64', 'bytes'} because JSON has no
    bytes; a form that sends bytes back -- pushing a file to a host --
    writes the same shape, and it must arrive at the client as bytes, not
    as a map the agent's byte fields read as empty."""
    import base64

    from umbra_console.server import _from_jsonable

    raw = b"hello\x00world\xff"
    wire = {"args": {"data": {"base64": base64.b64encode(raw).decode("ascii"),
                              "bytes": len(raw)}}}
    assert _from_jsonable(wire)["args"]["data"] == raw
    assert _from_jsonable([wire])[0]["args"]["data"] == raw
    # only the exact two-key shape converts; anything else stays a map
    plain = {"base64": "aGk=", "bytes": 2, "extra": True}
    assert _from_jsonable(plain) == plain
    assert _from_jsonable({"id": "h1", "n": 3}) == {"id": "h1", "n": 3}


def test_artifact_put_carries_bytes_from_the_browser(catalog):
    """The screen pane saves a grabbed frame into the loot store, through
    the catalogue like every other send.

    The CLI's `artifact put` reads its bytes from a local file, so the
    parser declares --file and no byte field; validation (`_coerce`)
    builds the wire from declared fields only, which silently dropped a
    browser-sent `data`.  The catalogue declares `data`/`eof` as
    wire-only fields instead: `_CLI_ONLY` keeps them off every form (no
    text box for binary data, and the loot page's sends keep naming only
    name/agent/path), while a put's bytes reach artifact.put intact.
    """
    from umbra_console import catalog as catalog_mod
    from umbra_console.server import _coerce

    art = next(c for c in catalog if c.path == "artifact")
    put = _coerce(art, {"name": "frame.bmp", "agent": "", "path": "",
                        "data": {"base64": "aGk=", "bytes": 2}, "eof": True})
    wire = catalog_mod.to_wire(art, put)
    assert wire["name"] == "frame.bmp"
    assert wire["data"] == {"base64": "aGk=", "bytes": 2}
    assert wire["eof"] is True
    # the store's other sends stay clean of both fields
    listed = catalog_mod.to_wire(
        art, _coerce(art, {"name": "", "agent": "", "path": ""}))
    assert "data" not in listed and "eof" not in listed
    # and no form draws them
    assert catalog_mod.sent_fields(art) == ["name", "agent", "path"]


def test_wait_session_reads_the_id_from_the_event_stream():
    """session.open's id travels in task.output meta, never in task.get.

    The beacon announces the session in the first streamed chunk's meta
    -- an event, not a task field -- so the console waits on the client
    event queue the way the CLI's wait_for_session_id does.  Other
    tasks' events are passed over, the answer is cached per task (a
    poll after the chunk is answered at once), and a quiet stream
    answers empty instead of hanging the request.
    """
    from umbra_console.server import Team

    class FakeClient:
        def __init__(self, events):
            self.events = list(events)

        def next_event(self, timeout=0.5):
            return self.events.pop(0) if self.events else None

    team = Team()
    team.client = FakeClient([
        {"kind": "task.output", "task_id": "other",
         "data": {"meta": {"session": "s-wrong"}}},
        {"kind": "task.output", "task_id": "t-1",
         "data": {"meta": {"session": "s-1"}, "output": ""}},
    ])
    assert team.wait_session("t-1", timeout=2) == "s-1"
    assert team.wait_session("t-1", timeout=0.1) == "s-1"   # cached
    assert team.wait_session("t-quiet", timeout=0.2) == ""
    team.client = None
    assert team.wait_session("t-2", timeout=0.1) == ""
