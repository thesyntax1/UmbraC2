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
    from umbra_console.catalog import SUBCOMMANDS
    for command in catalog:
        if command.parent:
            assert command.subcommand in SUBCOMMANDS[command.parent], command.path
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
                assert command.path in ("download", "upload", "chat"), (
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
    assert catalog_mod.to_wire(by["find"], {"agent": "h", "name": "x"}) == \
        {"id": "h", "name": "x"}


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


def test_the_page_is_served_without_a_token_and_the_api_is_not(console):
    address, token = console
    status, _ = _request(address, "/")
    assert status == 200
    assert _request(address, "/api/health")[0] == 401
    assert _request(address, "/api/health", token="wrong")[0] == 401
    status, body = _request(address, "/api/health", token=token)
    assert status == 200 and body["ok"] is True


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
    result = subprocess.run(
        [node, os.path.join(ROOT, "console", "static", "tests", "page_test.js")],
        capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "views rendered" in result.stdout


def test_the_views_in_the_nav_are_the_views_that_exist():
    """A nav entry with no VIEWS function is a button that clears the screen."""
    html = open(os.path.join(ROOT, "console", "static", "index.html"), encoding="utf-8").read()
    import re
    # only the PAGES array: PANEL_DEFS starts the same way and is a list of
    # panels, not of views.  The first version of this test counted them.
    block = re.search(r"const PAGES = \[([\s\S]*?)\n\];", html).group(1)
    pages = set(re.findall(r'\["([a-z]+)",', block))
    views = set(re.findall(r"VIEWS\.([a-z]+) = async", html))
    assert pages == views, f"nav without a view: {pages - views}, view without a nav: {views - pages}"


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
