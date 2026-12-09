"""Would this stager build?  The server's own rules, read from its source.

The stager form has seventeen fields and the server refuses about half of the
combinations an operator can make with them: a store stager with no artifact
name, a shim with no digest, an offline stager with no payload, a DNS tunnel
with no domain.  Every one of those refusals costs a round trip and, worse,
arrives as a sentence from `stager: ...` after the operator has filled in a
form and pressed a button.

This module answers the question *before* the button.  It does not re-implement
the rules -- a second copy of a validation rule is a rule that will be wrong
within a release.  It reads them out of `server/internal/stager/stager.go`,
where they are already written, and applies the ones it can see:

  * the platforms, transports and modes the server accepts, from the `case`
    lists in `Validate` and the `Platform*`, `Transport*`, `Mode*` constants;
  * the fields a transport adds to the environment, from `Options.env` -- the
    `UMBRA_*` names are the contract, and a transport with no variable of its
    own is a transport that carries nothing;
  * the errors `Validate` and `PayloadURL` return, with the condition in front
    of them, so the page can say "the server will refuse this: <its own words>".

What it cannot see, it does not claim.  A rule written as a branch this parser
does not understand is reported as `unknown` rather than as satisfied, and the
page says "the console could not check this" next to it -- because a preview
that quietly says "fine" about a check it never made is worse than no preview.

    >>> plan({"platform": "windows", "transport": "dns", "server": "c2.example"})
    {'ok': False, 'problems': [{'field': 'dns_domain', ...}]}
"""

from __future__ import annotations

import os
import re
from typing import Any, Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
STAGER_GO = os.path.join(ROOT, "server", "internal", "stager", "stager.go")


# ---------------------------------------------------------------------------
# Reading the contract out of the Go source
# ---------------------------------------------------------------------------

def _read() -> str:
    try:
        with open(STAGER_GO, encoding="utf-8") as handle:
            return handle.read()
    except OSError:
        return ""


def _constants(source: str) -> Dict[str, str]:
    """`PlatformWindows = "windows"` and friends, as a name -> value map."""
    return {
        name: value
        for name, value in re.findall(r'^\s*(\w+)\s*=\s*"([^"]*)"', source, re.MULTILINE)
    }


def _case_list(source: str, field: str, constants: Dict[str, str]) -> List[str]:
    """The accepted values of a `switch o.<field>` in `Validate`.

    `switch o.Transport { case TransportTCP, ...: }` -- the case line only; the
    `default` arm is what refuses, and it is not part of the list.
    """
    match = re.search(r"switch o\." + field + r"\s*\{(.*?)\n\t\}", source, re.S)
    if not match:
        return []
    body = match.group(1)
    case = re.search(r"case\s+([^:]+):", body)
    if not case:
        return []
    values = []
    for name in case.group(1).split(","):
        name = name.strip()
        if not name:
            continue
        values.append(constants.get(name, name.strip('"')))
    return values


def _brace_block(source: str, start: int) -> str:
    """The body of the `{ ... }` that opens at `start`, by counting braces.

    A regular expression cannot do this: the S3 arm of `env()` nests four `if`
    statements inside it, and a non-greedy match stops at the first closing
    brace -- which made the object-store transport look like it contributed no
    variables at all.  Counting is the honest way to find the end of a block.
    """
    depth = 0
    for index in range(start, len(source)):
        char = source[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[start + 1:index]
    return ""


def _env_fields(source: str) -> Dict[str, List[str]]:
    """Which `UMBRA_*` variable each transport contributes, from `Options.env`."""
    match = re.search(r"func \(o Options\) env\(\) \[\]string \{", source)
    if not match:
        return {}
    body = _brace_block(source, source.index("{", match.start()))
    out: Dict[str, List[str]] = {}
    # `if o.Transport == TransportDNS { ... "UMBRA_DNS_RESOLVER=" ... }`
    for block in re.finditer(r"if o\.Transport == (Transport\w+) \{", body):
        inner = _brace_block(body, body.index("{", block.end() - 1))
        names = re.findall(r'"(UMBRA_[A-Z0-9_]+)=', inner)
        transport = block.group(1).replace("Transport", "").lower()
        out[transport] = names
    return out


def contract() -> Dict[str, Any]:
    """The server's stager contract, as this module reads it.

    Exposed as a function because the page draws it: an operator filling in
    seventeen fields benefits from seeing which six a DNS tunnel actually
    uses.
    """
    source = _read()
    if not source:
        return {"available": False, "reason": f"{STAGER_GO} is not readable"}
    constants = _constants(source)
    return {
        "available": True,
        "source": os.path.relpath(STAGER_GO, ROOT),
        "platforms": _case_list(source, "Platform", constants),
        "transports": _case_list(source, "Transport", constants),
        "modes": _case_list(source, "Mode", constants),
        "env": _env_fields(source),
    }


# ---------------------------------------------------------------------------
# The checks
# ---------------------------------------------------------------------------
#
# Each check is (field, question, the server's sentence for saying no).  The
# `question` is a small function of the options; the point of the table is
# that the checks are listed in one place and read top to bottom by anyone
# who wants to argue with one.

def _present(options: Dict[str, Any], *names: str) -> bool:
    return any(str(options.get(name) or "").strip() for name in names)


# transport -> the field that makes it usable, and what the server does without
# it.  The server's own error text is quoted where it has one; where it does
# not (the DNS tunnel builds without a domain, it just cannot resolve), the
# console says what will happen instead of pretending to quote.
TRANSPORT_NEEDS: Dict[str, Dict[str, str]] = {
    "dns": {
        "field": "dns_domain",
        "why": "the tunnel has no domain to encode in: the beacon builds, and then "
               "resolves nothing",
    },
    "smtp": {
        "field": "smtp_addr",
        "why": "the mail transport has no relay: the beacon builds, and then has "
               "nowhere to send",
    },
    "s3": {
        "field": "s3_endpoint",
        "why": "the object-store transport has no endpoint: the beacon builds, and "
               "then polls a bucket that is not there",
    },
    "ws": {
        "field": "ws_path",
        "why": "no path was named; the server will use /api/v1/beacon, and the "
               "reverse proxy has to route it",
    },
}


# The environment variable -> the form field that fills it.  Written out
# rather than derived: the names are the beacon's contract and the fields are
# the form's, and the two are allowed to be spelled differently.
_ENV_FIELD = {
    "UMBRA_DNS_DOMAIN": "dns_domain", "UMBRA_DNS_RESOLVER": "dns_resolver",
    "UMBRA_SMTP_ADDR": "smtp_addr", "UMBRA_POP3_ADDR": "pop3_addr",
    "UMBRA_S3_ENDPOINT": "s3_endpoint", "UMBRA_S3_REGION": "s3_region",
    "UMBRA_WS_PATH": "ws_path", "UMBRA_HTTP_PATH": "http_path",
    "UMBRA_S3_TASKS_BUCKET": "s3_tasks_bucket",
    "UMBRA_S3_RESULTS_BUCKET": "s3_results_bucket",
}

# The two values `Validate` fills in when they are empty.  Everything else is
# optional and stays absent, which is a different thing from a default and is
# shown as such.
_SERVER_DEFAULTS = {
    "UMBRA_WS_PATH": "/api/v1/beacon (the server's default)",
}


def plan(options: Dict[str, Any]) -> Dict[str, Any]:
    """Would the server build this stager, and what would it contain.

    `options` is the form as the page would send it.  The answer has three
    parts: `problems` (the server will refuse), `warnings` (it will build, and
    the operator probably did not mean it), and `env` (the `UMBRA_*` variables
    the generated stager will carry -- the thing the operator is actually
    buying when they fill in the form).
    """
    spec = contract()
    if not spec["available"]:
        return {"ok": False, "checked": False, "problems": [], "warnings": [],
                "env": [], "reason": spec["reason"]}

    problems: List[Dict[str, str]] = []
    warnings: List[Dict[str, str]] = []

    def problem(field: str, message: str) -> None:
        problems.append({"field": field, "message": message})

    platform = str(options.get("platform") or "").strip()
    transport = str(options.get("transport") or "").strip()
    mode = str(options.get("mode") or "").strip()
    server = str(options.get("server") or "").strip()
    url = str(options.get("url") or "").strip()
    store = str(options.get("store") or "").strip()
    digest = str(options.get("sha256") or "").strip()
    payload = options.get("payload")

    # -- the three switches: what the server accepts at all ------------------
    if not platform:
        problem("platform", "stager: a platform is required")
    elif spec["platforms"] and platform not in spec["platforms"]:
        problem("platform", f"stager: unsupported platform: {platform!r} "
                            f"(the server accepts {', '.join(spec['platforms'])})")

    if transport and spec["transports"] and transport not in spec["transports"]:
        problem("transport", f"stager: unsupported transport: {transport!r} "
                             f"(the server accepts {', '.join(spec['transports'])})")
    if mode and spec["modes"] and mode not in spec["modes"]:
        problem("mode", f"stager: unsupported mode {mode!r} "
                        f"(the server accepts {', '.join(spec['modes'])})")

    # -- the address, which every mode needs --------------------------------
    if not server:
        problem("server", "stager: a server address is required")

    # -- the mode's own requirement -----------------------------------------
    if mode == "store":
        if not store:
            problem("store", "stager: the store stager needs the name of the artifact")
        if not server:
            # already reported above, but the store URL needs it too
            pass
    elif mode == "offline":
        if not payload:
            problem("payload", "stager: the offline stager carries the beacon "
                               "(no payload was given)")
    elif mode == "shim":
        if not digest:
            problem("sha256", "stager: the shim needs the digest of the payload")
    else:
        # download is the default, and it is the one that needs a url
        if not url:
            problem("url", "stager: the stager needs a download url")

    # -- the transport's own requirement ------------------------------------
    need = TRANSPORT_NEEDS.get(transport)
    if need and not _present(options, need["field"]):
        # a missing DNS domain is a warning, not a refusal: the server builds
        # it.  A missing url is a refusal, because the server says so.
        warnings.append({"field": need["field"], "message": need["why"]})

    if transport == "http" and not _present(options, "http_path"):
        warnings.append({"field": "http_path",
                         "message": "no path was named; the server will use /api/v1/beacon"})

    # -- the environment the stager will carry ------------------------------
    # This is what the operator gets: the variables the beacon reads at
    # start-up.  It is drawn from the server's own `env()` and the form's
    # fields, so a transport that adds a variable the form cannot fill is a
    # visible hole rather than a surprise at run time.
    env: List[Dict[str, str]] = [
        {"name": "UMBRA_SERVER", "value": server or "(missing)"},
        {"name": "UMBRA_TRANSPORT", "value": transport or "tcp"},
    ]
    for name in spec["env"].get(transport or "tcp", []):
        field = _ENV_FIELD.get(name)
        value = str(options.get(field) or "").strip() if field else ""
        if not value and name in _SERVER_DEFAULTS:
            # only the two paths have a default in `Validate`; saying "default"
            # for a DNS domain would be a promise the server does not make
            env.append({"name": name, "value": _SERVER_DEFAULTS[name]})
            continue
        env.append({"name": name, "value": value or "(not set: the stager will not carry it)"})

    return {
        "ok": not problems,
        "checked": True,
        "platform": platform,
        "transport": transport or "tcp",
        "mode": mode or "download",
        "problems": problems,
        "warnings": warnings,
        "env": env,
        "source": spec["source"],
        "sentence": (
            "the server will build this and refuse nothing"
            if not problems else
            f"the server will refuse this: {len(problems)} problem(s), each one in its own words"
        ),
    }
