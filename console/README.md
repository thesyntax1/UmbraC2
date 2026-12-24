# The console

A browser for both halves of the product: the team server on one side, the
detection pack on the other. It starts with one command and needs nothing
installed beyond what `make doctor` already lists.

```
make console            # http://127.0.0.1:8787
make console-lan        # every interface -- only on a network you trust
make dev-mock           # a server with a fake agent, if you have none
```

The console prints its token on start-up and keeps it in
`~/.umbra-console-token` (mode 0600). The page asks for it once and keeps it
in the browser's local storage; the server compares it in constant time and
never writes it to the access log. `console/run.py --print-url` prints a URL
with the token in the fragment, which browsers do not send to the server.

## What it is

| page | reads | from |
|---|---|---|
| Overview | the sessions table (Cobalt Strike's columns), command count, pack counts, the seven gates | the process itself + `GET /api/panels` |
| Engagement | agents, tasks, events, persistence, vault, tripwires, baselines, approvals, silences, welcome packs, workflows, alerts, cases, dossiers, notes, hooks, transports, pivots, queue and fleet health -- the reach as a picture | `GET /api/panels`, twenty reads at once |
| Team server | who is connected, with what role | the operator protocol |
| Commands | 180 entries, 155 runnable, with one form each | the CLI's argparse tree |
| Agents, Tasks | the live inventory and the queue | `agents.list`, `task.list` |
| Pack · rules | 12 Sigma, 19 YARA rules with their selections | `defense/sigma`, `defense/yara` |
| Pack · indicators | 56 indicators with their source line | `defense/iocs/iocs.json` |
| Pack · coverage | 108 task kinds, 23 covered, 25 partial, 42 blind, 18 out of scope | `defense/COVERAGE.md` |
| Pack · telemetry, mapping | the two documents, rendered | the markdown |
| Pack · queries | SPL, Lucene, EQL, ES\|QL per rule | `defense/rendered/` |
| Scan a host | the scanner, over any path this process can read | `defense/tools/scan.py` |
| Gates | the seven checks CI runs | the tools, in-process |
| Audit ledger | a seized `audit.log`, verified against its chain | `defense/tools/audit_ledger.py` |
| One host | one agent in full: config, health, tasks, sessions, tunnels, credentials, transports, alerts, events, and the verbs that belong to it | `GET /api/agent?id=`, eight reads |
| Fleet actions | one call to every host you pick, eight at a time, with a per-host report | `POST /api/fanout` |
| History | what this console ran in this process, with the answer it got, and a re-run | `GET /api/history` |
| Exposure | every task kind against the rule that watches for it, the rule's own file, and the rendered query | `GET /api/exposure`, the pack's coverage table |
| Exposure · rehearsal | what would fire for one kind on one host, before it is sent | `POST /api/rehearse` |
| Armory · stager plan | would the server build this stager, and what would it carry | `POST /api/stager/plan`, read from `stager.go` |
| Capabilities | what each beacon said it can do at hello, against the kinds the protocol defines | `GET /api/capabilities`, the `caps` in each agent |
| Can I run this? | one kind against the fleet: who has it, and if nobody does, why | `GET /api/capabilities/kind` |
| Pack drift | every indicator against the file and line it was read out of | `GET /api/packdrift`, `defense/iocs/iocs.json` |
| Blind spots | what the fleet can do and no rule would see, and what is silent on every host | `GET /api/blindspot` |
| What next | the engagement's gaps, read off its own panels | `GET /api/playbook` |
| Deployment fit | will each rule fire in this deployment, from the telemetry map's own words | `GET /api/deployment` |
| The sequence | what happened, in what order, on which host, split into episodes | `GET /api/timeline` |
| ATT&CK wall | all 38 techniques the pack knows, one square each: do we run it, and would anything see it | `GET /api/matrix`, `server/internal/attack/attack.go` |
| Which host | the fleet ranked for one kind, every point named, a tie reported as a tie | `GET /api/targeting`, `GET /api/targeting?kind=` |
| The claim wall | what each Sigma rule's `attack.tNNNN` tag claims, against the technique the ATT&CK wall maps | `GET /api/claims`, the rules' tags |
| The price of a run | how many rules one kind lights up, on the sensors this deployment runs | `GET /api/noise`, `GET /api/noise?kind=` |
| The reach of a rule | which rules are written for the platforms this fleet actually runs | `GET /api/reach`, each agent's `os` |
| The evidence | the columns a rule promises, against the ones it can fill | `GET /api/evidence`, the rules' `fields` |
| Will it fire? | the three axes folded into one verdict: sensor, platform, and the correlation's members | `GET /api/willitfire` |

`Commands` is the part worth the word "interface". It is not a curated
menu: it is a walk of `umbra_cli.cli.build_parser()`, so every command, every
flag, every allowed value and every default comes from the declaration the
command line parses with. A command added to the CLI appears here; a flag
added there is in the form; nothing is typed twice.

## The Cobalt Strike-style workspace

Both web interfaces now open the way Cobalt Strike does, because that is the
layout red-team operators already have in their hands:

- **a menu bar** -- UmbraC2, View, Payloads, Attacks, Reporting, Advanced,
  Help -- over the same pages the sidebar reaches, so nothing is reachable
  only one way. The toolbar under it carries the fast path: Sessions,
  Interact, Event Log, Reach, Credentials, Armory, All commands, History.
- **sessions first**, in Cobalt Strike's columns and order: external, internal,
  listener, user, computer, notes, process, pid, arch, last, sleep, payload,
  state. A field the beacon has never reported is a dash, never a guess -- the
  agent record carries no internal address or process name until a task
  reports one, and the page says `—` rather than inventing one.
- **one beacon console per session**. Clicking a row in the console's Overview
  or Sessions page opens that host's console; double-clicking one in the
  server dashboard opens a dock tab for it, titled like Cobalt Strike's
  (`Beacon DESKTOP-…@1228`), with the status line
  `[HOST] - x64 | user | pid - x64 - transport (sleep 4s)`, the command list
  printed in the tab, quick buttons, and a command line. Typing
  `shell whoami`, `screenshot` or `privesc {"mode":"token"}` queues the real
  task kind through the same `/api/task` payload the forms use.
- **a status bar** that always says which team server (and operator) you are
  connected to, or that none is -- the state a green dot used to hide.

The command list in a beacon tab is the protocol's own task-kind table
(`docs/PROTOCOL.md` §7), not a Cobalt Strike menu copied onto the page. Where
the two tools do the same job, the names line up: `screenshot`, `clipboard`,
`registry`, `privesc` for the `getsystem` job, `token` for impersonation,
`ssh.exec`/`wmi.exec`/`smb.exec`/`winrm.exec` for `jump` and `remote-exec`,
and the signed COFF/WASM/script modules (`bof`/`ext`/`wasm`) for BOFs --
pushed from the Armory here, because a module that arrives by hand is a
module whose manifest nobody checked. `dllload` has no text-line equivalent
for the same reason: `inject` takes a PE's bytes, and bytes do not belong in
a command line.

Keyboard: `/` filters the sessions table, `?` opens help, `Esc` closes the
menus, `Enter` in a beacon console runs the line. Reporting is under the
Reporting menu (case file, sequence, history, ATT&CK wall, audit ledger) and,
on the dashboard, one-click CSV/JSON exports of the sessions, tasks and
events already on screen.

## How a command becomes a button

The browser sends `POST /api/command` with a command name, one of that
command's declared RPCs, and the form's fields. The server:

1. refuses a command that is not in the catalogue (404) or not declared
   runnable (403, with the reason);
2. refuses an RPC that is not one of that command's own (400) -- `scan`
   cannot send `engagement.wipe`, whatever the page asks for;
3. refuses a missing required field before anything is sent;
4. converts the form fields to wire fields through the command's explicit
   map, and **drops** a field the map does not name, so a typo is a 400 and
   not a request the server silently ignores;
5. sends it through the same Python client the CLI uses, so the role, the
   audit line, the rate limit and the frozen-engagement rule are the ones
   that already exist.

Destructive commands ask first, and the dialogue shows the exact JSON that
will be sent -- the same body `dry_run` returns.

## Two things a table cannot do

**One host, in full.** The inventory says which hosts exist; clicking one
opens `One host`, which reads eight panels about that agent in one round trip
and puts the verbs that belong to it underneath. A panel the server refuses
says so and the other seven keep working -- an agent with no route has no
`transports` panel, and that is information, not an error page.

**One call, many hosts.** A sweep is what an operator does most often, and
twenty tabs is not a workflow. `Fleet actions` picks the hosts, picks the
call, and sends it through `POST /api/fanout`, which runs eight at a time so
the console keeps answering. The answer is per host -- including the hosts
that refused, because a fan-out that reported one "ok" for twenty calls would
hide exactly the part worth reading. Each host is its own call to the team
server, so it has its own role check and its own audit line.

The console also keeps its own history (`GET /api/history`): what this
session ran, in order, with the answer and the milliseconds. It is **not** an
audit log and does not pretend to be one -- the server writes that, it is
signed, and it is the one that survives a restart. The history is the working
view: "did that land", "what did I send", "the same three calls again". It
dies with the process, because a file on the console host listing every
command an operator ran is a file worth stealing.

## The two halves, on one page

The console has a menu of calls and a pack that watches for them, and until
this page existed the two never met. The menu could tell you a call was
destructive; nothing could tell you whether anybody would *notice*.

`Exposure` is that join. Every task kind in the protocol, against the coverage
verdict the pack already wrote (covered, partial, blind, out of scope), the
rule the verdict rests on, the rule's own title and logsource read from its
file, and the rendered query for four products -- the same bytes CI renders.

The **rehearsal** is the part worth the page: pick a kind and a host, and the
console says what would fire and what would not, before anything is sent.
`POST /api/rehearse` sends nothing and touches no engagement state; a test
checks the history ring is the same length after it as before.

**This session** scores what the console actually sent against the same table:
of the tasks this session ran, how many would have fired a rule, how many left
a fragment, and how many left nothing. Silence and a gap in the table are
counted separately -- a `blind` kind means "the host records nothing", an
`unclassified` one means "nobody has decided yet", and adding them together
would turn a hole in the table into a number that looks like a finding.

`Armory · stager plan` is the same idea on the sending side. The stager form
has seventeen fields and the server refuses about half of the combinations: a
store stager with no artifact name, a shim with no digest, an offline stager
with no payload, a download stager with no url. `POST /api/stager/plan` answers
before the button, and it does **not** re-implement the rules -- it reads them
out of `server/internal/stager/stager.go`, so the console and the server cannot
disagree about what is legal. It also shows the `UMBRA_*` environment the
stager would carry, because that is what the operator is actually buying when
they fill in the form.

## What the hosts can do, and what the pack still knows

**A beacon negotiates a capability list at hello and the server keeps it.**
The console never showed it, so an operator could pick `inject` on a host whose
beacon has no injection module and read `unknown command 'inject'` -- a refusal
decided at hello and knowable ever since. `Capabilities` draws those lists
against the kinds the protocol defines, in the three buckets that are actually
different: a kind **every** host reports is safe to sweep, a kind only **some**
report is a half-failure waiting to happen, and a kind **nobody** reports is a
build that predates the feature rather than a host that refused. `Can I run
this?` answers the same question for one kind, which is what an operator wants
after a form has already said `unknown command`.

`caps` is what the *beacon* says it can do, not what the operator may do with
it: a host whose beacon has `wipe.run` is still subject to the server's role
check, and the page says so rather than congratulating the operator.

**Every indicator in the pack names the file, literal and line it came from.**
That provenance is a claim, and it decays: the implant is refactored, a
constant moves, and the indicator sits in the JSON looking exactly as
authoritative as it did the day it was collected. `Pack drift` checks all 56
against the tree and separates the findings that are not the same: a literal
that **moved** is a comment above a constant, and a literal that is **gone** is
a rule a deployment will keep looking for and never find -- silence, which is
indistinguishable from a rule that simply did not match.

The pack's own `source_revision` is checked too, and a pack collected on a
working tree is reported as *not comparable* rather than as a mismatch: a
false finding on the revision would train a reader to ignore the page.

## The intersection, and the plan

Two more joins, one per side.

**Blind spots** is the capability lists intersected with the coverage table.
Neither answer is interesting alone: "42 kinds are blind" is true and moves
nobody, and "this host can run 66 things" is a feature list. Together they say
something a detection lead can act on -- *these hosts can run 84 acts between
them and none of them leaves a trace* -- and they say it about a fleet that
changes. The page separates two strengths of the finding: a kind silent on one
host but seen on another is a deployment with a gap in it; a kind silent on
**every host that has it** cannot be explained away by pointing at a machine
that does record it.

A capability the protocol does not name is reported apart, not folded in. The
beacon reports `exec`, `crypto`, `cwd` and `kill`, and the coverage table
classifies kinds rather than RPCs, so this console cannot score them. "We
cannot say" and "nothing watches it" are different sentences and the page keeps
them different.

**What next** is the engagement's shape written down. The console can show
twenty panels and an operator still has to hold in their head which hosts
survive a reboot, which have yielded credentials, and what the tripwires are
doing; that is a judgement made from twenty panels at 3am. `GET /api/playbook`
is eight questions about the engagement, each answered from the panel it reads,
with the call that would change a "missing".

The rule that makes it honest: a check whose panel was **refused** is
`unchecked`, never satisfied and never missing. A plan built on a panel that
never loaded says "you have credentials" about a vault nobody could open, and
the page draws those three states as three different things. The plan is about
gaps, not order -- a playbook that said "do A then B" would be wrong the first
time an engagement went sideways, which is the normal case.

## The page that says "this rule will never fire"

A Sigma rule names the log it reads. Whether that log exists is not in the rule
and not in the pack -- it is in the deployment. A rule that reads Sysmon 10 on
a host with no Sysmon enabled **parses, renders to four targets, passes CI,
deploys to the SIEM, and returns nothing forever**. Nothing anywhere reports an
error; the rule shows as green, and the silence looks like a quiet network.

`Deployment fit` reads the rule's `logsource` and the telemetry map's own
"Out of the box" column and answers per rule with four verdicts that have four
different fixes: **fires as shipped**, **needs a setting** (Sysmon, an auditd
watch), **needs a product** (an EDR, an EMM), and **not in the map**. Today: 3
fire as shipped, 3 need a setting, 2 need a product, and 1 -- `umbra_lateral_session`
-- is in no row of the map at all, which the page reports rather than rounding
up to "ready" because nothing contradicted it.

## The sequence, not the state

The console keeps three histories and none is a story: the ring of calls, the
server's ledger, the panels (which are *current* state, and what a person
actually reads). `The sequence` assembles them into one ordered stream --
time, host, act, outcome -- and **segments it**: a gap of more than ten
minutes is a new episode, because forty calls at five seconds and four calls
spread over two days are different stories and should not be drawn the same.

Two rules keep it honest. A source that did not answer contributes nothing and
the page says which sources it read; a row with no time is placed **last** and
counted, not at the epoch -- a timeline that put an undated row at 1970 would
lie about the one thing it exists to show.

## The wall, and the two questions it answers at once

Every coverage number in this repository counts one side. `defense/COVERAGE.md`
says which of the 108 task kinds a rule watches; `attack.go` says which of the
38 techniques a kind implements. Nobody had put them in the same frame, and the
pair is the point: a technique is only a problem if the operator can run it
**and** nothing would see it.

`ATT&CK wall` reads the technique table straight out of
`server/internal/attack/attack.go` -- id, name, tactic, the task kinds that carry
it -- and joins each kind to its coverage verdict. Every square gets one of four
states: **seen** (a rule watches every kind the technique needs), **partly**
(some), **silent** (none), and **unmapped** (the technique has no kinds, so
there is nothing to watch). Today: 20 seen, 8 partly, 10 silent, 38 total.

The columns are in kill-chain order, and the order is written down in one place
(`matrix.TACTICS`) instead of being inferred, because MITRE's is not the
intuitive one -- `discovery` comes *after* `credential-access`, not after
`persistence`, and a test pins it. A tactic the table does not name is sorted
last rather than dropped.

The second axis is the engagement's own: the page asks the server for
`attack.coverage` and marks the techniques this run has actually used. If the
call does not come back, `used` is `null` and the page says the report did not
arrive -- **zero and unknown are different answers**, and drawing "0 used" for a
server that never answered would be a small lie in the one place where the
difference matters.

## Which host, and why the answer is a sentence

The console could already answer "can anybody run this?" (`Can I run this?`). It
could not answer the question the operator asks one second before typing:
**which host should take this call**. `Which host` ranks the connected fleet for
one kind and writes the reason next to every point, so the number is never the
only thing on the row: online +20, idle +10, checking in every 5 s +8, and a
host whose build does not implement the kind is marked and never chosen.

Two decisions came out of the first run, and both were bugs the first version
had:

- **a host that cannot run the kind is never chosen, whatever it scores.** The
  first version ranked on the total and picked an online host without the kind
  over an offline host with it -- a score that answers "how ready is this host"
  when the question was "who can take this call". Readiness breaks ties among
  the capable; it does not create them.
- **the list has to agree with the sentence above it.** If the winner is `h2`,
  `h2` is at the top of the table; the first version sorted rows by score and
  printed the winner's reason under a row that was not the winner.

And a tie is reported as a tie: `host-1 and host-2 are equally ready for shell;
the console has no reason to prefer one`. Inventing a tiebreak -- the alphabet,
the newest -- would hide exactly the fact the operator needs.

## The claim wall: two descriptions of one technique

A Sigma rule carries `attack.t1055`-style tags -- the author's *claim* about
which technique the rule catches. The ATT&CK wall is built from `attack.go`,
where each technique lists the task kinds that carry it. Those are not two
spellings of one fact, and until this page existed nothing had ever compared
them.

They disagree in three ways, and the three want three different fixes:

| verdict | means | the fix |
|---|---|---|
| **both** | a rule names the technique *and* the map has it | nothing |
| **inherited** | the wall has the technique, no rule names it, and its kinds are priced `seen`/`partly` | the square's green comes from the kinds underneath it -- a rule watches the *act*, not the technique |
| **off the map** | a rule claims a technique `attack.go` does not describe (`T1036` Masquerading, `T1053` Scheduled Task, `T1071`) | either the map is short of a technique or the rule is aimed outside it |

Today: 7 both, 21 inherited, 10 off the map, out of 38 squares. The inherited
row is the one an auditor asks about -- *"which rule catches T1113?"* -- and the
honest answer is that the square is green because `screenshot` is covered, not
because a rule was written about screen capture.

Tags collapse to the parent (`attack.t1055.001` claims T1055), because the wall
has no sub-technique rows, and a tag that names a *tactic* (`attack.persistence`)
is not a claim about any square at all.

## The price of a run: a count, not a verdict

`Exposure` says whether something sees a kind. It does not say **how loud** it
is, and the verdict cannot: `persist` is three rules on two platforms, `inject`
is one, and both are "covered". So the page counts the rules a call would light
up and prices it -- *silent*, *quiet*, *audible*, *loud*, *deafening* -- on the
sensors this deployment actually runs, joined from `Deployment fit`.

The distinction the page will not blur: **a rule whose sensor is missing does
not make a call quiet.** The call is *invisible* to that rule, which is exactly
the failure `Deployment fit` exists to draw, and averaging the two into one
calm number would turn the worst case in the pack into a reassuring page. So
the rules that cannot fire are counted apart (`dark`), each is named with the
setting it needs, and the sentence says "invisible, not quiet". Live: 108 kinds,
95 fire nothing, 13 cost at least one alarm, and **35 have a rule that cannot
fire where it is deployed**.

A wildcard rule (`umbra_persistence_*`) is expanded against the rules actually
in the pack; counting it as one would make the loudest family in the pack read
as a single alarm. And when the deployment table does not answer, every rule
counts as live and the sentence says the estate is unknown -- the page does not
draw a calm number for a question nobody answered.

## The reach of a rule, and the fleet it is written for

`Deployment fit` asks whether a rule's sensor exists. It never asked the
question that comes first: **is this rule written for the machine in front of
us?** A Run-key rule is `logsource: product: windows` because a Run key is a
Windows object; every beacon reports its `os` at hello. The two vocabularies
are the same and nobody had joined them, so a fleet of Linux hosts showed nine
rules as live detection that could never fire on it.

The comparison is exact, and the three answers are kept apart:

| answer | means |
|---|---|
| **reaches** | the rule's platform is the host's platform |
| **elsewhere** | the rule is bound to a platform this fleet does not have -- a rule for another engagement, not a rule watching this one |
| **not platform-bound** | the rule reads a *sensor* (Zeek, a proxy) or a category with no product, so it is not bound to an endpoint at all |

Live, on the demo fleet: 2 Linux hosts, **3 of 12 rules can reach them**, 9
are elsewhere. A correlation has no logsource of its own and inherits the
intersection of its members' reach -- `umbra_foothold_chain` needs the staged
copy and the Run key (Windows) and the check-in (unbound), so it can only fire
where the two Windows members can.

An `os` the console does not recognise is reported and counted as reaching
nothing, rather than guessed into a platform. And an empty fleet is not a
coverage number: the page says there is nothing to measure instead of printing
`0 of 12`.

## The evidence: the promise a rule makes to the analyst

A rule's `fields` list is a promise -- *these columns will be in the alert*.
Nothing had ever checked it, and it can be checked, because two other files
already answer the question: the rule's own **condition** names fields the log
must carry, and `defense/telemetry/telemetry-map.md` names the field an analyst
looks at for each trace.

So every promised column is graded, and only the last class is a defect:

- **selected** -- it is in the condition, so the log carries it by construction
  (21 fields);
- **mapped** -- not a selection on purpose, but the telemetry map names it for
  this rule's trace (`SourceImage` in `umbra_credential_access`: a field and not
  a condition, because requiring it would miss every renamed binary);
- **surveyed** -- the rule selects *another* column from the same source, so
  the source is right and the column is plausibly there. Evidence by
  association, and labelled as such (`User`, in seven rules' `fields` and none
  of their conditions);
- **never seen** -- no row of the map names it for this rule and no selection
  comes from that source. Four fields in the pack, all on
  `umbra_lateral_session` (`ComputerName`, `DestinationHostname`, `Image`),
  where the map's "Field to look at" cell names ports instead.

That last row is a *map* gap as much as a rule gap, and the page says which is
which instead of deleting a column from a rule that probably needs it. The
number an analyst actually cares about is on the cards: of 43 promised fields,
39 are backed and 4 are not.

## Will it fire?  Three pages were answering one question

`Deployment fit` asks whether the log source exists. `The reach of a rule` asks
whether the platform is on the fleet. `The claim wall` asks whether the
technique is in the server's own table. Each is right alone, and a person had
to read three of them to decide whether one file in `defense/sigma` was worth
deploying.

`Will it fire?` multiplies them. A rule fires here only when all three hold --
and, for a correlation, when its members do, because a chain fires no more
often than its weakest link.

| verdict | means |
|---|---|
| **live** | the log exists, a host of its platform is connected |
| **no sensor** | the right platform, and nothing records what it reads (no auditd, no Sysmon) |
| **no host** | the sensor is fine and no host of that platform is connected |
| **neither** | both of the above: it cannot fire twice over |
| **sensor only** | it reads a sensor rather than an endpoint, so reach cannot rule it out |
| **unchecked** | nobody classified it -- and that is *not* live |

Live, on the demo fleet: **13 rules, 0 can fire**, 11 of them parse, render,
pass lint and deploy exactly as written. That number is the honest answer to
"is the pack protecting this engagement", and it is deliberately not dressed
up: the page says what it is *not*, too -- a probability of detection. `live`
means the pieces are in place, not that the traffic will happen.

`unchecked` is drawn separately and never rounded to live. A rule the
telemetry map does not mention is a rule nobody reasoned about, and "nobody
said it is broken" is precisely the answer a deployment gets away with
ignoring.

A correlation has no `logsource` of its own, so `Deployment fit` reports it
`unknown` -- which would show the strongest rule in the pack as unexamined
while every member was measured. It takes the **worst** of its members
instead: `not-on-host` if any member's traffic is not recorded, `ready` only if
every member is.

**A command is not runnable here when it needs something a browser does not
have.** `clean`, `scrub` and `hygiene` read the operator's own machine;
`db` is the local notebook; `batch` needs a plan file; `rpc` is the raw
escape hatch; `creds-export` and `browser-creds` take secrets out of the
engagement. Each says so in the page, with the reason written next to it in
`console/umbra_console/catalog.py`. `tests/test_console.py` fails when a
command exists in the CLI and is declared nowhere -- so "not available" is
always a decision, never an oversight.

## The test that keeps this honest

`tests/test_console.py` does not spot-check. It builds the catalogue, derives
one legal payload for **every runnable command**, sends it to
`tools/mock_server.py` over the real client, and fails on an answer that is a
refusal about the shape of the call -- an unknown field, a missing argument,
a permission. Answers like "there is no such task on a fresh server" are
legitimate and are not failures.

Writing it found, on day one: twelve commands whose RPC was not the one they
send; `hunt`, `case`, `queue`, `keys`, `tokens`, `approval`, `canary`,
`baseline`, `dossier`, `note`, `hook`, `otp`, `silence` and `onboard` showing
a form with no fields at all (the arguments live on the sub-parser, so each
sub-command is now its own entry -- 180 instead of 130); `agent` vs `id`,
`labels` vs `tags`, `state` vs `on`; and `journal`, which sends
`forensics.timeline` and not `task.ledger-dig`.

The page itself is executed, not just parsed: `console/static/tests/page_test.js`
implements the DOM the page uses and nothing more, so a call the shim lacks
is a failure, and walks every view. A missing parenthesis that blanked the
commands page was found this way and not by reading it.

## Which page am I on?

There are two web interfaces in this repository and they are not the same
thing:

| | the console | the server's dashboard |
|---|---|---|
| where | `console/`, `make console` | `server/internal/dash/`, built into `umbra-server` |
| port | 8787 (its own process) | whatever `dashboard_listen` says, often 8080 |
| commands | 180 entries, 155 runnable, generated from the CLI | the sessions table, a menubar and one beacon tab per session over the same panels, plus one RPC box |
| detection pack | all of it | none |
| token | any operator token, role carried per token | any operator token (fixed; it used to be the first one only) |

If the page you are looking at says **dashboard** next to *UMBRA C2*, it is
the second one. Stop it and run `make console`.

## What it is not

- **Not a second implementation.** Every number on the page is read from the
  thing it describes -- the CLI's parser, the rule files, the tools
  themselves. There is no cached copy to go stale.
- **No build step and no framework.** One HTML file, `http.server`, no
  `node_modules`. The page has one inline script and one inline stylesheet;
  the server sends `X-Frame-Options: DENY`, `nosniff` and a `no-referrer`
  policy with every response.
- **Not a way around the server's rules.** The console has the role its token
  has. A viewer token sees a viewer's buttons and the server refuses the
  rest; a frozen engagement refuses the console like it refuses a terminal.
- **NOT VERIFIED:** the console has not been driven against the Go server
  from a browser in this environment (no display, and the browser download is
  blocked); its HTTP layer and every command were verified against
  `tools/mock_server.py`, which implements the same protocol. It has also not
  been opened on a phone or in a browser other than by these tests.
