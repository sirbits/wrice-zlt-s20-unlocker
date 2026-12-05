# Auto solve, and how to put a unit back

Two half-features that only work as a pair: a solver that gets a shell on a unit
nobody has seen before, and a revert that removes every trace of what the app
did to it.

## The solver (`zlts20.agent`)

A fixed ladder ("try telnet, else ssh, else injection") fails on a stripped
build in a way that is hard to explain: it reports the last error, not the
missing capability. The solver is a loop over capabilities instead.

It starts with recon, then searches for a route.

`zlts20.recon.collect()` is read-only and bounded: which transports listen,
whether the hidden web surface is served *and* answers, and, over a shell that
already works, the version, the httpd hash, whether `/tmp` can execute, which
daemons survived, and where the nv tools are. It returns capability facts plus a
build fingerprint taken from the image alone: the version it reports, the web
server binary and its hash, and the static pages it serves. Ports and the
surviving tool set are deliberately not in it, because the solver changes them -
a unit that got telnet turned on would otherwise hash as a different build and
never find its own memory. Two units of the same build land on the same
fingerprint; a variant does not. A recon with no image evidence at all (pages
only) yields no fingerprint, rather than a key every build would share.

Each way in is a `Recipe`:

```python
agent.Recipe(name, provides, run, requires=(), risk=3, cost=10.0)
```

- `provides` is what it yields (`shell`, `exec`, `web`, `at`, ...), `requires`
  are capabilities that must already be true. That is what makes composition
  possible: a spawn that needs `exec` plus an upload that provides it is a route
  even when the build ships no daemon at all.
- `run(facts)` must prove itself: it returns `StepResult(ok, detail, shell,
  transport, grants)` and a shell only counts when a command ran over it.
- `risk` (1 read-only .. 5 firmware) and `cost` decide order only, never truth.

`agent.Planner` plans backwards from the goal (`shell`), runs the first unmet
link, and replans after each answer. A provider that fails is replaced by the
next one that provides the same capability - which is how a build that dropped
one goform still gets tried on the one it kept. When nothing is left, every
route that never ran is reported with the capability it wanted, so a stripped
unit says "needs web, which this unit did not offer" instead of timing out.

`agent.Knowledge` keeps what worked and what did not per build fingerprint
(`gui/.cache/solve/known.json`). Known-good providers are tried first and
known-bad ones last, so the second unit of a build starts from the answer. A
recorded failure lowers priority only: it never marks a route impossible,
because units on the same firmware still differ in what they answer. Records
written under the older, live-state fingerprint are found by regenerating every
port and tool combination that key could have had and moved under the image's
key on the next recon, so nothing already learned is orphaned; each record keeps
the parts it was hashed from (`id`) and where it came from (`migrated_from`).

The console's recipes, in scored order:

| recipe | provides | needs | risk |
| --- | --- | --- | --- |
| existing daemon | shell | nothing | 1 |
| web flag | shell | web | 2 |
| at passthrough | shell | at | 3 |
| injection: each vector | shell | web | 4 |
| flag + reboot | shell | web | 5 |

Scoring is certainty per intrusion (`1 / (risk * cost)`), so cheap safe things
come before invasive ones. Each vector of `INJECT_VECTORS` is its own provider,
so a dead handler is a fallback rather than the end of the run. `needs_shell` on
`agent.Step` still keeps non-routes (installing files) out of the ways in.

## Talking to it (`/ws/solve`, `zlts20.assistant`)

Auto solve is one click that runs to the end. The same engine also has a mouth:
`GET /ws/solve` upgrades to a WebSocket, and every text frame is one command,
answered with one line per frame and a blank line to end the answer. The
`Solver` page (`/solver`, its own entry in the sidebar) talks to it over a full
height transcript, and it shares the recipes, the memory file and the rule that
a transport only counts once a command ran on it - so a typed `solve` and the
Auto solve button cannot disagree.

| command | what it does |
| --- | --- |
| `recon` | re-read the unit: transports, web surface, and when the console holds a shell, its tools and `/tmp` |
| `plan` | show the route and each link's risk/cost/prerequisite before running |
| `solve [name]` | run the plan, or only providers whose name matches |
| `why` | the reason per route: failed, or the capability it was missing |
| `build` | this unit's fingerprint and the last route remembered for it |
| `learn` | everything remembered for this build |
| `forget` | drop this build's memory |
| `status` | what the last run did, step by step |
| `help` | the list above |

`recon` reads the shell the console already has (`_State.shell`), under the same
lock the terminal uses, so the chat sees the same capabilities Auto solve plans
from - exec, daemon, the surviving tools, `/tmp` - rather than the web surface
alone. With no session open it falls back to a web-only recon. Only a session
that answers `id -u` with 0 is used: a shell left at the `TZ login:` prompt
would put its own login text into the readings and key the memory to a build the
unit is not, so it is skipped and the recon stays web-only.

`plan` is the read-only one: it does not post anything to the unit, so an
operator can see that a build would need the injection before agreeing to it.
Free text that is not a command is answered as a question about this unit
(capabilities and providers are matched by name); anything else points at
`help`. Answers are deterministic: they are measurements or recipe declarations,
never a guess that a shell exists.

## Patch and revert (`zlts20.onbox`)

`patch_unit` installs the vendor files a unit's own boot hooks call but the
build omits, and sets the flags those hooks read. It now records every write as
it happens, in `/mnt/userdata/.zlts20_patch.json`:

```json
{"installed": ["/usr/sbin/telnetd"],
 "flags_before": {"telnetd_enable": "", "dropbear_enable": "y"}}
```

`unpatch_unit` reads that record and:

1. restores each flag to the value it read BEFORE the patch, not to a guess - a
   flag that was already `y` stays `y`, one that was unset goes back to `n`;
2. deletes the files patch installed (verified gone, rootfs remounted rw only
   for the delete);
3. stops the daemons it started;
4. deletes the record itself, so nothing of ours is left on the unit.

With no record (a unit this app never patched) it only clears the daemon flags
and says so, and it never deletes a file it cannot attribute. `remove_files=False`
keeps the binaries and still restores the flags, for a unit where the vendor
files are wanted but the daemons must not start.

After a revert the unit boots exactly as the manufacturer shipped it: the files
those hooks call are gone again, and every flag is at its original value. The
only durable trace is the `nv save` that writes the restored values, which is
what the unit already had.

## Verified

- `unpatch_unit` against a fake unit: two installed files removed, a flag that
  was unset returned to `n` while one that was already `y` stayed `y`, record
  deleted; a never-patched unit kept its own file and had flags cleared;
  `remove_files=False` kept both files.
- `agent.Solver` with fake steps: order is existing, web, at, injection; stops
  at the first shell; a step that raises does not end the run; all-failing
  reports four gaps; `needs_shell` steps never count as a way in.
- Both console routes through the real HTTP handler: `POST /api/shell/unpatch`
  and `POST /api/shell/solve`, with the solved shell adopted into the console
  state, and the two buttons present on the served page.
