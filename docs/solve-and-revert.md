# Auto solve, and how to put a unit back

Two half-features that only work as a pair: a solver that gets a shell on a unit
nobody has seen before, and a revert that removes every trace of what the app
did to it.

## The solver (`zlts20.agent`)

A fixed ladder ("try telnet, else ssh, else injection") fails on a stripped
build in a way that is hard to explain: it reports the last error, not the
missing capability. The solver is a loop over capabilities instead.

Each capability is a `Step`:

```python
agent.Step(name, run, needs=(), risk=2, cost=5.0, pre=None, needs_shell=False)
```

- `run(facts)` must prove itself: it returns `StepResult(ok, detail, shell,
  transport)` and a shell is only set when a command actually ran over it.
- `needs` names facts the facts object must have marked `yes`; `pre` is an extra
  predicate, so a step can become possible after an earlier one learned
  something (a login, a flag).
- `risk` (1 read-only .. 5 firmware) and `cost` decide ORDER only, never truth.
- `needs_shell=True` marks steps that are not a way IN (installing files, for
  example), so they are never counted as a route to a shell.

The console's four steps, in scored order:

| step | what it does | risk |
| --- | --- | --- |
| existing daemon | probe telnet/ssh/adb, log in, run `id -u` | 1 |
| web flag | write the daemon flags over the web API, wait for a port | 2 |
| at passthrough | `AT+ZTELNET` (or the verbs the box advertises), wait | 3 |
| injection | one POST, busybox fetched to /tmp, daemon started | 4 |

Scoring is certainty per intrusion (`1 / (risk * cost)`), so the cheap safe
things are always tried before the invasive ones. A failed step is recorded with
its reason and never repeated in the same run; the report lists the steps that
ran and, if none worked, one `gap` line per capability saying exactly why. That
gap list is the actionable part: it names the missing capability instead of
saying "failed".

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
