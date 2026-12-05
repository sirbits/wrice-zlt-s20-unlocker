"""Recon, decide, act, verify, remember: a solver for an unknown build.

The units come in variants, and a variant can be stripped: no telnetd, no
adbd, no ssh, and a web API that ignores the goform that used to switch a
daemon on. A fixed ladder (try A, else B) therefore fails in a way that is hard
to explain. This module does the ladder's job as a search instead:

  * recon puts what the unit still has into :class:`Facts` (capabilities, not
    guesses: `web`, `at`, `exec`, `build`);
  * every way in is a :class:`Recipe` that *provides* a capability and may
    *require* others, so a route nobody hardcoded can be composed (a write
    primitive plus a local file server is a spawn, even with no daemon shipped);
  * :class:`Planner` plans backwards from the goal (a verified shell), runs the
    first unmet link, and replans after each answer, so a failed provider is
    simply replaced by the next one that provides the same capability;
  * a recipe only counts when it proves itself - a shell that ran a command, not
    an open port;
  * :class:`Knowledge` keeps what worked and what did not per build fingerprint,
    so the second unit of a build starts from the answer and a variant inherits
    the whole family's experience.

Nothing here writes to a unit. The recipes are supplied by the caller, so the
same loop drives a unit over telnet, the desktop app, or a test double.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

# Capability names. A recipe provides one, may require several, and the goal of
# a solve is always SHELL: a transport that ran a command as root.
SHELL = "shell"
WEB = "web"          # an authenticated web session on the unit
AT = "at"            # an AT passthrough that answers
EXEC = "exec"        # can run a command as root through some primitive
UPLOAD = "upload"    # can place bytes the unit will fetch
DAEMON = "daemon"    # the build ships a shell daemon binary


@dataclass
class Facts:
    """What is known about this unit so far. Recipes add to it as they learn."""

    host: str = ""
    source_ip: str = ""
    http: bool = False
    open_ports: Dict[int, bool] = field(default_factory=dict)
    link: str = ""
    notes: List[str] = field(default_factory=list)
    evidence: Dict[str, str] = field(default_factory=dict)
    caps: Dict[str, Any] = field(default_factory=dict)
    build: str = ""

    def note(self, text: str) -> None:
        if text and text not in self.notes:
            self.notes.append(text)

    def grant(self, cap: str, value: Any = True) -> None:
        if cap:
            self.caps[cap] = value
            self.evidence[cap] = "yes" if value else "no"

    def has(self, cap: str) -> bool:
        if cap in self.caps:
            return bool(self.caps[cap])
        return self.evidence.get(cap) == "yes"

    def capabilities(self) -> set:
        return {c for c in set(self.caps) | set(self.evidence)
                if self.has(c)}


@dataclass
class StepResult:
    """One attempt's outcome. `shell` is only set when it really is a shell."""

    ok: bool
    detail: str = ""
    shell: Any = None
    transport: str = ""
    facts: Dict[str, Any] = field(default_factory=dict)
    # Capabilities this attempt proved the unit has (only added when ok).
    grants: Tuple[str, ...] = ()


@dataclass
class Step:
    """One capability the solver may use.

    `needs` names the facts that make it possible (empty means always worth
    trying), `pre` is an extra predicate over live facts, `risk` is how much it
    changes the unit (1 read-only .. 5 firmware-level) and `cost` is roughly the
    seconds it takes. Those two only decide ORDER; they never decide truth.
    """

    name: str
    run: Callable[[Facts], StepResult]
    needs: tuple = ()
    risk: int = 2
    cost: float = 5.0
    pre: Optional[Callable[[Facts], bool]] = None
    note: str = ""
    # A step that only works once a shell exists is not a way IN, so the solver
    # keeps it out of the first pass and uses it only to make a shell durable.
    needs_shell: bool = False

    def score(self) -> float:
        """Certainty per unit of intrusion: cheap and safe goes first."""
        certainty = 1.0
        return certainty / (max(1, self.risk) * max(1.0, self.cost))


@dataclass
class Recipe:
    """One way to gain a capability, with what it needs first.

    `provides` is the capability this yields; `requires` are capabilities that
    must already be true. A recipe that needs `exec` and provides `shell` is a
    spawn; one that provides `exec` and needs `web` is a web primitive. The
    planner composes them, so no route has to be written out by hand.
    """

    name: str
    provides: str
    run: Callable[[Facts], StepResult]
    requires: Tuple[str, ...] = ()
    risk: int = 3
    cost: float = 10.0
    note: str = ""

    def score(self) -> float:
        return 1.0 / (max(1, self.risk) * max(1.0, self.cost))


class Knowledge:
    """What units of the same build already taught us.

    Keyed by fingerprint, so an unknown build starts blank and a variant of a
    known one inherits the family's experience. A failure here only lowers a
    recipe's priority; it never marks a route impossible, because units with the
    same firmware still differ in what they answer.
    """

    def __init__(self, path: Optional[str] = None,
                 log: Optional[Callable[[str], None]] = None):
        self.path = path or ""
        self._log = log or (lambda _s: None)
        self.data: Dict[str, Any] = {}
        self._loaded = False

    # -- storage ---------------------------------------------------------
    def load(self) -> Dict[str, Any]:
        if self._loaded:
            return self.data
        self._loaded = True
        if not self.path:
            return self.data
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
            if isinstance(raw, dict):
                self.data = raw
        except FileNotFoundError:
            self.data = {}
        except Exception as e:  # noqa: BLE001 - a broken cache is not a failure
            self._log("memory: %s unreadable (%s), starting empty"
                      % (os.path.basename(self.path), type(e).__name__))
            self.data = {}
        return self.data

    def save(self) -> bool:
        if not self.path:
            return False
        try:
            d = os.path.dirname(self.path)
            if d and not os.path.isdir(d):
                os.makedirs(d, exist_ok=True)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=1, sort_keys=True)
            os.replace(tmp, self.path)
            return True
        except Exception as e:  # noqa: BLE001 - memory is a bonus, not a route
            self._log("memory: could not save (%s)" % type(e).__name__)
            return False

    # -- per build -------------------------------------------------------
    def for_build(self, build: str) -> Dict[str, Any]:
        self.load()
        rec = (self.data.get("builds") or {}).get(build or "")
        return rec if isinstance(rec, dict) else {}

    def rank(self, build: str, recipes: Sequence[Recipe]) -> List[Recipe]:
        """Known-good providers first, known-bad ones last, ties by score."""
        rec = self.for_build(build)
        good = rec.get("worked") or []
        bad = (rec.get("failed") or {})
        idx = {r.name: i for i, r in enumerate(recipes)}

        def key(r: Recipe):
            penalty = 2 if r.name in bad else 0
            bonus = 0 if r.name in good else 1
            return (penalty + bonus, -r.score(), idx[r.name])

        return sorted(recipes, key=key)

    def adopt(self, found: Dict[str, Any]) -> str:
        """Key this unit by its firmware and carry older keys over.

        A record written under the old fingerprint named a live state, not a
        build, so it is looked up by every key that state could have had and
        moved under the image's own key. The migration is saved at once: what
        was already learned must survive even if this run never gets a shell.
        """
        from . import recon
        build = recon.fingerprint(found)
        if not build:
            return ""
        try:
            moved = self.migrate(build, recon.legacy_keys(found))
            if moved:
                self.save()
                self._log("memory: moved %d older record(s) to build %s"
                          % (moved, build))
        except Exception as e:  # noqa: BLE001 - memory never blocks a solve
            self._log("memory: could not migrate (%s)" % type(e).__name__)
        return build

    def migrate(self, build: str, legacy: Iterable[str] = ()) -> int:
        """Move records keyed by an older fingerprint under `build`.

        Nothing is dropped: worked/failed names are unioned (the old failure
        text wins only where the new record has none), and the old key stays
        listed as `migrated_from` so a record can still be traced.
        """
        if not build:
            return 0
        self.load()
        builds = self.data.setdefault("builds", {})
        moved = 0
        for old in legacy:
            rec = builds.get(old)
            if old == build or not isinstance(rec, dict):
                continue
            target = builds.setdefault(build, {})
            worked = list(target.get("worked") or [])
            for name in rec.get("worked") or []:
                if name not in worked:
                    worked.append(name)
            target["worked"] = worked
            failed = dict(target.get("failed") or {})
            for name, why in (rec.get("failed") or {}).items():
                failed.setdefault(name, why)
            target["failed"] = failed
            for key in ("chain", "transport", "solved_at"):
                if key not in target and rec.get(key) is not None:
                    target[key] = rec[key]
            target["runs"] = (int(target.get("runs") or 0)
                              + int(rec.get("runs") or 0))
            target["seen"] = max(int(target.get("seen") or 0),
                                 int(rec.get("seen") or 0))
            target["migrated_from"] = sorted(
                set(list(target.get("migrated_from") or []) + [old]))
            del builds[old]
            moved += 1
        return moved

    def record(self, build: str, result: Dict[str, Any],
               ident: Optional[Dict[str, str]] = None) -> None:
        if not build:
            return
        self.load()
        builds = self.data.setdefault("builds", {})
        rec = builds.setdefault(build, {})
        if ident:
            # The parts the key was hashed from, so a later fingerprint change
            # can re-key this record without re-deriving it from a unit.
            rec["id"] = dict(ident)
        rec["seen"] = int(time.time())
        rec["runs"] = int(rec.get("runs") or 0) + 1
        worked = list(rec.get("worked") or [])
        failed = dict(rec.get("failed") or {})
        for t in result.get("steps") or []:
            name = t.get("step") or ""
            if not name:
                continue
            if t.get("ok"):
                failed.pop(name, None)
                if name not in worked:
                    worked.append(name)
            else:
                failed.setdefault(name, (t.get("detail") or "")[:160])
        rec["worked"] = worked
        rec["failed"] = failed
        if result.get("ok"):
            rec["chain"] = list(result.get("chain") or [])
            rec["transport"] = result.get("transport") or ""
            rec["solved_at"] = int(time.time())


class Planner:
    """Goal-directed: compose a chain from the recipes, run it, replan."""

    def __init__(self, recipes: Sequence[Recipe], *, goal: str = SHELL,
                 log: Optional[Callable[[str], None]] = None,
                 knowledge: Optional[Knowledge] = None,
                 max_depth: int = 4, max_attempts: int = 24):
        self.recipes = list(recipes)
        self.goal = goal
        self._log = log or (lambda _s: None)
        self.knowledge = knowledge
        self.max_depth = max(1, int(max_depth))
        self.max_attempts = max(1, int(max_attempts))

    # -- search ----------------------------------------------------------
    def providers(self, cap: str, build: str = "") -> List[Recipe]:
        prov = [r for r in self.recipes if r.provides == cap]
        if self.knowledge is not None and build:
            return self.knowledge.rank(build, prov)
        return sorted(prov, key=lambda r: -r.score())

    def plan(self, caps: Iterable[str], *, failed: Iterable[str] = (),
             goal: Optional[str] = None, build: str = "", depth: int = 0,
             stack: Tuple[str, ...] = ()) -> Optional[List[Recipe]]:
        """The shortest chain that reaches `goal`, or None if nothing can.

        Backwards from the goal: take a provider, and if it needs capabilities
        the unit does not have, plan those first. A provider already tried and
        failed is skipped, which is how the next alternative gets picked.
        """
        goal = goal or self.goal
        have = set(caps)
        failed = set(failed)
        if goal in have:
            return []
        if depth > self.max_depth:
            return None
        for rec in self.providers(goal, build):
            if rec.name in failed or rec.name in stack:
                continue
            chain: List[Recipe] = []
            ok = True
            for need in rec.requires:
                if need in have or need in {c.provides for c in chain}:
                    continue
                sub = self.plan(have | {c.provides for c in chain}, failed=failed,
                                goal=need, build=build, depth=depth + 1,
                                stack=stack + (rec.name,))
                if sub is None:
                    ok = False
                    break
                chain.extend(sub)
            if ok:
                return chain + [rec]
        return None

    # -- the loop --------------------------------------------------------
    def solve(self, facts: Optional[Facts] = None) -> Dict[str, Any]:
        facts = facts or Facts()
        caps = facts.capabilities()
        tried: List[Dict[str, Any]] = []
        gaps: List[Dict[str, str]] = []
        chain_names: List[str] = []
        failed: set = set()

        self._log("goal: %s; known capabilities: %s"
                  % (self.goal, ", ".join(sorted(caps)) or "none yet"))

        while len(tried) < self.max_attempts:
            chain = self.plan(caps, failed=failed, build=facts.build)
            if not chain:
                break
            names = " -> ".join("%s[%s]" % (r.name, r.provides) for r in chain)
            self._log("plan: %s" % names)
            rec = chain[0]
            self._log("-> %s (risk %d, needs %s)"
                      % (rec.name, rec.risk,
                         ", ".join(rec.requires) or "nothing"))
            try:
                res = rec.run(facts)
            except Exception as e:  # noqa: BLE001 - a recipe must not end the run
                res = StepResult(ok=False, detail="%s: %s"
                                 % (type(e).__name__, str(e)[:120]))
            for k, v in (res.facts or {}).items():
                facts.evidence[k] = "yes" if v else "no"
            if res.ok:
                for cap in rec.requires:
                    facts.grant(cap)
                for cap in res.grants or ():
                    facts.grant(cap)
                facts.grant(rec.provides)
                caps = facts.capabilities()
                if rec.name not in chain_names:
                    chain_names.append(rec.name)
            tried.append({"step": rec.name, "ok": bool(res.ok),
                          "detail": res.detail, "transport": res.transport,
                          "provides": rec.provides})
            if res.ok and res.shell is not None and rec.provides == self.goal:
                self._log("done: %s gave %s" % (rec.name, res.transport or rec.name))
                return {"ok": True, "shell": res.shell,
                        "transport": res.transport or rec.name,
                        "steps": tried, "gaps": [], "notes": facts.notes,
                        "chain": chain_names, "caps": sorted(caps),
                        "build": facts.build}
            if not res.ok:
                self._log("%s did not work: %s"
                          % (rec.name, res.detail or "no reason given"))
                gaps.append({"step": rec.name, "provides": rec.provides,
                             "why": res.detail or "no reason given"})
                failed.add(rec.name)

        missing = sorted({self.goal} - caps)
        # Every route that never ran still gets a line, saying what it wanted
        # instead of why it failed: on a stripped unit the missing prerequisite
        # is the answer, not a timeout.
        seen = {t["step"] for t in tried}
        for r in self.recipes:
            if r.name in seen:
                continue
            lacking = [c for c in r.requires if c not in caps]
            gaps.append({"step": r.name, "provides": r.provides,
                         "why": ("needs %s, which this unit did not offer"
                                 % ", ".join(lacking)) if lacking
                                else "not reached in this run"})
        if missing:
            self._log("no provider left that can give %s on this unit"
                      % ", ".join(missing))
        return {"ok": False, "shell": None, "transport": "", "steps": tried,
                "gaps": gaps, "notes": facts.notes, "chain": chain_names,
                "caps": sorted(caps), "build": facts.build}

    # -- reporting -------------------------------------------------------
    def explain(self, result: Dict[str, Any]) -> List[str]:
        """Human lines for the console: what ran, and the exact gap left."""
        out: List[str] = []
        for t in result.get("steps", []):
            mark = "ok  " if t["ok"] else "no  "
            out.append("%s %-30s %s" % (mark, t["step"], t.get("detail") or ""))
        for g in result.get("gaps", []):
            out.append("gap %-30s %s" % (g["step"], g["why"]))
        for n in result.get("notes", []):
            out.append("note %s" % n)
        if result.get("chain"):
            out.append("route %s" % " -> ".join(result["chain"]))
        return out


class Solver:
    """Runs steps in scored order, keeps what worked, explains what did not.

    Kept for callers that hand in a flat list of steps; a caller that can say
    what each route needs should use :class:`Planner`.
    """

    def __init__(self, steps: List[Step], *, log: Optional[Callable[[str], None]] = None,
                 max_rounds: int = 2):
        self.steps = list(steps)
        self._log = log or (lambda _s: None)
        self.max_rounds = max(1, int(max_rounds))

    # -- scoring ---------------------------------------------------------
    def _available(self, facts: Facts, *, want_in: bool = True) -> List[Step]:
        out = []
        for s in self.steps:
            if want_in and s.needs_shell:
                continue
            if s.needs and not all(facts.evidence.get(k) == "yes" for k in s.needs):
                continue
            if s.pre is not None:
                try:
                    if not s.pre(facts):
                        continue
                except Exception:  # noqa: BLE001 - a broken predicate is a skip
                    continue
            out.append(s)
        return out

    def order(self, facts: Facts, *, want_in: bool = True) -> List[Step]:
        """Best first. Ties keep declaration order, so a caller can steer."""
        idx = {s.name: i for i, s in enumerate(self.steps)}
        return sorted(self._available(facts, want_in=want_in),
                      key=lambda s: (-s.score(), idx[s.name]))

    # -- the loop --------------------------------------------------------
    def solve(self, facts: Optional[Facts] = None) -> Dict[str, Any]:
        facts = facts or Facts()
        tried: List[Dict[str, Any]] = []
        gaps: List[Dict[str, str]] = []
        shell: Any = None
        transport = ""

        for rnd in range(self.max_rounds):
            candidates = [s for s in self.order(facts) if s.name not in
                          {t["step"] for t in tried}]
            if not candidates:
                break
            for step in candidates:
                self._log("-> %s (risk %d, needs %s)"
                          % (step.name, step.risk,
                             ", ".join(step.needs) or "nothing"))
                try:
                    res = step.run(facts)
                except Exception as e:  # noqa: BLE001 - a step must not end the run
                    res = StepResult(ok=False, detail="%s: %s"
                                     % (type(e).__name__, str(e)[:120]))
                for k, v in (res.facts or {}).items():
                    facts.evidence[k] = "yes" if v else "no"
                tried.append({"step": step.name, "ok": bool(res.ok),
                              "detail": res.detail, "transport": res.transport})
                if res.ok and res.shell is not None:
                    shell, transport = res.shell, res.transport or step.name
                    self._log("done: %s gave %s" % (step.name, transport))
                    return {"ok": True, "shell": shell, "transport": transport,
                            "steps": tried, "gaps": [], "notes": facts.notes,
                            "rounds": rnd + 1}
                if not res.ok:
                    self._log("%s did not work: %s" % (step.name, res.detail or "no reason given"))
                    gaps.append({"step": step.name,
                                 "why": res.detail or "no reason given"})
            # Second pass: a step may have become possible (a login, a flag), and
            # steps that only need an existing shell were never in the first.
        if not gaps:
            gaps = [{"step": s.name, "why": "not possible on the facts gathered"}
                    for s in self.steps]
        self._log("nothing left that can give a shell on this unit")
        return {"ok": False, "shell": None, "transport": "", "steps": tried,
                "gaps": gaps, "notes": facts.notes, "rounds": self.max_rounds}

    # -- reporting -------------------------------------------------------
    def explain(self, result: Dict[str, Any]) -> List[str]:
        """Human lines for the console: what ran, and the exact gap left."""
        out: List[str] = []
        for t in result.get("steps", []):
            mark = "ok  " if t["ok"] else "no  "
            out.append("%s %-22s %s" % (mark, t["step"], t.get("detail") or ""))
        for g in result.get("gaps", []):
            out.append("gap %-22s %s" % (g["step"], g["why"]))
        for n in result.get("notes", []):
            out.append("note %s" % n)
        return out
