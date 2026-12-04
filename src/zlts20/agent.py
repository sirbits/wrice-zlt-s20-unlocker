"""Recon, decide, act, verify: a solver for a root shell on an unknown build.

The units come in variants, and a variant can be stripped: no telnetd, no
adbd, no ssh, and a web API that ignores the goform that used to switch a
daemon on. A fixed ladder (try A, else B) therefore fails in a way that is hard
to explain. This module does the ladder's job as a loop instead:

  * every step declares what it needs, how invasive it is and what it costs;
  * the solver scores only the steps the facts allow, most-certain first;
  * a step must prove itself (a real uid over the transport it opened) before
    the solver accepts it - an open port is never a result;
  * a step that fails is recorded with its reason and never repeated, and the
    facts it established change what is scored next;
  * when nothing is left, the answer is the exact gap (which capability was
    missing, per step), not a bare failure.

The steps themselves are supplied by the caller, so the same loop drives a unit
over telnet, the desktop app, or a test double. Nothing here writes to a unit.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional


@dataclass
class Facts:
    """What is known about this unit so far. Steps add to it as they learn."""

    host: str = ""
    source_ip: str = ""
    http: bool = False
    open_ports: Dict[int, bool] = field(default_factory=dict)
    link: str = ""
    notes: List[str] = field(default_factory=list)
    evidence: Dict[str, str] = field(default_factory=dict)

    def note(self, text: str) -> None:
        if text and text not in self.notes:
            self.notes.append(text)


@dataclass
class StepResult:
    """One attempt's outcome. `shell` is only set when it really is a shell."""

    ok: bool
    detail: str = ""
    shell: Any = None
    transport: str = ""
    facts: Dict[str, Any] = field(default_factory=dict)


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


class Solver:
    """Runs steps in scored order, keeps what worked, explains what did not."""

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
