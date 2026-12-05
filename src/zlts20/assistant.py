"""Talk to the solver: a command surface over one socket.

The console's Auto solve is one click that runs to the end. This is the same
engine with a mouth: recon, plan, solve, why, learn, so an operator can ask what
the unit offers before committing to an injection, see the plan before it runs,
or force one provider when they know something recon does not.

It is deterministic on purpose. Every answer is something measured on this unit
or something the recipes declare; nothing here guesses a shell into existence.
A command is one line of text; the replies stream as separate lines so a long
solve shows progress instead of a frozen panel.

`recon`, `recipes` and `apply_shell` are supplied by the caller, so this module
holds the conversation and none of the device knowledge.
"""

from __future__ import annotations

from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence

from . import agent

HELP = (
    "recon          read what this unit still has (ports, web surface, tools)",
    "plan           show the route the solver would take, before running it",
    "solve [name]   run the plan, or only providers matching name",
    "why            why each route failed or was never possible",
    "build          this unit's build id and what is remembered for it",
    "learn          everything remembered for this build",
    "forget         drop this build's memory",
    "status         what the last run did",
    "help           this list",
)


class Assistant:
    """One conversation with the solver about one unit."""

    def __init__(self, *, recon: Callable[[], Dict[str, Any]],
                 recipes: Callable[[Callable[[str], None]], List[agent.Recipe]],
                 knowledge: Optional[agent.Knowledge] = None,
                 apply_shell: Optional[Callable[[Any, str], None]] = None,
                 host: str = "", source_ip: str = ""):
        self._recon = recon
        self._recipes = recipes
        self.knowledge = knowledge
        self._apply = apply_shell
        self.host = host
        self.source_ip = source_ip
        self.found: Dict[str, Any] = {}
        self.facts: Optional[agent.Facts] = None
        self.result: Optional[Dict[str, Any]] = None
        self.plan: List[agent.Recipe] = []
        self.notes: List[str] = []

    # -- helpers ---------------------------------------------------------
    def _planner(self, say: Callable[[str], None]) -> agent.Planner:
        return agent.Planner(self._recipes(say), log=say, knowledge=self.knowledge)

    def _gather(self, say: Callable[[str], None]) -> agent.Facts:
        """Recon once per session; a later `recon` re-reads on purpose."""
        if self.facts is not None:
            return self.facts
        facts = agent.Facts(host=self.host, source_ip=self.source_ip)
        try:
            found = self._recon()
        except Exception as e:  # noqa: BLE001 - recon never kills the session
            found = {"errors": [str(e)], "caps": {}, "ports": {}, "web": {}}
        self.found = found or {}
        if self.knowledge is not None:
            # Keying by the image also carries over anything remembered under
            # the older, live-state keys, so a build is never orphaned.
            facts.build = self.knowledge.adopt(self.found)
        else:
            facts.build = self.found.get("fingerprint") or ""
        for cap, on in (self.found.get("caps") or {}).items():
            if on:
                facts.grant(cap)
        self.facts = facts
        return facts

    def _say_recon(self, say: Callable[[str], None]) -> None:
        from . import recon as reconmod
        say("recon: %s" % reconmod.summary(self.found))
        caps = (self.facts.capabilities() if self.facts else set())
        say("capabilities: %s" % (", ".join(sorted(caps)) or "none found"))
        for err in (self.found.get("errors") or [])[:4]:
            say("recon note: %s" % err)

    def _providers(self, name: str) -> List[agent.Recipe]:
        recipes = self._recipes(lambda _s: None)
        if not name:
            return recipes
        low = name.lower()
        return [r for r in recipes if low in r.name.lower()]

    # -- commands --------------------------------------------------------
    def handle(self, line: str, say: Callable[[str], None]) -> None:
        """Answer one command, streaming each reply line through `say`."""
        text = (line or "").strip()
        if not text:
            return
        parts = text.split(None, 1)
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in ("help", "?", "commands"):
            say("what I can do on this unit:")
            for row in HELP:
                say("  " + row)
            return
        if cmd == "recon":
            self.facts = None
            facts = self._gather(say)
            self._say_recon(say)
            self.plan = []
            say("ask `plan` to see the routes this build allows")
            return
        if cmd == "plan":
            self.facts = self._gather(say)
            self._say_recon(say)
            planner = self._planner(say)
            self.plan = planner.plan(self.facts.capabilities(),
                                     build=self.facts.build) or []
            if self.plan:
                say("route:")
                for i, rec in enumerate(self.plan, 1):
                    say("  %d. %s provides %s%s  risk %d  ~%gs"
                        % (i, rec.name, rec.provides,
                           (" (needs %s)" % ", ".join(rec.requires))
                           if rec.requires else "", rec.risk, rec.cost))
                    if rec.note:
                        say("     %s" % rec.note)
            else:
                say("no route is possible on the facts gathered:")
                for r in self._recipes(lambda _s: None):
                    lacking = [c for c in r.requires
                               if not self.facts.has(c)]
                    say("  %-30s %s" % (r.name, ("needs %s" % ", ".join(lacking))
                                        if lacking else "not reachable"))
            return
        if cmd == "solve":
            self.facts = self._gather(say)
            recipes = self._providers(arg)
            if arg and not recipes:
                say("no provider matches %r; `plan` lists what this unit allows" % arg)
                return
            planner = agent.Planner(recipes, log=say, knowledge=self.knowledge)
            say("solving%s..." % (" with %s" % arg if arg else ""))
            res = planner.solve(self.facts)
            self.result = res
            for row in planner.explain(res):
                say(row)
            if res.get("ok"):
                if self._apply is not None:
                    try:
                        self._apply(res["shell"], res.get("transport") or "")
                        say("adopted %s into this session"
                            % (res.get("transport") or "the shell"))
                    except Exception as e:  # noqa: BLE001
                        say("shell works but could not be adopted: %s" % e)
                say("build: %s" % (res.get("build") or "unknown"))
            else:
                say("no way in found. `why` lists the missing capability per route")
            self._remember(res)
            return
        if cmd == "why":
            res = self.result
            gaps = (res or {}).get("gaps") or []
            if not gaps:
                say("no failed run yet; `plan` shows what a run would need")
                return
            for g in gaps:
                say("%-30s %s" % (g.get("step", ""), g.get("why", "")))
            return
        if cmd == "build":
            facts = self._gather(say)
            say("build: %s" % (facts.build or "unknown (no version or hash seen)"))
            if self.knowledge is not None and facts.build:
                rec = self.knowledge.for_build(facts.build)
                if rec.get("chain"):
                    say("last route: %s" % " -> ".join(rec["chain"]))
                if rec.get("runs"):
                    say("runs seen: %s" % rec["runs"])
            return
        if cmd == "learn":
            facts = self._gather(say)
            if self.knowledge is None:
                say("memory is off for this console")
                return
            rec = self.knowledge.for_build(facts.build) if facts.build else {}
            if not rec:
                say("nothing remembered for this build yet")
                return
            say("build %s:" % facts.build)
            for name in rec.get("worked") or []:
                say("  worked   %s" % name)
            for name, why in (rec.get("failed") or {}).items():
                say("  failed   %-30s %s" % (name, why))
            return
        if cmd == "forget":
            facts = self._gather(say)
            if self.knowledge is None or not facts.build:
                say("nothing to forget")
                return
            builds = (self.knowledge.load().get("builds") or {})
            if facts.build in builds:
                builds.pop(facts.build, None)
                self.knowledge.save()
                say("forgot build %s" % facts.build)
            else:
                say("nothing remembered for build %s" % facts.build)
            return
        if cmd == "status":
            res = self.result
            if not res:
                say("no run yet in this session")
                return
            say("%s via %s" % ("shell" if res.get("ok") else "no shell",
                               res.get("transport") or "nothing"))
            for t in res.get("steps") or []:
                say("  %s %-30s %s" % ("ok" if t["ok"] else "no", t["step"],
                                       t.get("detail") or ""))
            return

        # Free text: answer it as a question about this unit, not as a command.
        low = cmd
        caps = self._gather(say).capabilities()
        hits = [c for c in caps if low in c.lower()]
        if hits:
            say("%s: yes, this unit offers it" % ", ".join(hits))
            return
        named = [r for r in self._recipes(lambda _s: None)
                 if low in r.name.lower() or low in r.provides.lower()]
        if named:
            for r in named:
                state = ("needs %s" % ", ".join(r.requires)) if r.requires else "no prerequisite"
                say("%s: provides %s, %s, risk %d" % (r.name, r.provides, state, r.risk))
            return
        say("I did not recognise that. `help` lists the commands.")

    def _remember(self, res: Dict[str, Any]) -> None:
        if self.knowledge is None or self.facts is None:
            return
        try:
            from . import recon
            self.knowledge.record(self.facts.build, res,
                                  ident=recon.identity(self.found))
            self.knowledge.save()
        except Exception:  # noqa: BLE001 - memory is a bonus
            pass
