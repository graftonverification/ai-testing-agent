"""
agent_memory.py — what the agent found last time, so this run can say what changed.

Without it every run starts from nothing: the report cannot tell a fault that has been there
for a month from one that appeared today, or notice that a fault fixed last week is back.

The memory is one JSON file you choose (`agent --memory FILE`), meant to be kept with the
application, in its repository or its CI cache. It holds:

- `runs`: a short record of each of the last 50 runs: the date, the application's commit if it
  has one, and the state of every finding, permission cell and journey;
- `faults`: everything that was seen wrong and has not been seen right since, however long ago
  that was, with what is needed to look for it again;
- `read`: the names of the files that were read, to notice one that no longer can be.

Nothing else: no source, no request bodies, no cookie or token, no finding detail.

From the memory and this run the agent reports:

    fixed            wrong before, looked at again, and not wrong now
    new              wrong now, and not seen wrong before
    back again       wrong now, settled in an earlier run: a fix that came undone
    still wrong      wrong before and now, with the date it was first seen
    stopped running  checked before, not run this time: the check was lost, not passed

"Stopped running" matters as much as the others. A check that quietly stops running looks,
in a pass count, exactly like a check that passes. So a fault leaves the list only when this
run looked for it in a way that would have found it again. That depends on how it was seen:

    by a request       the same request was made again and answered as it should be
    in the source      everything the earlier run could read was read, the source hides no more
                       than it did, and the requirement or rule behind the question is still there.
                       The same fault in a file that was renamed is still the same fault
    in the browser     its page was opened again, for the same kind of visitor
    by a test          that test passed
    a cell, a journey  tried again, and it held

A fault behind a route that is gone, from the source and from the running system, is settled
too, and so is a missing route that nothing asks for any more. A fault nobody can look for any
more, because its test or its rule was taken out on purpose, stays until a person deletes its
entry under `faults`.
"""

from __future__ import annotations

import copy
import datetime
import json
import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import app_audit
import audit_diff
from browser_audit import without_ids

FORMAT = "ata-agent-memory/3"
EARLIER = {"ata-agent-memory/1": "did not write down what each run looked at",      # as in audit_diff.py
           "ata-agent-memory/2": "did not read everything that this one reads"}
KEEP = 50
WRONG, FINE, NOT_RUN = "wrong", "fine", "not run"
_WORST = {WRONG: 0, NOT_RUN: 1, "unclear": 2, "likely": 3, FINE: 4}
# How a fault was seen.
REQUEST, SOURCE, BROWSER, TEST, CELL, JOURNEY = "request", "source", "browser", "test", "cell", "journey"
# What is remembered of a fault. Only what is not empty is written.
_FAULT = {"title": "", "first": "", "last": "", "seen_by": "", "where": "",
          "check": "", "method": "", "path": "",                       # the request that shows it
          "asked_by": "", "relies_on": [],                             # see app_audit.Finding
          "unread": {}, "layers": [], "sights": {},                    # what could not be read then, and what was found
          "pages": [], "refused": [], "signed_in": False}              # see browser_audit.Observation.opened_again
# What a check that is fine says, by the kind of question that was asked of the running system.
_FINE = {"exists": "{} is there", "refuses_anonymous": "{} refuses a caller who is not signed in",
         "owner_only": "{} refuses another user's row"}


@dataclass
class Memory:
    runs: List[dict] = field(default_factory=list)          # oldest first
    faults: Dict[str, dict] = field(default_factory=dict)   # by the same keys as the states of a run
    read: List[str] = field(default_factory=list)


@dataclass
class Changes:
    since: str = ""                      # date of the run compared with
    commit_then: str = ""
    fixed: List[str] = field(default_factory=list)
    new: List[str] = field(default_factory=list)
    back_again: List[str] = field(default_factory=list)
    still_wrong: List[Tuple[str, str]] = field(default_factory=list)      # (what, first seen)
    stopped_running: List[str] = field(default_factory=list)
    not_retested: List[str] = field(default_factory=list)                 # the faults among them
    runs_remembered: int = 0


class MemoryError_(ValueError):
    """The memory file cannot be used. The message says why."""


# ── The file ──────────────────────────────────────────────────────────────────


def _whole(entry) -> Optional[dict]:
    """A remembered fault with every field in place, or None when it is damaged."""
    if not isinstance(entry, dict):
        return None
    fault = {name: entry.get(name, copy.copy(empty)) for name, empty in _FAULT.items()}
    if not all(type(fault[name]) is type(empty) for name, empty in _FAULT.items()):
        return None
    texts = fault["layers"] + fault["pages"] + fault["refused"] + fault["relies_on"] + list(fault["unread"].values())
    if not all(isinstance(text, str) for text in texts) or not audit_diff.are_sights(fault["sights"]):
        return None
    if fault["seen_by"] == SOURCE and not {*fault["relies_on"], *audit_diff.WHOLE} <= fault["sights"].keys():
        return None
    if not all(fault[name] for name in ("title", "first", "last", "seen_by")):
        return None
    return fault if not fault["asked_by"] or fault["asked_by"].count(": ") >= 2 else None


def load(path: Path) -> Memory:
    """What is remembered. A missing file is an empty memory, not an error."""
    if not path.exists():
        return Memory()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise MemoryError_(f"the memory file {path} cannot be read: {str(exc)[:100]}") from exc
    made_by = data.get("format") if isinstance(data, dict) else None
    if isinstance(made_by, str) and made_by in EARLIER:
        raise MemoryError_(f"the memory is from an earlier version, which {EARLIER[made_by]}. Choose another file, or delete {path}")
    if isinstance(made_by, str) and re.fullmatch(r"ata-agent-memory/\d+", made_by) and made_by != FORMAT:
        raise MemoryError_(f"the memory is from a newer version of this tool. Update the tool, or choose another file than {path}")
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise MemoryError_(f"{path} is not an agent memory file. Choose another file, or delete this one")
    runs, faults, read = data.get("runs"), data.get("faults"), data.get("read")
    if (isinstance(runs, list) and isinstance(faults, dict) and isinstance(read, list)
            and all(isinstance(r, dict) and isinstance(r.get("states"), dict) for r in runs)
            and all(isinstance(name, str) for name in read)):
        whole = {key: _whole(entry) for key, entry in faults.items()}
        if None not in whole.values():
            return Memory(runs, whole, read)
    raise MemoryError_(f"the memory file {path} is damaged. Take back an earlier copy, or delete it and start again")


def save(path: Path, memory: Memory) -> None:
    """Write the new file beside the old one and then swap them, so a run that is stopped loses nothing."""
    path.parent.mkdir(parents=True, exist_ok=True)
    faults = {key: {name: value for name, value in fault.items() if value} for key, fault in memory.faults.items()}
    text = json.dumps({"format": FORMAT, "runs": memory.runs[-KEEP:], "faults": faults, "read": memory.read},
                      indent=1, sort_keys=True)
    target = Path(os.path.realpath(path))
    beside = target.with_name(target.name + ".new")
    beside.write_text(text + "\n", encoding="utf-8")
    os.replace(beside, target)


# ── This run as a record ──────────────────────────────────────────────────────


def _commit(path: str) -> str:
    try:
        done = subprocess.run(["git", "-C", path, "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _test_key(asked) -> str:
    """One question to the running system. The findings it settles share this entry."""
    return f"test: {asked.check} {asked.method} {asked.path}"


def _label(key: str) -> str:
    kind, _, what = key.partition(": ")
    check, _, route = what.partition(" ")
    return _FINE[check].format(route) if kind == "test" and check in _FINE else what


def snapshot(run, app_path: str, today: Optional[datetime.date] = None) -> Tuple[dict, Dict[str, dict]]:
    """This run as a record, with one state for each thing checked, and what is wrong now, by the same keys."""
    model = run.audit.model
    states: Dict[str, str] = {}
    wrong: Dict[str, dict] = {}

    def put(key: str, state: str, title: str = "", seen_by: str = "", where: str = "", finding=None, **more) -> None:
        if key in states and _WORST.get(state, 4) > _WORST.get(states[key], 4):
            return                                 # two things with one name: the one that is wrong is not hidden
        states[key] = state
        if state != WRONG or key in wrong:
            return
        told = {name: getattr(finding, name, _FAULT[name]) for name in ("check", "method", "path", "asked_by", "relies_on")}
        wrong[key] = copy.deepcopy({**_FAULT, "title": title, "seen_by": seen_by, "where": where, **told, **more})

    looked_at = {"unread": {file: why for file, why in model.files_skipped.items() if model.matters(file, why)},
                 "layers": [layer for layer, count in model.layers().items() if count]}
    answers = {_test_key(c): c.verdict for c in run.confirmations}
    now = audit_diff.sights(model, {name for f in run.audit.findings for name in f.relies_on})
    for f in run.audit.findings:
        place = audit_diff.without_line(f.where)
        title = f"{f.title} [{place}]"
        key = _test_key(f) if f.check and f.method and f.path else f"finding: {title}"
        put(key, WRONG if f.group == "wrong_now" else f.group, title,
            REQUEST if answers.get(key) == "confirmed" else SOURCE, place, f, **looked_at,
            sights={name: now[name] for name in (*f.relies_on, *audit_diff.WHOLE)})
    for key, verdict in answers.items():
        if verdict != "confirmed":
            put(key, FINE if verdict == "cleared" else NOT_RUN)
    for f in run.cleared:
        if not f.check:
            put(f"finding: {f.title} [{audit_diff.without_line(f.where)}]", FINE)
    if run.browser is not None:
        seen = run.browser.seen
        for f in run.browser.findings:
            title = f"{f.title} [{f.where}]"
            put(f"finding: {without_ids(title)}", WRONG if f.group == "wrong_now" else f.group, title, BROWSER, f.where, f,
                pages=seen.names_at(f.where), refused=seen.refused_on(f.where), signed_in=seen.signed_in)
    for item in run.report.items:
        if item.source == "Tests":
            title = f"{item.title} [{item.where}]"
            put(f"finding: {title}", WRONG if item.group == "wrong_now" else item.group, title, TEST, item.where)
    for cell in run.cells:
        title = f"{cell.role} {'may' if cell.allowed else 'may not'} {cell.method} {cell.path}"
        put(f"cell: {title}", {"holds": FINE, "broken": WRONG}.get(cell.verdict, NOT_RUN), title, CELL,
            method=cell.method, path=cell.path, **looked_at)
    for result in run.journeys:
        # A journey without an id is called after its place in the file, which may change.
        by_place = re.fullmatch(r"journey \d+", result.journey.id)
        title = result.journey.name if by_place else f"{result.journey.id}: {result.journey.name}"
        put(f"journey: {title}", {"passed": FINE, "failed": WRONG}.get(result.outcome, NOT_RUN), title, JOURNEY)
    return {
        "date": (today or datetime.date.today()).isoformat(),
        "commit": _commit(app_path),
        "ok": bool(run.ok),
        "states": dict(sorted(states.items())),
    }, wrong


# ── Looking again ─────────────────────────────────────────────────────────────


def _said(fault: dict) -> str:
    """What a fault says, without the place its title ends with."""
    place = f" [{fault['where']}]"
    return fault["title"][:-len(place)] if fault["title"].endswith(place) else fault["title"]


def _as_finding(fault: dict) -> dict:
    return {"group": "", "title": _said(fault), "where": fault["where"], "relies_on": fault["relies_on"]}


def _moved_from(fault: dict, faults: Dict[str, dict], model) -> str:
    """Which of these remembered faults is this one: its file was renamed, its code went elsewhere, or a part was repaired."""
    if fault["seen_by"] != SOURCE:
        return ""
    new, old = _as_finding(fault), {key: _as_finding(f) for key, f in faults.items() if f["seen_by"] == SOURCE}
    now = audit_diff.sights(model, audit_diff.names_of([new]))
    return next((key for key, f in old.items() if audit_diff.same_fault(f, new, now, model.root)), "")


def _still_named(fault: dict, model) -> bool:
    """Whether the frontend or the API spec still asks for the route a fault is about."""
    named = {c.key for c in model.calls if c.path} | {o.key for o in model.spec_operations}
    return app_audit._match((fault["method"], app_audit.normalize_path(fault["path"])), named)


def to_ask_again(memory: Memory, findings: list, model) -> List[app_audit.Finding]:
    """What a request showed in an earlier run and the source shows no longer.

    A check or a route that has appeared in the source may not be deployed, or may not work. Only the
    same request can say so. A route that nothing asks for any more does not have to be there."""
    suspected = {(f.check, f.method, f.path) for f in findings}
    return [app_audit.Finding("wrong_now", _said(f),
                              f"Seen on the running system on {f['last']}. The source no longer shows it.",
                              f["where"], f["check"], f["method"], f["path"], relies_on=list(f["relies_on"]))
            for f in memory.faults.values()
            if f["seen_by"] == REQUEST and (f["check"] != "exists" or _still_named(f, model))
            and (f["check"], f["method"], f["path"]) not in suspected]


def pages_to_open_again(memory: Memory) -> List[str]:
    return sorted({f["where"] for f in memory.faults.values() if f["seen_by"] == BROWSER and f["where"].startswith("/")})


def _source_was_read(fault: dict, audit, read_before: List[str]) -> bool:
    """Whether reading the source would have shown this fault again, had it still been there."""
    model, place = audit.model, fault["where"]
    needs = {"permissions file": "permissions", "requirements": "requirements"}.get(place)
    if needs and needs not in audit.inputs:
        return False
    if fault["asked_by"] and audit_diff.no_longer_asked(audit, [fault["asked_by"]]):
        return False
    then = audit_diff.View(skipped=fault["unread"], read=read_before, layers=dict.fromkeys(fault["layers"], 1))
    if any(file == place or (file in model.files_skipped and model.matters(file, why))
           for file, why in audit_diff.newly_unread(model, then).items()):
        return False
    now = audit_diff.sights(model, fault["relies_on"])
    return not audit_diff.lost_layers(model, then.layers) and not audit_diff.perhaps_hidden(fault, fault["sights"], now)


def _route_is_gone(key: str, fault: dict, run, read_before: List[str]) -> bool:
    """Whether the route is neither in the source nor on the running system any more."""
    asked = [c for c in run.confirmations if _test_key(c) == key] + [
        c for c in run.cells if (c.method, c.path) == (fault["method"], fault["path"]) and key.startswith("cell: ")]
    about = (fault["method"], app_audit.normalize_path(fault["path"]))
    return (bool(asked) and all(c.not_found for c in asked)
            and not app_audit._match(about, {r.key for r in run.audit.model.routes})
            and _source_was_read(fault, run.audit, read_before))


def _looked_again(key: str, fault: dict, state: Optional[str], run, read_before: List[str]) -> bool:
    """Whether this run would have shown the fault, had it still been there. It did not show it."""
    if state == FINE:
        return True
    if fault["seen_by"] == TEST:
        return fault["where"] in run.tests_passed
    if fault["seen_by"] == BROWSER:
        seen = run.browser.seen if run.browser is not None else None
        return (seen is not None and seen.opened_again(fault["pages"], fault["refused"], fault["signed_in"])
                and not (fault["path"] and seen.left_out(fault["path"])))
    if fault["seen_by"] == CELL or (fault["seen_by"] == REQUEST and fault["check"] != "exists"):
        return _route_is_gone(key, fault, run, read_before)
    if fault["seen_by"] == REQUEST and _still_named(fault, run.audit.model):
        return False                    # the source has the route now, and nobody saw the running system answer it
    # What only the source showed is settled by reading it again, and so is a route nothing asks for any more.
    return fault["seen_by"] in (SOURCE, REQUEST) and state is None and _source_was_read(fault, run.audit, read_before)


def compare(run, record: dict, wrong: Dict[str, dict], memory: Memory) -> Tuple[Optional[Changes], Memory]:
    """What changed since the remembered runs (None when there are none), and what to remember now."""
    states, faults = record["states"], {}
    last = memory.runs[-1] if memory.runs else {}
    was = last.get("states", {})
    changes = Changes(since=str(last.get("date", "")), commit_then=str(last.get("commit", "")),
                      runs_remembered=len(memory.runs))
    moved: List[str] = []
    for key, fault in sorted(wrong.items()):
        known = memory.faults.get(key)
        if known is None:
            left = {k: f for k, f in memory.faults.items() if k not in wrong and k not in moved}
            moved.append(_moved_from(fault, left, run.audit.model))
            known = left.get(moved[-1])
        faults[key] = {**fault, "first": known["first"] if known else record["date"], "last": record["date"]}
        if known:
            changes.still_wrong.append((fault["title"], known["first"]))
        elif was.get(key) == FINE and key.startswith("test: ") and fault["seen_by"] == SOURCE:
            # A request showed it was fine. The source looks as it did then, and this time nobody asked.
            changes.stopped_running.append(f"{_label(key)} (was fine)")
        elif any(r["states"].get(key) == WRONG for r in memory.runs):
            changes.back_again.append(fault["title"])
        else:
            changes.new.append(fault["title"])
    for key, fault in sorted(memory.faults.items()):
        if key in wrong or key in moved:
            continue
        title = fault["title"]
        if _looked_again(key, fault, states.get(key), run, memory.read):
            changes.fixed.append(title)
            continue
        faults[key] = fault             # it stays, however many runs it takes until someone looks again
        changes.not_retested.append(title)
        changes.stopped_running.append(f"{title} (was wrong, not tested again)" if fault["last"] == changes.since else
                                       f"{title} (was wrong on {fault['last']}, not tested since)")
    for key in sorted(was):
        state = states.get(key)
        if was[key] == FINE and state not in (FINE, WRONG) and not (key.startswith("finding: ") and state is None):
            changes.stopped_running.append(f"{_label(key)} (was fine{', no longer checked' if state is None else ''})")
    record["ok"] = record["ok"] and not changes.not_retested
    model = run.audit.model
    still_there = [f for f in memory.read if f not in model.names_read and os.path.lexists(os.path.join(model.root, f))]
    known_before = bool(memory.runs or memory.faults)
    return changes if known_before else None, Memory(memory.runs + [record], faults, sorted(model.names_read + still_there))


def render(changes: Optional[Changes]) -> List[str]:
    """Markdown lines for the report."""
    if changes is None:
        return ["## Since the last run", "",
                "This is the first run remembered in this memory file, so there is nothing to compare with yet.", ""]
    then = changes.since + (f", commit {changes.commit_then}" if changes.commit_then else "")
    lines = [f"## Since the last run ({then})", "",
             "| | Count |", "|---|---|",
             f"| Fixed | {len(changes.fixed)} |",
             f"| New | {len(changes.new)} |",
             f"| Back again | {len(changes.back_again)} |",
             f"| Still wrong | {len(changes.still_wrong)} |",
             f"| Stopped running | {len(changes.stopped_running)} |", ""]
    sections = [
        ("Back again", "Wrong now, and settled in an earlier run. A fix came undone.", changes.back_again),
        ("New", "Wrong now, and not seen wrong before.", changes.new),
        ("Stopped running", "Checked before and not run this time. These were not passed; they were lost.",
         changes.stopped_running),
        ("Fixed", "Wrong before, looked at again, and not wrong now.", changes.fixed),
    ]
    for title, meaning, items in sections:
        if items:
            lines += [f"**{title}.** {meaning}", ""] + [f"- {item}" for item in items] + [""]
    if changes.still_wrong:
        lines += ["**Still wrong.**", ""]
        lines += [f"- {what} (first seen {first})" for what, first in changes.still_wrong] + [""]
    if changes.not_retested:
        lines += ["What was wrong stays on this list until a run has looked at it again. If its test, its rule or its "
                  "journey was taken out on purpose, delete its entry under `faults` in the memory file.", ""]
    lines += [f"{changes.runs_remembered} earlier run(s) are remembered. The memory holds names, states and counts only: "
              "no source, no request, no sign-in.", ""]
    return lines
