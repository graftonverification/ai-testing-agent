"""
agent_memory.py — what the agent found last time, so this run can say what changed.

Without it every run starts from nothing: the report cannot tell a fault that has been there
for a month from one that appeared today, or notice that a fault fixed last week is back.

The memory is one JSON file you choose (`agent --memory FILE`), meant to be kept with the
application, in its repository or its CI cache. Each run adds a short record: the date, the
application's commit if it has one, and the state of every finding, permission cell and
journey. Nothing else: no source, no request bodies, no cookie or token, no finding detail.

From the last record and this run the agent reports:

    fixed            wrong last time, looked at again, and not wrong now
    new              wrong now, not wrong last time
    back again       wrong now, fine last time, and wrong in an earlier run: a fix that came undone
    still wrong      wrong both times, with the date it was first seen
    stopped running  checked last time, not run this time: the check was lost, not passed

"Stopped running" matters as much as the others. A check that quietly stops running looks,
in a pass count, exactly like a check that passes. So each record also says what the run looked
at: which checks ran, which files could not be read and how much was found of each layer. A fault
that is gone counts as fixed only if this run would have found it again.
"""

from __future__ import annotations

import datetime
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

FORMAT = "ata-agent-memory/2"        # 1 did not say what a run looked at
KEEP = 50
WRONG, FINE, NOT_RUN = "wrong", "fine", "not run"
# Which checks have to run again before a fault that is gone counts as fixed, by the source of the finding.
NEEDS = {
    "Source": ("Source audit", "Requirements against code", "Permissions table against code"),
    "Browser": ("Browser check",),
    "Tests": ("Tests against requirements", "Whether each test can fail"),
}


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


def _commit(path: str) -> str:
    try:
        done = subprocess.run(["git", "-C", path, "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                              timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.strip() if done.returncode == 0 else ""


def _where(where: str) -> str:
    return re.sub(r":\d+$", "", where or "")


def snapshot(run, app_path: str, today: Optional[datetime.date] = None) -> dict:
    """This run as a record: one state per thing checked, and what it looked at. Names, states and counts only."""
    states: Dict[str, str] = {}
    found_by: Dict[str, str] = {}
    for item in run.report.items:
        if item.source in ("Permissions test", "Journey"):
            continue                                       # recorded below, once, as a cell or a journey
        key = f"finding: {item.title} [{_where(item.where)}]"
        if item.group == "wrong_now":
            states[key], found_by[key] = WRONG, item.source
        else:
            states.setdefault(key, item.group)             # likely | unclear: open, not proven wrong
    for finding in run.cleared:
        states[f"finding: {finding.title} [{_where(finding.where)}]"] = FINE
    for c in run.confirmations:
        key = f"test: {c.check} {c.method} {c.path}"
        states[key] = {"confirmed": WRONG, "cleared": FINE}.get(c.verdict, NOT_RUN)
    for cell in run.cells:
        key = f"cell: {cell.role} {'may' if cell.allowed else 'may not'} {cell.method} {cell.path}"
        states[key] = {"holds": FINE, "broken": WRONG}.get(cell.verdict, NOT_RUN)
    for result in run.journeys:
        states[f"journey: {result.journey.name}"] = {"passed": FINE, "failed": WRONG}.get(result.outcome, NOT_RUN)
    return {
        "date": (today or datetime.date.today()).isoformat(),
        "commit": _commit(app_path),
        "ok": bool(run.ok),
        "states": dict(sorted(states.items())),
        "found_by": found_by,
        "checks_run": sorted(part.name for part in run.report.parts if part.ran),
        "skipped": sorted(run.audit.model.files_skipped),
        "layers": run.audit.model.layers(),
    }


def _tried_by_name(key: str) -> bool:
    """A cell or a journey is recorded whenever it is tried. One that is missing was not tried."""
    return key.startswith(("cell: ", "journey: "))


def _looked_for(key: str, now: dict, then: dict) -> bool:
    """Whether the run `now` would have shown this fault from the run `then`, had it still been there."""
    if _tried_by_name(key):
        return False
    source = then["found_by"].get(key, "Source")
    if not set(NEEDS.get(source, ())) & set(then["checks_run"]) <= set(now["checks_run"]):
        return False
    return source != "Source" or (
        set(now["skipped"]) <= set(then["skipped"])
        and all(now["layers"].get(layer) for layer, count in then["layers"].items() if count))


def _last_known(key: str, runs: List[dict]) -> Tuple[Optional[str], dict]:
    """How this stood when it was last settled, and in which run. Runs that did not test it do not count."""
    for i in range(len(runs) - 1, -1, -1):
        state = runs[i]["states"].get(key)
        if state in (WRONG, FINE):
            gone = any(key not in r["states"] and _looked_for(key, r, runs[i]) for r in runs[i + 1:])
            return None if gone else state, runs[i]
    return None, {}


def load(path: Path) -> List[dict]:
    """The remembered runs, oldest first. A missing file is an empty memory, not an error."""
    if not path.exists():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise MemoryError_(f"the memory file {path} cannot be read: {str(exc)[:100]}") from exc
    if isinstance(data, dict) and data.get("format") == "ata-agent-memory/1":
        raise MemoryError_("the memory is from an earlier version, which did not write down what each run looked at. "
                           f"Choose another file, or delete {path}")
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("runs"), list):
        raise MemoryError_(f"{path} is not an agent memory file. Choose another file, or delete this one")
    return [r for r in data["runs"] if isinstance(r, dict) and isinstance(r.get("states"), dict)]


def save(path: Path, runs: List[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps({"format": FORMAT, "runs": runs[-KEEP:]}, indent=1, sort_keys=True, ensure_ascii=False)
    path.write_text(text + "\n", encoding="utf-8")


def _label(key: str) -> str:
    return key.split(": ", 1)[1] if ": " in key else key


def compare(now: dict, runs: List[dict]) -> Optional[Changes]:
    """What changed between the remembered runs and this one. None when nothing is remembered."""
    if not runs:
        return None
    last = runs[-1]
    changes = Changes(since=str(last.get("date", "")), commit_then=str(last.get("commit", "")),
                      runs_remembered=len(runs))
    for key in sorted(set(now["states"]).union(*(r["states"] for r in runs))):
        state, was = now["states"].get(key), last["states"].get(key)
        known, then = _last_known(key, runs)
        if state == WRONG:
            if known == WRONG:
                first = next((str(r.get("date", "")) for r in runs if r["states"].get(key) == WRONG), changes.since)
                changes.still_wrong.append((_label(key), first))
            elif any(r["states"].get(key) == WRONG for r in runs):
                changes.back_again.append(_label(key))
            else:
                changes.new.append(_label(key))
        elif known == WRONG:
            # It stays on the list until a run has looked again, however many runs that takes.
            if state == FINE or (state is None and _looked_for(key, now, then)):
                changes.fixed.append(_label(key))
                continue
            changes.not_retested.append(_label(key))
            if then is not last:
                changes.stopped_running.append(f"{_label(key)} (was wrong on {then['date']}, not tested since)")
            else:
                changes.stopped_running.append(
                    f"{_label(key)} (was wrong{'' if state == NOT_RUN else ', not tested this time'})")
        elif was == FINE and state == NOT_RUN:
            changes.stopped_running.append(f"{_label(key)} (was fine)")
        elif was == FINE and state is None and (_tried_by_name(key) or key.startswith("test: ")):
            changes.stopped_running.append(f"{_label(key)} (was fine, no longer checked)")
    return changes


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
        ("Back again", "Wrong now, fine last time, and wrong in an earlier run. A fix came undone.", changes.back_again),
        ("New", "Wrong now and not wrong last time.", changes.new),
        ("Stopped running", "Checked last time and not run this time. These were not passed; they were lost.",
         changes.stopped_running),
        ("Fixed", "Wrong last time, looked at again, and not wrong now.", changes.fixed),
    ]
    for title, meaning, items in sections:
        if items:
            lines += [f"**{title}.** {meaning}", ""] + [f"- {item}" for item in items] + [""]
    if changes.still_wrong:
        lines += ["**Still wrong.**", ""]
        lines += [f"- {what} (first seen {first})" for what, first in changes.still_wrong] + [""]
    lines += [f"{changes.runs_remembered} earlier run(s) are remembered. The memory holds names, states and counts only: "
              "no source, no request, no sign-in.", ""]
    return lines
