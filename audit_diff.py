"""
audit_diff.py — what changed between two audits.

Stage 8 of docs/ROADMAP.md, first version. An audit of a real application has findings
people already know about. On a pull request the useful question is narrower: did this
change add a problem, or fix one?

    python cli.py audit app/ --save baseline.json          # on the main branch
    python cli.py audit app/ --baseline baseline.json      # on the pull request

A finding is the same finding when its group, its title and its file are the same. The line
number is left out, so code moving up or down a file does not make an old finding look new.
Nor does a new place: a file that was renamed, or the same statement, route or request in
another file.

A finding that is gone is only called fixed when this audit looked for it again. It did not when

- a file could not be read, or a whole layer was not found;
- the requirements, the links or the permissions table were not given, or no longer ask for it;
- the source now hides more than before: an address or an SQL statement moved into a variable,
  or what a request sends is no longer spelled out. The audit then says where it is still written.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

import app_audit

FORMAT = 2       # 1 did not say what the audit could not read
_GROUP_NAMES = {"wrong_now": "Wrong now", "likely": "Likely to go wrong", "unclear": "Unclear"}
_ORDER = {"wrong_now": 0, "likely": 1, "unclear": 2}
_FIELDS = ("group", "title", "detail", "where", "check", "method", "path", "asked_by", "relies_on")
_INPUTS = {"requirements": "No requirements were given (--requirements). The earlier audit had them.",
           "links": "No links file was given (--links). The earlier audit had one.",
           "permissions": "No permissions table was given (--permissions). The earlier audit had one."}
_HIDDEN = {"requests": "{} more frontend request(s) whose address is not written in the source.",
           "statements": "{} more place(s) in the backend where the database statement could not be followed.",
           "routes": "{} more backend route(s) whose address is not written where the route is declared."}


def without_line(where: str) -> str:
    """The file of a finding, without its line: `app.py:52` and `requirements line 9` can both move."""
    return re.sub(r"(:| line )\d+$", "", where or "")


def _key(finding: dict) -> Tuple[str, str, str]:
    return finding["group"], finding["title"], without_line(finding.get("where", ""))


def _fault(finding: dict) -> Optional[Tuple[str, str, str]]:
    """What is wrong with a route, whoever says it: the spec, a requirement or the permissions table."""
    if finding["check"] not in ("refuses_anonymous", "owner_only"):
        return None
    return finding["check"], finding["method"], finding["path"]


def _counted(title: str) -> Tuple[int, str]:
    """"3 route(s) trace to no requirement" → (3, "route(s) trace to no requirement"): one finding about many."""
    found = re.match(r"(\d+) (.+)", title, re.DOTALL)
    return (int(found.group(1)), found.group(2)) if found else (0, title)


def _as_dict(finding) -> dict:
    return {**{name: getattr(finding, name, "") for name in _FIELDS}, "relies_on": list(getattr(finding, "relies_on", []))}


def moved(old: dict, new: dict, root: str) -> bool:
    """Whether two findings that say the same, of two files, are one: the first file is gone (renamed), or
    both are about the same statement, route or request."""
    if (old["group"], old["title"]) != (new["group"], new["title"]):
        return False
    about, file = [[name for name in f["relies_on"] if " " in name] for f in (old, new)], without_line(old["where"])
    return about[0] == about[1] != [] or (file != "" and not os.path.lexists(os.path.join(root, file)))


# ── What an audit looked at ───────────────────────────────────────────────────


@dataclass
class View:
    """What one audit looked at. Without it nobody can tell "repaired" from "not looked for"."""
    skipped: Dict[str, str] = field(default_factory=dict)     # path → why it could not be read
    read: List[str] = field(default_factory=list)             # every file that was read
    layers: Dict[str, int] = field(default_factory=dict)      # layer → how much of it was found
    unreadable: Dict[str, int] = field(default_factory=dict)  # what the source hid, see hidden_places
    inputs: List[str] = field(default_factory=list)           # which of requirements, links, permissions
    asked: List[str] = field(default_factory=list)            # the questions they asked


def view_of(report) -> View:
    model = report.model
    names = [*model.unreadable, *sorted({name for f in report.findings for name in f.relies_on})]
    return View(dict(model.files_skipped), list(model.names_read), model.layers(), hidden_places(model, names),
                list(report.inputs), list(dict.fromkeys(report.asked)))


def view_from(data: dict) -> Optional[View]:
    """A view as it was saved, or None when a part of it is missing or of the wrong kind."""
    kinds = {"skipped": (dict, str), "read": (list, str), "layers": (dict, int), "unreadable": (dict, int),
             "inputs": (list, str), "asked": (list, str)}
    for name, (whole, part) in kinds.items():
        value = data.get(name)
        if not isinstance(value, whole) or not all(
                isinstance(item, part) for item in (value.values() if whole is dict else value)):
            return None
    return View(**{name: data[name] for name in kinds})


def same_gaps(model, before: View) -> Dict[str, str]:
    """Files that cannot be read now and could not be read before either, under another name: new → old.

    A bundle that was built again has a new name, and an old script may have been moved. Neither
    hides more than it did. A file that was read before is never one of them."""
    gone = [f for f in before.skipped if f not in model.files_skipped and f not in model.names_read
            and not os.path.lexists(os.path.join(model.root, f))]
    pairs = {}
    for file, why in model.files_skipped.items():
        if file in before.skipped or file in before.read:
            continue
        old = next((f for f in gone if before.skipped[f] == why
                    and os.path.splitext(f)[1] == os.path.splitext(file)[1]), None)
        if old is not None:
            gone.remove(old)
            pairs[file] = old
    return pairs


def _less_of_it(why: str, before: str) -> bool:
    """For a spec that was read only in part before: is it less now?"""
    parts = [re.search(r"of which (\d+) part", text) for text in (why, before)]
    return bool(parts[1]) and (parts[0] is None or int(parts[0].group(1)) > int(parts[1].group(1)))


def newly_unread(model, before: View) -> Dict[str, str]:
    """The files that could not be read now, without those that could not be read before either."""
    pairs = same_gaps(model, before)
    unread = {f: why for f, why in model.files_skipped.items()
              if f not in pairs and (f not in before.skipped or _less_of_it(why, before.skipped[f]))}
    now = set(model.names_read) | set(model.files_skipped)
    for file in before.read:
        if file not in now and os.path.lexists(os.path.join(model.root, file)):
            unread[file] = "was read as an API spec before, and could not be this time"
    return unread


def lost_layers(model, before: Dict[str, int]) -> List[str]:
    found = model.layers()
    lost = [layer for layer, count in before.items() if count and not found.get(layer)]
    if "backend routes" in lost:                      # then nothing they do is readable either
        lost = [layer for layer in lost if not layer.startswith("routes with ")]
    return [f"No {layer} were found. There were {before[layer]} before, so every check that needs them was skipped."
            for layer in lost]


def question_parts(question: str) -> List[Tuple[str, object]]:
    """A question in a form that can be compared: what is asked, and of which route or column.

    Who asks does not matter, so a requirement may get another id. "refuse user, guest" is two
    questions: a table that also refuses a third role still asks both."""
    _, what, thing = question.split(": ", 2)
    method, _, path = thing.partition(" ")
    about = (method, app_audit.normalize_path(path)) if path else thing.lower()
    what = {"sign-in": "refuse anonymous"}.get(what, what)
    if what.startswith("refuse "):
        return [("refuse " + role, about) for role in what[len("refuse "):].split(", ")]
    return [(what, about)]


def no_longer_asked(report, questions: Sequence[str]) -> List[str]:
    """Those of an earlier audit's questions nobody asks now, though what they are about is still there."""
    asked = {part for question in report.asked for part in question_parts(question)}
    routes = {r.key for r in report.model.routes}
    columns = {f"{t.name}.{c.name}".lower() for t in report.model.tables for c in t.columns}

    def open_still(what: str, about) -> bool:
        there = app_audit._match(about, routes) if isinstance(about, tuple) else about in columns
        return not there if what == "route" else there     # "route" asks for one that was not there

    return [q for q in questions if any(p not in asked and open_still(*p) for p in question_parts(q))]


def hidden_places(model, names: Iterable[str]) -> Dict[str, int]:
    """In how many places the source hides each of these (see app_audit.Finding.relies_on). None: left out."""
    places = {name: model.unreadable[name] if name in model.unreadable else len(model.out_of_sight(name)) for name in names}
    return {name: count for name, count in places.items() if count}


def hides_more(model, before: Dict[str, int], names: Iterable[str]) -> Dict[str, int]:
    """Those of what a finding relies on that the source hides in more places than before → how many more."""
    return {name: count - before.get(name, 0) for name, count in hidden_places(model, names).items()
            if count > before.get(name, 0)}


def _hidden_line(model, name: str, more: int) -> str:
    if name in _HIDDEN:
        return _HIDDEN[name].format(more)
    files = " and ".join(app_audit.named([f"`{file}`" for file in dict.fromkeys(model.out_of_sight(name))], 3))
    kind, _, what = name.partition(" ")
    if kind == "sql":
        return f"A database statement is still written in {files}, and this audit did not see what runs it."
    if kind in ("route", "call"):
        return f"`{what.partition(' ')[2]}` is still written in {files}, and this audit did not see what it is used for."
    part, _, route = what.partition(" ")
    return f"The {part} of {route} is not spelled out in {files}, so it could not be compared."


# ── The baseline file ─────────────────────────────────────────────────────────


def to_json(report) -> str:
    """The findings of an audit, in a form a later audit can be compared with."""
    findings = [{name: value for name, value in _as_dict(f).items() if value} for f in report.findings]
    return json.dumps({"format": FORMAT, "findings": findings, **vars(view_of(report))}, indent=2) + "\n"


class BaselineError(ValueError):
    """The baseline file cannot be used."""


@dataclass
class Baseline:
    findings: List[dict]
    view: View = field(default_factory=View)


def load(text: str) -> Baseline:
    try:
        data = json.loads(text)
    except ValueError as exc:
        raise BaselineError("the baseline is not valid JSON") from exc
    if isinstance(data, dict) and data.get("format") == 1:
        raise BaselineError("the baseline is from an earlier version, which did not write down what it could not "
                            "read. Save it again with `audit --save`")
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("findings"), list):
        raise BaselineError("the baseline was not written by `audit --save`, or by a different version")
    findings = []
    for item in data["findings"]:
        if not (isinstance(item, dict) and isinstance(item.get("group"), str) and isinstance(item.get("title"), str)):
            raise BaselineError("the baseline has a finding with no group or title")
        relies_on = item.get("relies_on", [])
        if not (isinstance(relies_on, list) and all(isinstance(name, str) for name in relies_on)):
            raise BaselineError("the baseline does not say what a finding was seen by")
        findings.append({**{name: str(item.get(name, "")) for name in _FIELDS}, "relies_on": relies_on})
    view = view_from(data)
    if view is None or any(q.count(": ") < 2 for q in view.asked + [f["asked_by"] for f in findings if f["asked_by"]]):
        raise BaselineError("the baseline does not say what it could not read")
    return Baseline(findings, view)


# ── What a change does ────────────────────────────────────────────────────────


@dataclass
class Change:
    new: List[dict] = field(default_factory=list)
    fixed: List[dict] = field(default_factory=list)
    unchanged: Dict[str, int] = field(default_factory=dict)   # group → count
    not_examined: List[str] = field(default_factory=list)     # looked at before, or new, and not looked at now
    gone: List[dict] = field(default_factory=list)            # not found now, and perhaps only because of that
    unknown_before: List[dict] = field(default_factory=list)  # found now, in a part the earlier audit could not read
    never_examined: List[str] = field(default_factory=list)   # not looked at then, and not now
    fewer: List[str] = field(default_factory=list)            # layers of which less was found than before

    @property
    def new_faults(self) -> List[dict]:
        return [f for f in self.new if f["group"] == "wrong_now"]

    @property
    def unknown_faults(self) -> List[dict]:
        return [f for f in self.unknown_before if f["group"] == "wrong_now"]

    @property
    def ok(self) -> bool:
        """A change passes unless it adds something that is wrong now, or part of it could not be compared."""
        return not self.new_faults and not self.not_examined and not self.unknown_faults


def _seen_for_the_first_time(report, before: View):
    """A test for a new finding: could the earlier audit not have seen it, because it could not read something?"""
    model = report.model
    files = {f for f in model.names_read if f not in model.files_skipped
             and any(f == s or f.startswith(s + "/") for s in before.skipped)}
    if not files:
        return lambda finding: False
    layers = model.layers()
    whole_layer = any(count and not before.layers.get(layer) for layer, count in layers.items())
    names = [f"{r.method} {r.path}" for r in model.routes if r.file in files]
    names += [mark for t in model.tables if t.file in files for mark in (f"`{t.name}`", f"`{t.name}.", f"{t.name}.")]
    return lambda finding: (whole_layer or without_line(finding["where"]) in files
                            or any(name in finding["title"] for name in names))


def compare(report, baseline: Baseline) -> Change:
    model, before, change = report.model, baseline.view, Change()
    unchanged, first_seen = Counter(), _seen_for_the_first_time(report, before)
    current, missing = [_as_dict(f) for f in report.findings], list(baseline.findings)
    unmatched = []
    for finding in current:
        same = next((f for f in missing if _key(f) == _key(finding)), None)
        if same is None:
            unmatched.append(finding)
        else:
            missing.remove(same)          # the same finding twice in a file counts twice
            unchanged[finding["group"]] += 1
    for finding in unmatched:
        same = next((f for f in missing if moved(f, finding, model.root)), None)
        if same is not None:
            missing.remove(same)
            unchanged[finding["group"]] += 1
            continue
        count, about = _counted(finding["title"])
        same = next((f for f in missing if count and _counted(f["title"])[0] and _counted(f["title"])[1] == about
                     and f["group"] == finding["group"]), None)
        if same is not None:              # one finding about many, and now there are more or fewer of them
            missing.remove(same)
            if count <= _counted(same["title"])[0]:
                unchanged[finding["group"]] += 1
                continue
        # The same fault in other words: by a requirement before, by the permissions table now. It is
        # not new, unless it was only likely before and is wrong now.
        same = next((f for f in missing if _fault(f) and _fault(f) == _fault(finding)
                     and _ORDER.get(f["group"], 3) <= _ORDER.get(finding["group"], 3)), None)
        if same is not None:
            missing.remove(same)
            unchanged[finding["group"]] += 1
        else:
            (change.unknown_before if first_seen(finding) else change.new).append(finding)

    unread = newly_unread(model, before)
    everywhere = [f"`{file}`: {why}." for file, why in unread.items()] + lost_layers(model, before.layers)
    everywhere += [] if model.names_read else [f"{line}." for line in model.unread()]
    everywhere += [_INPUTS[name] for name in before.inputs if name not in report.inputs and name in _INPUTS]
    # When a whole file of questions is missing, one line says so. Otherwise each question is named.
    dropped = no_longer_asked(report, [q for q in before.asked if (
        "permissions" if q.startswith("permissions table: ") else "requirements") in report.inputs])
    hidden: Dict[str, int] = {}
    still = {_fault(f) for f in current} - {None}
    for finding in missing:
        if _fault(finding) in still:
            continue                      # two findings said it before, and one still does
        more = hides_more(model, before.unreadable, finding["relies_on"])
        hidden.update(more)
        lost = everywhere or more or (finding["asked_by"] and no_longer_asked(report, [finding["asked_by"]]))
        (change.gone if lost else change.fixed).append(finding)
    change.not_examined = everywhere
    change.not_examined += [f"{question}. This was asked before, and not this time." for question in dropped[:10]]
    if len(dropped) > 10:
        change.not_examined.append(f"{len(dropped) - 10} more question(s) that were asked before, and not this time.")
    change.not_examined += list(dict.fromkeys(_hidden_line(model, name, more) for name, more in hidden.items()))
    change.never_examined = [f"`{path}` ({why})" for path, why in model.files_skipped.items() if path not in unread]
    found = model.layers()
    change.fewer = [f"{layer}: {count} before, {found[layer]} now" for layer, count in before.layers.items()
                    if 0 < found.get(layer, 0) < count]
    for findings in (change.new, change.fixed, change.gone, change.unknown_before):
        findings.sort(key=lambda f: _ORDER.get(f["group"], 3))
    change.unchanged = dict(unchanged)
    return change


def render_markdown(change: Change) -> str:
    """A short report for a pull request: the verdict first, then what is new, then what was fixed."""
    if change.new_faults:
        verdict = f"**This change adds {len(change.new_faults)} problem(s) that are wrong now.**"
        if change.not_examined:
            verdict += " Part of the application could not be examined, so there may be more."
        if change.unknown_faults:
            verdict += f" {len(change.unknown_faults)} more are in a part the earlier audit could not read."
    elif change.not_examined:
        verdict = ("**Not fully compared, so this is not a pass.** Part of it was not examined this time, and a "
                   "fault in there would not show.")
    elif change.unknown_faults:
        verdict = (f"**Not fully compared, so this is not a pass.** {len(change.unknown_faults)} thing(s) are wrong now "
                   "in a part the earlier audit could not read. Nobody can say whether this change added them.")
    elif change.new:
        verdict = f"**No new faults.** This change adds {len(change.new)} thing(s) to look at."
    elif change.fixed:
        verdict = f"**No new findings.** This change fixes {len(change.fixed)}."
    else:
        verdict = "**No change in the audit's findings.**"
    lines = ["# Application audit: what this change does", "", verdict, ""]
    if change.not_examined:
        lines += [f"## Not examined this time ({len(change.not_examined)})", ""]
        lines += [f"- {item}" for item in change.not_examined] + [""]
    for title, findings in ((f"New ({len(change.new)})", change.new),
                            (f"Could not be examined before ({len(change.unknown_before)})", change.unknown_before)):
        if findings:
            lines += [f"## {title}", ""]
        for f in findings:
            lines += [f"- **{f['title']}**", f"  {_GROUP_NAMES.get(f['group'], f['group'])}. {f['detail']} `{f['where']}`"]
        lines += [""] if findings else []
    if change.fixed:
        lines += [f"## Fixed ({len(change.fixed)})", ""]
        lines += [f"- {f['title']}" for f in change.fixed]
        lines.append("")
    if change.gone:
        lines += [f"## Not found this time, and perhaps not fixed ({len(change.gone)})", "",
                  "The earlier audit had these. They may be gone only because of what could not be examined.", ""]
        lines += [f"- {f['title']}" for f in change.gone]
        lines.append("")
    total = sum(change.unchanged.values())
    if total:
        parts = [f"{change.unchanged[g]} {_GROUP_NAMES[g].lower()}" for g in _ORDER if change.unchanged.get(g)]
        lines += [f"Already there before this change, and still there: {total} ({', '.join(parts)}).", ""]
    if change.fewer:
        lines += [f"Less was found than before ({'; '.join(change.fewer)}). If this change did not remove them, the "
                  "audit no longer sees them, and what looks fixed may not be.", ""]
    if change.never_examined:
        lines += [f"Not examined before this change either: {', '.join(change.never_examined)}.", ""]
    lines += ["The audit reads source and compares its layers. It does not run the application.", ""]
    return "\n".join(lines).rstrip() + "\n"
