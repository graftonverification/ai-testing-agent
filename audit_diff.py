"""
audit_diff.py — what changed between two audits.

Stage 8 of docs/ROADMAP.md, first version. An audit of a real application has findings
people already know about. On a pull request the useful question is narrower: did this
change add a problem, or fix one?

    python cli.py audit app/ --save baseline.json          # on the main branch
    python cli.py audit app/ --baseline baseline.json      # on the pull request

A finding is the same finding when its group, its title and its file are the same, and it is about
the same route, request, statement or table. The line number is left out, so code moving up or
down a file does not make an old finding look new. Nor does a new place: a file that was renamed,
or code that went to another file.

A finding that is gone is only called fixed when this audit looked for it again. It did not when

- a file could not be read, or a whole layer was not found;
- the requirements, the links or the permissions table were not given, or no longer ask for it;
- the source only hides it now. That is so when this audit sees less of what the finding was about
  than before, and there is a trace of it: its address or its statement still stands somewhere, the
  same code now asks for something that is written elsewhere, or another request to the same address
  does not show what it sends. The audit then says where.
"""

from __future__ import annotations

import json
import os
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

import app_audit
import data_access
from app_audit import safe

FORMAT = 3
# An audit by this version sees other things than one by an earlier version did. Compared with that one, a repair of the
# audit would look like a change of the application.
EARLIER = {1: "did not write down what it could not read", 2: "did not read everything that this one reads"}
_GROUP_NAMES = {"wrong_now": "Wrong now", "likely": "Likely to go wrong", "unclear": "Unclear"}
_ORDER = {"wrong_now": 0, "likely": 1, "unclear": 2}
_FIELDS = ("group", "title", "detail", "where", "check", "method", "path", "asked_by", "relies_on")
_INPUTS = {"requirements": "No requirements were given (--requirements). The earlier audit had them.",
           "links": "No links file was given (--links). The earlier audit had one.",
           "permissions": "No permissions table was given (--permissions). The earlier audit had one."}
# What the source does not show, of the whole application (see app_audit.AppModel.unreadable).
WHOLE = {"requests": "{} more frontend request(s) whose address, server or method is not written in the source.",
         "statements": "{} more place(s) in the backend where the database statement could not be followed.",
         "routes": "{} more backend route(s) whose address is not written where the route is declared."}


def without_line(where: str) -> str:
    """The file of a finding, without its line: `app.py:52` and `requirements line 9` can both move."""
    return re.sub(r"(:| line )\d+$", "", where or "")


def _plain(text: str) -> str:
    """A text without the names of the parameters in its paths: GET /orders/{id} → GET /orders/{}."""
    return re.sub(r"\$?\{[^{}]*\}|<[^<>\s]*>|(?<=/):\w+", "{}", text)


def _key(finding: dict) -> Tuple[str, str, str]:
    return finding["group"], _plain(finding["title"]), without_line(finding.get("where", ""))


def _fault(finding: dict) -> Optional[Tuple[str, str, str]]:
    """What is wrong with a route, whoever says it: the spec, a requirement or the permissions table."""
    if finding["check"] not in ("refuses_anonymous", "owner_only"):
        return None
    return finding["check"], finding["method"], finding["path"]


def _said_otherwise(old: dict, new: dict) -> bool:
    """The same fault in other words. In the same words it is the same finding, or one of another part of the application."""
    return _fault(old) is not None and _fault(old) == _fault(new) and _key(old)[1] != _key(new)[1]


def _counted(title: str) -> Tuple[int, str]:
    """"3 route(s) trace to no requirement" → (3, "route(s) trace to no requirement"): one finding about many."""
    found = re.match(r"(\d+) (.+)", title, re.DOTALL)
    return (int(found.group(1)), found.group(2)) if found else (0, title)


def _as_dict(finding) -> dict:
    return {**{name: getattr(finding, name, "") for name in _FIELDS}, "relies_on": list(getattr(finding, "relies_on", []))}


# ── What a finding was seen by ────────────────────────────────────────────────

# name → [where it is seen, where it may be unseen], as file → number of places. Of an address there is a third: where
# only its last words stand.
Sights = Dict[str, List[Dict[str, int]]]
_ANY = "any method: "      # in front of a file: the requests to this address, whatever their method
_SPELLED_OUT = re.compile(r"(frontend|backend|spec) (body|query|response)(?:\((.*?)\))? (\S+) (.*)", re.DOTALL)


def sights(model, names: Iterable[str]) -> Sights:
    """Where this audit sees the things that findings are about (Finding.relies_on), and where they may be unseen.

        route GET /api/orders     the routes that answer it / where this address is written for no known purpose / its words
        call GET /api/orders      the requests that ask this, and _ANY those to this address / the same / the same
        sql 4a0c...               where a route runs this statement / where it is written, and no route was seen to run it
        rows GET /orders orders   where this route uses the table / where a statement about the table is written that no
                                  route was seen to run, or the route when its code still names the table and nothing
                                  that it asks of the database can be read any more
        handler GET /orders       nothing / the statements of this route that could not be followed
        frontend body(price) POST /orders, backend query GET /items, spec response GET /items
                                  where it is spelled out, or the fields in brackets are / where it is not
        requests, statements, routes      nothing / see app_audit.AppModel.unreadable
        table orders, operation GET /api/orders      where the database, or the API spec, has it / nothing
    """
    def bare(path: str) -> str:
        return app_audit._PREFIX.sub("", app_audit.normalize_path(path))

    names = {*names, *WHOLE}
    routes, operations, calls, run, about = {}, {}, {}, {}, {}
    for item in model.routes:
        routes.setdefault((item.method, bare(item.path)), []).append(item)
        for access in item.data.accesses if item.data else []:
            run.setdefault(access.statement, []).append(access.file)
    for item in model.spec_operations:
        operations.setdefault((item.method, bare(item.path)), []).append(item)
    for item in model.calls:
        if item.path:
            calls.setdefault(bare(item.path), []).append(item)
    tables = {name.rpartition(" ")[2].lower() for name in names if name.startswith("rows ")}
    for text, files in model.loose_statements.values():
        if tables & set(re.findall(r"\w+", text.lower())):
            for table in {access.table.lower() for access in data_access.parse_sql(text)}:
                about.setdefault(table, []).extend(files)

    def look(name: str) -> Tuple[Iterable[str], ...]:
        kind, _, what = name.partition(" ")
        method, _, path = what.partition(" ")
        if name in WHOLE:
            return [], model.unreadable.get(name, [])
        if kind == "sql":
            return run.get(name, []), model.loose_statements.get(name, ("", []))[1]
        if kind == "table":
            return [t.file for t in model.tables if t.name == what], []
        if kind == "operation":
            return [o.file for o in operations.get((method, bare(path)), [])], []
        if kind in ("route", "call"):
            here = calls.get(bare(path), [])
            seen = ([r.file for r in routes.get((method, bare(path)), [])] if kind == "route" else
                    [c.file for c in here if c.method == method] + [_ANY + c.file for c in here])
            return (seen, *app_audit.written_for(model, method, path))
        if kind in ("rows", "handler"):
            path, _, table = path.rpartition(" ") if kind == "rows" else (path, "", "")
            done = [r for r in routes.get((method, bare(path)), []) if r.data]
            if kind == "handler":
                return [], [file for file, _ in {place for r in done for place in r.data.unreadable}]
            return ([file for file, _ in {(a.file, a.line) for r in done for a in r.data.accesses if a.table == table}],
                    about.get(table.lower(), []) + [r.file for r in done if not r.data.accesses and r.data.speaks_of(table)])
        spelled = _SPELLED_OUT.fullmatch(name)
        if spelled is None:
            return [], []
        side, part, fields, method, path = spelled.groups()
        items = ([c for c in calls.get(bare(path), []) if c.method == method] if side == "frontend" else
                 (routes if side == "backend" else operations).get((method, bare(path)), []))
        clear = [i.shape is not None and (part not in i.shape.hidden or (
            fields is not None and set(fields.split(",")) <= set(getattr(i.shape, part) or ()))) for i in items]
        return [i.file for i, ok in zip(items, clear) if ok], [i.file for i, ok in zip(items, clear) if not ok]

    return {name: [dict(Counter(files)) for files in look(name)] for name in sorted(names)}


def perhaps_hidden(finding: dict, then: Sights, now: Sights) -> List[str]:
    """Why a finding that is gone may only be hidden. Nothing, when it was repaired or taken out."""
    def new_places(name: str) -> List[str]:
        """Where it may be unseen now and was not before. A place that only moved is not a new one."""
        before, after = then[name][1], now[name][1]
        return sorted(Counter(after) - Counter(before)) if sum(after.values()) > sum(before.values()) else []

    def fewer(name: str) -> List[str]:
        return sorted({file.replace(_ANY, "", 1) for file in Counter(then[name][0]) - Counter(now[name][0])})

    def in_all(kind: str) -> str:
        return WHOLE[kind].format(max(1, sum(now[kind][1].values()) - sum(then[kind][1].values())))

    def files(names: List[str]) -> str:
        return " and ".join(app_audit.named([f"`{name}`" for name in names], 3))

    lines: List[str] = []
    less_used = any(fewer(name) for name in finding["relies_on"] if name.startswith("rows "))
    for name in finding["relies_on"]:
        kind, _, what = name.partition(" ")
        new, gone_from = new_places(name), fewer(name)
        if kind == "handler":
            if new and (less_used or without_line(finding["where"]) in new):
                lines.append(in_all("statements"))
        elif not gone_from:
            continue
        elif kind in ("route", "call"):
            every = "routes" if kind == "route" else "requests"
            if new:
                lines.append(f"An address that can be `{what.partition(' ')[2]}` stands in {files(new)}, and this audit "
                             "did not see what it is used for.")
            elif new_places(every) and (now[name][1] or now[name][2] or set(gone_from) & set(new_places(every))):
                lines.append(in_all(every))
        elif new and kind == "sql":
            lines.append(f"A database statement is still written in {files(new)}, and this audit did not see what runs it.")
        elif new and kind == "rows" and not lines:
            lines.append(f"`{what.rpartition(' ')[2]}` is still named in {files(new)}, and this audit did not see what the "
                         "database is asked there.")
        elif kind in ("frontend", "backend", "spec"):
            # The request itself is gone. Another one to the same address, which nobody can read, may do its work now.
            new = new or (sorted(now[name][1]) if kind == "frontend" else [])
            part, _, route = re.sub(r"\(.*?\) ", " ", what, count=1).partition(" ")
            if new:
                lines.append(f"The {part} of {route} is not spelled out in {files(new)}, so it could not be compared.")
    return list(dict.fromkeys(lines))


# ── Whether two findings are one ──────────────────────────────────────────────


def _things(finding: dict) -> Set[str]:
    return {_plain(name) for name in finding["relies_on"] if not name.startswith("handler ")}


def _alike(old: dict, new: dict) -> bool:
    """Whether two findings are about the same route, request, statement or table, or do not say what they are about."""
    things = _things(old), _things(new)
    return bool(things[0] & things[1]) or not any(things)


def _moved(old: dict, new: dict, now: Sights, root: str) -> bool:
    """Whether two findings that say the same, of two files, are one."""
    weaker = _ORDER.get(new["group"], 3) - _ORDER.get(old["group"], 3)     # 1: likely now, for its server is in a setting now
    if _key(old)[1] != _key(new)[1] or weaker < 0 or not _alike(old, new):
        return False
    file, shared = without_line(old["where"]), _things(old) & _things(new)
    if weaker and file == without_line(new["where"]):
        return True
    if not shared:
        return file != "" and not os.path.lexists(os.path.join(root, file))
    if all(name.startswith("call ") for name in shared):
        return True                       # said once for the application, whichever file it was seen in first
    # What it is about must have left the first file. In two parts of one application, the same route can
    # be repaired in one and broken in the other.
    for kind in ("sql ", "call ", "rows ", "route ", "operation ", "table "):
        names = [name for name in shared if name.startswith(kind)]
        if names:
            return not any(file in now[name][0] for name in names)
    return False


def _fields(finding: dict) -> Tuple[str, Set[str]]:
    """What a finding says without the fields it names, and those fields: "does not send `price`, `title`"."""
    found = next((m for m in map(_SPELLED_OUT.fullmatch, finding["relies_on"]) if m and m.group(3)), None)
    return re.sub(r"`[^`]+`(?:, `[^`]+`)*", "", _plain(finding["title"])), set(found.group(3).split(",")) if found else set()


def _some_of_it(old: dict, new: dict) -> bool:
    """Whether a finding is what is left of another one: of two fields that were missing, one still is."""
    said, fields = zip(_fields(old), _fields(new))
    return (old["group"] == new["group"] and said[0] == said[1] and bool(fields[1]) and fields[1] <= fields[0]
            and without_line(old["where"]) == without_line(new["where"]))


def names_of(findings: Iterable[dict]) -> Set[str]:
    """Everything these findings are about, as sights is asked for it."""
    return {name for f in findings for said in f["relies_on"] for name in (said, _plain(said))}


def same_fault(old: dict, new: dict, now: Sights, root: str) -> bool:
    """Whether a finding is one that was there before, now in another file or about fewer fields."""
    return _moved(old, new, now, root) or _some_of_it(old, new)


# ── What an audit looked at ───────────────────────────────────────────────────


@dataclass
class View:
    """What one audit looked at. Without it nobody can tell "repaired" from "not looked for"."""
    skipped: Dict[str, str] = field(default_factory=dict)     # path → why it could not be read
    read: List[str] = field(default_factory=list)             # every file that was read
    layers: Dict[str, int] = field(default_factory=dict)      # layer → how much of it was found
    sights: Sights = field(default_factory=dict)              # what the findings were about, see sights
    inputs: List[str] = field(default_factory=list)           # which of requirements, links, permissions
    asked: List[str] = field(default_factory=list)            # the questions they asked


def view_of(report) -> View:
    model = report.model
    return View(dict(model.files_skipped), list(model.names_read), model.layers(),
                sights(model, {name for f in report.findings for name in f.relies_on}),
                list(report.inputs), list(dict.fromkeys(report.asked)))


def are_sights(data) -> bool:
    return isinstance(data, dict) and all(
        isinstance(places, list) and len(places) == (3 if name.startswith(("route ", "call ")) else 2) and all(
            isinstance(files, dict) and all(type(count) is int for count in files.values()) for files in places)
        for name, places in data.items())


def view_from(data: dict) -> Optional[View]:
    """A view as it was saved, or None when a part of it is missing or of the wrong kind."""
    kinds = {"skipped": (dict, str), "read": (list, str), "layers": (dict, int), "sights": (dict, list),
             "inputs": (list, str), "asked": (list, str)}
    for name, (whole, part) in kinds.items():
        value = data.get(name)
        if not isinstance(value, whole) or not all(
                isinstance(item, part) for item in (value.values() if whole is dict else value)):
            return None
    return View(**{name: data[name] for name in kinds}) if are_sights(data["sights"]) else None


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
    except (ValueError, RecursionError) as exc:
        raise BaselineError("the baseline is not valid JSON") from exc
    made_by = data.get("format") if isinstance(data, dict) else None
    if isinstance(made_by, int) and made_by in EARLIER:
        raise BaselineError(f"the baseline is from an earlier version, which {EARLIER[made_by]}. Save it again with `audit --save`")
    if not isinstance(data, dict) or data.get("format") != FORMAT or not isinstance(data.get("findings"), list):
        raise BaselineError("the baseline was not written by `audit --save`, or by a different version")
    findings = []
    for item in data["findings"]:
        if not (isinstance(item, dict) and isinstance(item.get("group"), str) and isinstance(item.get("title"), str)):
            raise BaselineError("the baseline has a finding with no group or title")
        findings.append({**{name: str(item.get(name, "")) for name in _FIELDS}, "relies_on": item.get("relies_on", [])})
    view = view_from(data)
    if view is None or any(q.count(": ") < 2 for q in view.asked + [f["asked_by"] for f in findings if f["asked_by"]]):
        raise BaselineError("the baseline does not say what it could not read")
    known = {*view.sights, *WHOLE}
    if not known <= view.sights.keys() or not all(
            isinstance(f["relies_on"], list) and all(isinstance(n, str) and n in known for n in f["relies_on"]) for f in findings):
        raise BaselineError("the baseline does not say what a finding was seen by")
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
    now = sights(model, names_of(current + missing))
    unmatched, by_key = current, {}
    for f in missing:
        by_key.setdefault(_key(f), []).append(f)
    for alike in (lambda old, new: old["relies_on"] == new["relies_on"], _alike):      # first those that are the very same
        left, unmatched = unmatched, []
        for finding in left:
            known = by_key.get(_key(finding), [])
            same = next((i for i, f in enumerate(known) if alike(f, finding)), None)
            if same is None:
                unmatched.append(finding)
            else:
                del known[same]           # the same finding twice in a file counts twice
                unchanged[finding["group"]] += 1
    missing = [f for known in by_key.values() for f in known]
    many = " ".join(f["detail"] for f in missing if f["title"].endswith(app_audit.MANY_UNCALLED))
    for finding in unmatched:
        _, unused, route = finding["title"].partition(f"{app_audit.UNCALLED} ")
        if unused and re.search(rf"{re.escape(route)}(,|\.| and \d+ more)", many):
            unchanged[finding["group"]] += 1                                   # one finding named it before, among many
            continue
        same = next((f for f in missing if same_fault(f, finding, now, model.root)), None)
        if same is not None:
            missing.remove(same)
            unchanged[finding["group"]] += 1
            continue
        missing = [f for f in missing if not _some_of_it(finding, f)]      # it says the same now, and more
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
        same = next((f for f in missing if _said_otherwise(f, finding)
                     and _ORDER.get(f["group"], 3) <= _ORDER.get(finding["group"], 3)), None)
        if same is not None:
            missing.remove(same)
            unchanged[finding["group"]] += 1
        else:
            (change.unknown_before if first_seen(finding) else change.new).append(finding)

    unread = newly_unread(model, before)
    everywhere = [f"`{file}`: {why}." for file, why in unread.items()] + lost_layers(model, before.layers)
    everywhere += [] if model.names_read else [f"{line}." for line in model.unread()]
    everywhere += model.not_compared() if before.layers.get("backend routes") else []
    everywhere += [_INPUTS[name] for name in before.inputs if name not in report.inputs and name in _INPUTS]
    # When a whole file of questions is missing, one line says so. Otherwise each question is named.
    dropped = no_longer_asked(report, [q for q in before.asked if (
        "permissions" if q.startswith("permissions table: ") else "requirements") in report.inputs])
    hidden: List[str] = []
    uncalled = {_plain(f"{app_audit.UNCALLED} {r.method} {r.path}") for r in app_audit.uncalled_routes(model) if model.calls}
    for finding in missing:
        if any(_said_otherwise(finding, f) for f in current):
            continue                      # two findings said it before, and one still does
        if _plain(finding["title"]) in uncalled or uncalled and finding["title"].endswith(app_audit.MANY_UNCALLED):
            continue                      # said of each route before and of many at once now, or the other way round
        traces = perhaps_hidden(finding, before.sights, now)
        hidden += traces
        lost = everywhere or traces or (finding["asked_by"] and no_longer_asked(report, [finding["asked_by"]]))
        (change.gone if lost else change.fixed).append(finding)
    change.not_examined = everywhere
    change.not_examined += [f"{question}. This was asked before, and not this time." for question in dropped[:10]]
    if len(dropped) > 10:
        change.not_examined.append(f"{len(dropped) - 10} more question(s) that were asked before, and not this time.")
    change.not_examined += list(dict.fromkeys(hidden))
    change.never_examined = [f"`{path}` ({why})" for path, why in model.files_skipped.items() if path not in unread]
    change.never_examined += ["how the layers fit together (no backend route was found)"] if model.not_compared() and not everywhere else []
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
        lines += [f"- {safe(item)}" for item in change.not_examined] + [""]
    for title, findings in ((f"New ({len(change.new)})", change.new),
                            (f"Could not be examined before ({len(change.unknown_before)})", change.unknown_before)):
        if findings:
            lines += [f"## {title}", ""]
        for f in findings:
            where = f"`{f['where']}`"
            lines += [f"- **{safe(f['title'])}**", f"  {_GROUP_NAMES.get(f['group'], f['group'])}. {safe(f['detail'])} {safe(where)}"]
        lines += [""] if findings else []
    if change.fixed:
        lines += [f"## Fixed ({len(change.fixed)})", ""]
        lines += [f"- {safe(f['title'])}" for f in change.fixed]
        lines.append("")
    if change.gone:
        lines += [f"## Not found this time, and perhaps not fixed ({len(change.gone)})", "",
                  "The earlier audit had these. They may be gone only because of what could not be examined.", ""]
        lines += [f"- {safe(f['title'])}" for f in change.gone]
        lines.append("")
    total = sum(change.unchanged.values())
    if total:
        parts = [f"{change.unchanged[g]} {_GROUP_NAMES[g].lower()}" for g in _ORDER if change.unchanged.get(g)]
        lines += [f"Already there before this change, and still there: {total} ({', '.join(parts)}).", ""]
    if change.fewer:
        lines += [f"Less was found than before ({'; '.join(change.fewer)}). If this change did not remove them, the "
                  "audit no longer sees them, and what looks fixed may not be.", ""]
    if change.never_examined:
        lines += [safe(f"Not examined before this change either: {', '.join(change.never_examined)}."), ""]
    lines += ["The audit reads source and compares its layers. It does not run the application.", ""]
    return "\n".join(lines).rstrip() + "\n"
