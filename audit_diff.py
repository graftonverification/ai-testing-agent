"""
audit_diff.py — what changed between two audits.

Stage 8 of docs/ROADMAP.md, first version. An audit of a real application has findings
people already know about. On a pull request the useful question is narrower: did this
change add a problem, or fix one?

    python cli.py audit app/ --save baseline.json          # on the main branch
    python cli.py audit app/ --baseline baseline.json      # on the pull request

A finding is the same finding when its group, its title and its file are the same. The line
number is left out, so code moving up or down a file does not make an old finding look new.

A finding that is gone is only called fixed when this audit read everything the earlier one
read. If a file could not be read, or a whole layer was not found, nobody knows.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

FORMAT = 2       # 1 did not say what the audit could not read
_GROUP_NAMES = {"wrong_now": "Wrong now", "likely": "Likely to go wrong", "unclear": "Unclear"}
_ORDER = {"wrong_now": 0, "likely": 1, "unclear": 2}


def _key(finding: dict) -> Tuple[str, str, str]:
    return finding["group"], finding["title"], re.sub(r":\d+$", "", finding.get("where", ""))


def to_json(report) -> str:
    """The findings of an audit, in a form a later audit can be compared with."""
    return json.dumps({
        "format": FORMAT,
        "findings": [{"group": f.group, "title": f.title, "detail": f.detail, "where": f.where}
                     for f in report.findings],
        "skipped": report.model.files_skipped,
        "layers": report.model.layers(),
    }, indent=2) + "\n"


class BaselineError(ValueError):
    """The baseline file cannot be used."""


@dataclass
class Baseline:
    findings: List[dict]
    skipped: Dict[str, str] = field(default_factory=dict)     # path → why that audit could not read it
    layers: Dict[str, int] = field(default_factory=dict)      # layer → how much of it that audit found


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
        findings.append({"group": item["group"], "title": item["title"],
                         "detail": str(item.get("detail", "")), "where": str(item.get("where", ""))})
    skipped, layers = data.get("skipped"), data.get("layers")
    if not isinstance(skipped, dict) or not isinstance(layers, dict) or not all(
            isinstance(count, int) for count in layers.values()):
        raise BaselineError("the baseline does not say what it could not read")
    return Baseline(findings, {path: str(why) for path, why in skipped.items()}, layers)


def not_seen_again(model, skipped: Dict[str, str], layers: Dict[str, int]) -> List[str]:
    """What this audit did not look at although the earlier one did, or that is new and cannot be read."""
    lost = [f"`{path}`: {why}." for path, why in model.files_skipped.items() if path not in skipped]
    found = model.layers()
    lost += [f"No {layer} were found. There were {count} before, so every check that needs them was skipped."
             for layer, count in layers.items() if count and not found.get(layer)]
    return lost


@dataclass
class Change:
    new: List[dict] = field(default_factory=list)
    fixed: List[dict] = field(default_factory=list)
    unchanged: Dict[str, int] = field(default_factory=dict)   # group → count
    not_examined: List[str] = field(default_factory=list)     # looked at before, or new, and not looked at now
    gone: List[dict] = field(default_factory=list)            # not found now, and perhaps only because of that
    never_examined: List[str] = field(default_factory=list)   # not looked at then, and not now
    fewer: List[str] = field(default_factory=list)            # layers of which less was found than before

    @property
    def new_faults(self) -> List[dict]:
        return [f for f in self.new if f["group"] == "wrong_now"]

    @property
    def ok(self) -> bool:
        """A change passes unless it adds something that is wrong now, or hides something from the audit."""
        return not self.new_faults and not self.not_examined


def compare(report, baseline: Baseline) -> Change:
    current = [{"group": f.group, "title": f.title, "detail": f.detail, "where": f.where} for f in report.findings]
    before, change = Counter(_key(f) for f in baseline.findings), Change()
    unchanged: Counter = Counter()
    for finding in current:
        key = _key(finding)
        if before[key] > 0:
            before[key] -= 1          # the same finding twice in a file counts twice
            unchanged[finding["group"]] += 1
        else:
            change.new.append(finding)
    change.not_examined = not_seen_again(report.model, baseline.skipped, baseline.layers)
    change.never_examined = [f"`{path}` ({why})" for path, why in report.model.files_skipped.items()
                             if path in baseline.skipped]
    found = report.model.layers()
    change.fewer = [f"{layer}: {count} before, {found[layer]} now" for layer, count in baseline.layers.items()
                    if 0 < found.get(layer, 0) < count]
    missing, remaining = change.gone if change.not_examined else change.fixed, Counter(before)
    for finding in baseline.findings:
        key = _key(finding)
        if remaining[key] > 0:
            remaining[key] -= 1
            missing.append(finding)
    for findings in (change.new, missing):
        findings.sort(key=lambda f: _ORDER.get(f["group"], 3))
    change.unchanged = dict(unchanged)
    return change


def render_markdown(change: Change) -> str:
    """A short report for a pull request: the verdict first, then what is new, then what was fixed."""
    if change.new_faults:
        verdict = f"**This change adds {len(change.new_faults)} problem(s) that are wrong now.**"
        if change.not_examined:
            verdict += " Part of the application could not be examined, so there may be more."
    elif change.not_examined:
        verdict = ("**Not fully compared, so this is not a pass.** Part of the application could not be examined. "
                   "A fault in there would not show.")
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
    if change.new:
        lines += [f"## New ({len(change.new)})", ""]
        for f in change.new:
            lines += [f"- **{f['title']}**", f"  {_GROUP_NAMES.get(f['group'], f['group'])}. {f['detail']} `{f['where']}`"]
        lines.append("")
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
