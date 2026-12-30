#!/usr/bin/env python3
"""
Build the test report from what run_demo.py recorded.

    python examples/api-demo/report/build_report.py --check            # is everything explained?
    python examples/api-demo/report/build_report.py --html report.html
    python examples/api-demo/report/build_report.py --pdf report.pdf   # needs playwright and Chrome

Numbers and evidence come from results/results.json. Titles, severity and suggested fixes come from
findings.yaml. The build stops if the tool or a test raised something that no finding explains, so
nothing is left out of the report without a reason.
"""

from __future__ import annotations

import argparse
import base64
import datetime
import html
import json
import re
import sys
from http import HTTPStatus
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DEMO = HERE.parent
SEVERITIES = ("High", "Medium", "Low")


def esc(text) -> str:
    return html.escape(str(text), quote=False)


def long_date(day) -> str:
    day = datetime.date.fromisoformat(str(day))
    return f"{day:%B} {day.day}, {day.year}"


def many(count: int, one: str, more: str = "") -> str:
    return f"{count} {one if count == 1 else more or one + 's'}"


def tally(tests: list, outcome: str) -> int:
    return sum(t["outcome"] == outcome for t in tests)


# ── Everything the tool and the tests raised, and what explains it ────────────


def raised(results: dict) -> list:
    """(which check, what it said), one for each problem raised."""
    out = [("Source review", i["title"]) for i in results["items"] if i["source"] == "Source"]
    out += [("Test quality", i["title"]) for i in results["items"]
            if i["source"] == "Tests" and not i["title"].endswith(" fails")]      # failing tests are listed below
    out += [("Access table", f"{c['role']} on {c['route']}") for c in results["permission_cells"] if c["result"] == "broken"]
    out += [("API contract tests", t["test"]) for t in results["contract_tests"] if t["outcome"] in ("failed", "error")]
    out += [("Rule tests", t["test"]) for t in results["rule_tests"] if t["outcome"] in ("failed", "error")]
    return out


def explain(results: dict, written: dict) -> dict:
    """Finding id → the checks that raised it. Stops when something is explained by nothing, or twice."""
    seen_by = {f["id"]: [] for f in written["findings"]}
    problems = []
    for check, text in raised(results):
        owners = [e.get("id") for e in written["findings"] + written["not_faults"] if any(c in text for c in e["covers"])]
        if len(owners) != 1:
            problems.append(f"{check}: {text}\n    explained by: {', '.join(map(str, owners)) or 'nothing'}")
        elif owners[0] in seen_by and check not in seen_by[owners[0]]:
            seen_by[owners[0]].append(check)
    problems += [f"finding {name}: nothing raised it" for name, checks in seen_by.items() if not checks]
    numbers = {n for n, _ in planted()}
    told = [f["planted"] for f in written["findings"] if f.get("planted")] + [m["planted"] for m in written["missed"]]
    if sorted(told) != sorted(numbers):
        problems.append(f"planted faults {sorted(numbers)}, but the findings and `missed` account for {sorted(told)}")
    if problems:
        raise SystemExit("The report was not built:\n  - " + "\n  - ".join(problems))
    return seen_by


def planted() -> list:
    """(number, text) of each planted fault, from the README."""
    rows = re.findall(r"^\| (\d+) \| (.+?) \| ", (DEMO / "README.md").read_text(encoding="utf-8"), re.MULTILINE)
    return [(int(number), text.replace("`", "")) for number, text in rows]


def requirements() -> list:
    """(id, text without the route names) of each requirement."""
    rows = re.findall(r"^- (REQ-\d+) (.+)$", (DEMO / "requirements.md").read_text(encoding="utf-8"), re.MULTILINE)
    return [(name, re.sub(r"\s*\((?:GET|POST|PATCH|DELETE) [^)]*\)", "", text)) for name, text in rows]


# ── Pieces of the page ────────────────────────────────────────────────────────


def table(head: list, rows: list, widths: list, css: str = "") -> str:
    cols = "".join(f'<col style="width:{w}%">' for w in widths)
    top = "".join(f'<th scope="col">{cell}</th>' for cell in head)
    body = "".join("<tr>" + "".join(f'<th scope="row">{c}</th>' if n == 0 else f"<td>{c}</td>" for n, c in enumerate(row))
                   + "</tr>" for row in rows)
    return f'<table class="{css}"><colgroup>{cols}</colgroup><thead><tr>{top}</tr></thead><tbody>{body}</tbody></table>'


def _record(value: dict, show: list) -> str:
    """One JSON object on one line. With `show`, only those fields, and … for the ones left out."""
    kept = {k: value[k] for k in show if k in value} if show else value
    text = json.dumps(kept, ensure_ascii=False)
    return text if len(kept) == len(value) else text[:-1] + ", …}"


def _columns(columns: list, rows: list) -> str:
    """Database rows, lined up under the names of their columns."""
    lines = [[str(value) for value in line] for line in [columns] + rows]
    widths = [max(len(line[n]) for line in lines) for n in range(len(columns))]
    return "\n".join("  ".join(value.ljust(width) for value, width in zip(line, widths)).rstrip() for line in lines)


def evidence(recorded: list, steps: list) -> str:
    """The requests of one finding and the answers that were recorded."""
    rows = []
    for number, entry in enumerate(recorded):
        step = steps[number] if number < len(steps) else {}
        show = step.get("show")
        if "log" in entry:
            rows.append(("Server log", "\n".join(entry["log"])))
        elif "sql" in entry:
            rows.append(("Database", entry["sql"]))
            rows.append(("Rows", _columns(entry["columns"], entry["rows"])))
        else:
            who = step.get("note") or ("not signed in" if entry["as"] == "nobody" else "signed in as " + entry["as"])
            sent = f"{entry['request']}   ({who})"
            if entry["json"] is not None:
                sent += "\n" + json.dumps(entry["json"], ensure_ascii=False)
            rows.append(("Sent", sent))
            reply = entry["reply"]
            if isinstance(reply, list):
                said = "\n".join(_record(item, show) for item in reply)
            elif isinstance(reply, dict):
                said = _record(reply, show)
            else:
                said = "" if reply == HTTPStatus(entry["status"]).phrase else reply
            rows.append(("Answer", f"{entry['status']} {HTTPStatus(entry['status']).phrase}" + ("\n" + said if said else "")))
    return '<div class="evidence">' + "".join(
        f'<div><span>{label}</span><pre>{esc(text)}</pre></div>' for label, text in rows) + "</div>"


def review_of(finding: dict) -> str:
    review = finding.get("review")
    if not review:
        return "Waiting for a decision."
    return f"{review['decision'].capitalize()} by a person on {long_date(review['date'])}. {review.get('reason', '')}".strip()


def finding_block(finding: dict, number_of: dict, checks: list, results: dict) -> str:
    facts = [("Tested", esc(finding["tested"])),
             ("Expected", esc(finding["expected"]) + (f" ({', '.join(finding['requirements'])})" if finding["requirements"] else "")),
             ("Happened", esc(finding["happened"]) + evidence(results["replays"][finding["id"]], finding["steps"])),
             ("Suggested fix", esc(finding["fix"].strip().format_map(number_of)) + f' <span class="soft">Where: {esc(finding["where"])}.</span>'),
             ("Raised by", esc(", ".join(checks)) + "."),
             ("Review", esc(review_of(finding)))]
    rows = [f"<div><dt>{name}</dt><dd>{text}</dd></div>" for name, text in facts]
    return (f'<section class="finding"><div class="keep"><h3><span class="tag {finding["severity"].lower()}">{finding["severity"]}'
            f'</span>Finding {number_of[finding["id"]]}. {esc(finding["title"])}</h3><dl>{"".join(rows[:3])}</dl></div><dl>{"".join(rows[3:])}</dl></section>')


# ── The page ──────────────────────────────────────────────────────────────────


def build(results: dict, written: dict) -> str:
    seen_by = explain(results, written)
    findings = sorted(written["findings"], key=lambda f: SEVERITIES.index(f["severity"]))
    number_of = {f["id"]: n for n, f in enumerate(findings, 1)}
    of_planted = {f["planted"]: number_of[f["id"]] for f in findings if f.get("planted")}
    cells, contract, rules, read = (results["permission_cells"], results["contract_tests"], results["rule_tests"], results["read"])
    source_items = sum(i["source"] == "Source" for i in results["items"])
    roles = len({c["role"] for c in cells})
    by_severity = ", ".join(f"{sum(f['severity'] == s for f in findings)} {s}" for s in SEVERITIES)
    day = long_date(results["run"]["date"])

    decided = [f for f in findings if f.get("review")]
    if len(decided) < len(findings):
        review = (f"Draft. A person has to confirm or dismiss each finding. {len(decided)} of {len(findings)} have a decision so far.")
    else:
        confirmed = sum(f["review"]["decision"] == "confirmed" for f in findings)
        dismissed = len(findings) - confirmed
        days = " and ".join(long_date(date) for date in sorted({str(f["review"]["date"]) for f in findings}))
        review = (f"On {days}, a person confirmed " + (f"{confirmed} and dismissed {dismissed} of the {len(findings)}" if dismissed
                  else f"all {len(findings)}") + " findings.")
    prepared = long_date(max([results["run"]["date"]] + [str(f["review"]["date"]) for f in decided]))

    glance = table(
        ["Check", "What it compares", "Checks", "Passed", "Failed", "Not run"],
        [["Access table", f"Each operation with {roles} kinds of caller: who gets in? The rule tests check that patrons reach only their own bookings", len(cells),
          sum(c["result"] == "holds" for c in cells), sum(c["result"] == "broken" for c in cells), sum(c["result"] == "not run" for c in cells)],
         ["API contract tests", "Each operation, against the API spec: its status, its required fields, refusing a caller who is not signed in, turning down an empty request",
          len(contract), tally(contract, "passed"), tally(contract, "failed"), tally(contract, "skipped")],
         ["Rule tests", f"The {read['requirements']} written requirements, against the running application and what it stored in its database",
          len(rules), tally(rules, "passed"), tally(rules, "failed"), tally(rules, "skipped")]],
        [17, 43, 10, 10, 10, 10], "numbers")

    overview = table(["#", "Severity", "Finding", "Requirement"],
                     [[number_of[f["id"]], f'<span class="tag {f["severity"].lower()}">{f["severity"]}</span>', esc(f["title"]),
                       ", ".join(f["requirements"]) or "API spec"] for f in findings], [6, 14, 62, 18])

    matrix = []
    for name, text in requirements():
        tests = [t for t in rules if name in t["requirements"]]
        hits = [number_of[f["id"]] for f in findings if name in f["requirements"]
                and (f.get("review") or {}).get("decision") != "dismissed"]
        result = (f'<strong class="bad">Not met.</strong> Finding {", ".join(map(str, hits))}' if hits else "No fault found")
        matrix.append([name, esc(text), f"{tally(tests, 'passed')} of {len(tests)}", result])

    faults = [[number, esc(text), f"Found. Finding {of_planted[number]}" if number in of_planted else
               '<strong class="bad">Missed.</strong> ' + esc(next(m["why"].strip() for m in written["missed"] if m["planted"] == number))]
              for number, text in planted()]
    missed = len(written["missed"])
    items = lambda name: "".join(f"<li>{esc(line.format_map(number_of))}</li>" for line in written[name])  # noqa: E731
    blocks = "".join(finding_block(f, number_of, seen_by[f["id"]], results) for f in findings)
    versions = results["run"]

    return f"""<!doctype html>
<html lang="en-US"><head><meta charset="utf-8"><title>Software and API test report (demonstration)</title>
<style>{fonts()}{CSS}</style></head><body>
<header><p class="label">Demonstration</p>
<h1>Software and API test report</h1>
<p class="sub">Room booking API of a made-up town library</p>
<p class="soft">Prepared {prepared} by Grafton Verification with its tool Grafton Audit, still in development.</p></header>

<aside><p><strong>This is a demonstration.</strong> The application, the library and the people in it are made up. No client was involved.
We wrote the application and put {len(planted())} faults in it on purpose, so we knew where they were. The report shows what you get from a software
and API test and what a finding looks like. It does not show how many faults we would find in your system.</p></aside>

<h2>1. What was tested</h2>
<dl class="plain">
<div><dt>System</dt><dd>One API with {read["routes"]} operations and one SQLite database with {read["tables"]} tables, running in a test environment on one computer.</dd></div>
<div><dt>When</dt><dd>{day}.</dd></div>
<div><dt>Compared with</dt><dd>{read["requirements"]} written requirements, the API spec, and a table of who may do what.</dd></div>
<div><dt>Review</dt><dd>{review}</dd></div>
</dl>
<p>This report says how the application behaved in these tests on this date. It is not a certification that the application is safe,
compliant or fit for use. An application can pass every test here and still fail in ways the tests do not cover.</p>

<h2>2. Results at a glance</h2>
<p><strong>{many(len(findings), "finding")}: {by_severity}.</strong> The tests ran against the running application. One fault can fail several tests, and
each fault is listed once.</p>
{glance}
<p>The tool also did a source review: it read the code, the API spec, the database schema and the requirements and compared them with each other. That raised
{many(source_items, "point")}, all explained by the findings below{" or by section 6" if written["not_faults"] else ""}. “Not run” is never counted as passed; section 5 gives the reasons.</p>

<h2>3. Findings</h2>
{overview}
<p class="soft"><strong>High:</strong> private information is exposed, the wrong person can change something, or the system breaks its main promise.
<strong>Medium:</strong> a feature does not work, or the database can hold records that contradict each other.
<strong>Low:</strong> the API and its documentation disagree, with little effect on users.</p>
<p>The requests and answers under each finding were sent to a fresh copy of the application and recorded by a script. “…” marks fields left out to keep them short.</p>
{blocks}

<h2>4. Every requirement and its result</h2>
<p>“No fault found” means the tests we ran passed. It does not prove that the requirement always holds.</p>
{table(["Requirement", "What it says", "Tests passed", "Result"], matrix, [14, 52, 13, 21])}

<h2>5. What was not tested</h2>
<ul>{items("not_tested")}</ul>
<p>The requirements also leave these questions open. We did not guess the answers, so nothing here was tested:</p>
<ul>{items("questions")}</ul>

<h2>6. The planted faults: found and missed</h2>
<p>The list of planted faults was fixed before the first test. The tests found {len(of_planted)} of {len(planted())}.</p>
{table(["#", "Planted fault", "Result"], faults, [6, 56, 38])}

<h2>7. How it was done</h2>
<ul>{items("method")}
<li>Versions: Python {versions["python"]}, FastAPI {versions["fastapi"]}, SQLite {versions["sqlite"]}.</li></ul>
<p>The application, the tests, the raw results and the script that repeats all of it are public, in the folder examples/api-demo at
github.com/graftonverification/ai-testing-agent.</p>
</body></html>
"""


def fonts() -> str:
    out = ""
    for family, weight, name in (("IBM Plex Sans", 400, "ibm-plex-sans-latin-400-normal"), ("IBM Plex Sans", 600, "ibm-plex-sans-latin-600-normal"),
                                 ("IBM Plex Mono", 400, "ibm-plex-mono-latin-400-normal")):
        data = base64.b64encode((HERE / "fonts" / f"{name}.woff2").read_bytes()).decode()
        out += (f'@font-face{{font-family:"{family}";font-weight:{weight};src:url(data:font/woff2;base64,{data}) format("woff2")}}\n')
    return out


CSS = """
@page { size: Letter; margin: 0.8in 0.8in 0.75in;
  @bottom-left { content: "Demonstration. Made-up application, faults planted on purpose."; font: 8pt "IBM Plex Sans", Arial, sans-serif; color: #4b5d56; }
  @bottom-right { content: "Page " counter(page) " of " counter(pages); font: 8pt "IBM Plex Sans", Arial, sans-serif; color: #4b5d56; } }
* { box-sizing: border-box; }
body { margin: 0; font: 10pt/1.5 "IBM Plex Sans", Arial, sans-serif; color: #10231d; }
h1 { font-size: 23pt; line-height: 1.15; letter-spacing: -0.015em; margin: 0 0 4pt; color: #1e4d3f; }
h2 { font-size: 14pt; line-height: 1.25; margin: 22pt 0 6pt; color: #1e4d3f; break-after: avoid; }
h3 { font-size: 11.5pt; line-height: 1.35; margin: 0 0 6pt; break-after: avoid; }
p { margin: 0 0 7pt; orphans: 3; widows: 3; }
ul { margin: 0 0 7pt; padding-left: 14pt; } li { margin-bottom: 3pt; }
.sub { font-size: 13pt; margin-bottom: 6pt; } .soft { color: #4b5d56; }
.label { display: inline-block; font-weight: 600; font-size: 9pt; color: #fff; background: #1e4d3f; border-radius: 3pt; padding: 1.5pt 7pt; margin-bottom: 9pt; }
aside { border: 1pt solid #1e4d3f; border-radius: 4pt; background: #eef4ef; padding: 9pt 11pt 2pt; margin: 12pt 0 0; }
table { width: 100%; border-collapse: collapse; table-layout: fixed; margin: 6pt 0 9pt; font-size: 9pt; line-height: 1.4; }
th, td { text-align: left; vertical-align: top; padding: 4pt 7pt 4pt 0; border-bottom: 0.75pt solid #dbe4de; font-weight: 400; overflow-wrap: break-word; }
thead th { font-weight: 600; color: #4b5d56; border-bottom: 1pt solid #1e4d3f; } tbody th { font-weight: 600; } tr { break-inside: avoid; }
.numbers td:nth-child(n+3), .numbers th:nth-child(n+3) { text-align: right; }
.bad { color: #a3271f; }
.tag { display: inline-block; font-size: 8pt; font-weight: 600; line-height: 1.5; border: 0.75pt solid currentColor; border-radius: 8pt; padding: 0 6pt; }
h3 .tag { margin-right: 6pt; vertical-align: 1pt; }
.tag.high { color: #a3271f; } .tag.medium { color: #7a4a00; } .tag.low { color: #4b5d56; }
.finding { border-top: 1pt solid #1e4d3f; padding-top: 8pt; margin-top: 14pt; }
.keep, .finding > dl, dl > div { break-inside: avoid; }
dl { margin: 0; } dd { margin: 0; }
dl > div { display: grid; grid-template-columns: 1in 1fr; gap: 0 10pt; padding: 3pt 0; }
dt { font-weight: 600; font-size: 9pt; line-height: 1.65; color: #4b5d56; }
.plain { margin-bottom: 7pt; }
.evidence { margin: 5pt 0 2pt; background: #eef4ef; border-radius: 3pt; padding: 5pt 8pt; break-inside: avoid; }
.evidence > div { display: grid; grid-template-columns: 0.68in 1fr; padding: 1.5pt 0; }
.evidence span { font-size: 8pt; font-weight: 600; line-height: 1.6; color: #4b5d56; }
pre { margin: 0; font: 8pt/1.5 "IBM Plex Mono", Menlo, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
"""


def main() -> int:
    parser = argparse.ArgumentParser(description="Build the test report from the recorded results.")
    parser.add_argument("--check", action="store_true", help="only check that everything raised is explained")
    parser.add_argument("--html", metavar="FILE")
    parser.add_argument("--pdf", metavar="FILE")
    args = parser.parse_args()
    results = json.loads((DEMO / "results" / "results.json").read_text(encoding="utf-8"))
    written = yaml.safe_load((HERE / "findings.yaml").read_text(encoding="utf-8"))
    page = build(results, written)
    if args.html:
        Path(args.html).write_text(page, encoding="utf-8")
    if args.pdf:
        from playwright.sync_api import sync_playwright

        with sync_playwright() as p:
            browser = p.chromium.launch(channel="chrome")
            tab = browser.new_page()
            tab.set_content(page, wait_until="load")
            tab.evaluate("document.fonts.ready")
            tab.pdf(path=args.pdf, prefer_css_page_size=True, print_background=True, tagged=True, outline=True)
            browser.close()
    print(f"{len(written['findings'])} findings explain everything that was raised.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
