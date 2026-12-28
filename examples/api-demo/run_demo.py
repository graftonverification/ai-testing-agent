#!/usr/bin/env python3
"""
Run the tool on the demonstration API and write down what happened.

    pip install -r examples/api-demo/requirements.txt
    python examples/api-demo/run_demo.py            # run everything and write results/
    python examples/api-demo/run_demo.py --check    # run everything and compare with results/
    python examples/api-demo/run_demo.py --serve    # only start the application, to try it by hand

Four parts, run side by side, each on its own copy of the application with a fresh database:

    1. `agent`      reads the code, the API spec, the database schema and the requirements, then
                    asks the running system about what it suspects and tries the permissions table
    2. `automate`   writes tests from the API spec, which are then run
    3. rule tests   the tests in tests/, written from the requirements
    4. replay       the requests listed for each finding in report/findings.yaml, sent again

The application listens on this machine only, on a free port, and its database is deleted
afterwards. No AI model is used.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import platform
import re
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]
APP = HERE / "room-booking"
RESULTS = HERE / "results"
FINDINGS = HERE / "report" / "findings.yaml"
sys.path[:0] = [str(REPO), str(APP)]
os.environ["AI_AGENT_TELEMETRY"] = "false"
os.environ["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] = "1"   # no test here needs one, and loading them is slow

import requests  # noqa: E402
import yaml  # noqa: E402

import agent  # noqa: E402
import permissions  # noqa: E402
import seed  # noqa: E402
import sign_in  # noqa: E402
import traceability  # noqa: E402

PASSWORDS = {email: password for _, email, _, password, _ in seed.PEOPLE}
WHO = {"Pat, a patron": "pat@example.com", "Lee, another patron": "lee@example.com", "library staff": "desk@example.com"}
ENVIRONMENT = {
    "DEMO_PATRON_PASSWORD": PASSWORDS["pat@example.com"],
    "DEMO_OTHER_PASSWORD": PASSWORDS["lee@example.com"],
    "DEMO_STAFF_PASSWORD": PASSWORDS["desk@example.com"],
    "PATH_IDS": "room_id=1,booking_id=1",   # booking 1 is Pat's
    "FINDINGS_OTHER_ID": "2",               # booking 2 is Lee's
}


class Running:
    """The application on a free port of this machine, with a new database."""

    def __enter__(self) -> "Running":
        self.folder = tempfile.TemporaryDirectory()
        self.database = os.path.join(self.folder.name, "rooms.db")
        seed.seed(self.database)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.url = f"http://127.0.0.1:{port}"
        self.log = open(os.path.join(self.folder.name, "log.txt"), "w+", encoding="utf-8")
        self.process = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", str(port),
             "--log-level", "warning"],
            cwd=APP, env={**os.environ, "ROOMS_DB": self.database}, stdout=self.log, stderr=self.log)
        os.environ.update(ENVIRONMENT, ROOMS_URL=self.url, ROOMS_DB=self.database)
        for _ in range(100):
            try:
                requests.get(self.url + "/api/rooms", timeout=2)
                return self
            except requests.exceptions.RequestException:
                time.sleep(0.1)
        self.__exit__()
        raise SystemExit("the application did not start")

    def stop(self) -> None:
        self.process.terminate()
        self.process.wait(timeout=10)

    def __exit__(self, *exc) -> None:
        self.stop()
        self.log.close()
        self.folder.cleanup()

    def errors(self) -> list:
        """The errors the application wrote in its own log, last line of each. This stops it first:
        it sends its answer before it writes the error down, so only then is the log complete."""
        self.stop()
        text = Path(self.log.name).read_text(encoding="utf-8")
        return list(dict.fromkeys(re.findall(r"^[\w.]+Error: .*$", text, re.MULTILINE)))


def _pytest(target: Path, extra_env: dict) -> list:
    """Run a folder of tests. One entry per test: what it checked, how it ended, and what it said."""
    with tempfile.TemporaryDirectory() as scratch:
        results = Path(scratch) / "results.xml"
        subprocess.run([sys.executable, "-m", "pytest", str(target), "-q", "-p", "no:cacheprovider",
                        "--junitxml", str(results)], env={**os.environ, **extra_env}, capture_output=True, cwd=REPO)
        out = []
        for case in ET.parse(results).getroot().iter("testcase"):
            outcome, said = "passed", ""
            for kind in ("failure", "error", "skipped"):
                node = case.find(kind)
                if node is not None:
                    outcome = {"failure": "failed"}.get(kind, kind)
                    said = (node.get("message") or "").split("\nassert ")[0].replace("AssertionError: ", "", 1).strip()
            out.append({"test": case.get("name"), "outcome": outcome, "said": said})
        return out


def run_agent() -> tuple:
    given = lambda name: (HERE / name).read_text(encoding="utf-8")  # noqa: E731
    roles, problems = sign_in.load(given("sign-in.yaml"))
    with Running() as app:
        done = agent.run(agent.Config(
            path=str(APP.relative_to(REPO)), url=app.url, allow_writes=True, browse=False, validate=True,
            requirements=traceability.extract_requirements(given("requirements.md")),
            policy=permissions.load(given("permissions.yaml")), sign_in=roles, sign_in_problems=problems,
            tests=[str((HERE / "tests").relative_to(REPO))]))
    model = done.audit.model
    return agent.render_markdown(done), {
        "read": {"files": model.files_read, "routes": len(model.routes), "spec_operations": len(model.spec_operations),
                 "tables": len(model.tables), "requirements": done.audit.requirements.total,
                 "requirements_linked": done.audit.requirements.linked},
        "steps": [{"name": s.name, "status": s.status, "detail": s.detail} for s in done.steps],
        "items": [{"group": i.group, "source": i.source, "title": i.title, "detail": i.detail, "where": i.where}
                  for i in done.report.items],
        "settled_by_a_request": [{"title": c.title, "verdict": c.verdict, "evidence": c.evidence}
                                 for c in done.confirmations],
        "permission_cells": [{"role": c.role, "route": f"{c.method} {c.path}", "table": "allow" if c.allowed else "refuse",
                              "result": c.verdict, "evidence": c.evidence} for c in done.cells],
        "not_examined": done.report.not_examined,
    }


def run_contract_tests() -> list:
    with Running() as app, tempfile.TemporaryDirectory() as folder:
        suite = Path(folder) / "suite"
        subprocess.run([sys.executable, "cli.py", "automate", str(APP), "--sign-in", str(HERE / "sign-in.yaml"),
                        "--url", app.url, "--no-browser", "-o", str(suite)], cwd=REPO, check=True, capture_output=True)
        return _pytest(suite, {"AUTOMATION_BASE_URL": app.url, "AUTOMATION_ALLOW_WRITES": "1"})


def run_rule_tests() -> list:
    requirement = {t.name: t.requirements for t in traceability.scan_tests([str(HERE / "tests")])}
    with Running():
        return [{**entry, "requirements": requirement.get(entry["test"].split("[")[0], [])}
                for entry in _pytest(HERE / "tests", {})]


def replay(steps: list) -> list:
    """Send one finding's requests to a fresh copy and record each answer. `sql` steps only read."""
    out = []
    with Running() as app:
        tokens = {name: requests.post(app.url + "/api/sign-in", timeout=20, json={
            "email": email, "password": PASSWORDS[email]}).json()["access_token"]
            for name, email in WHO.items() if any(step.get("as") == name for step in steps)}
        for step in steps:
            if "sql" in step:
                db = sqlite3.connect(f"file:{app.database}?mode=ro", uri=True)
                rows = db.execute(step["sql"])
                out.append({"sql": step["sql"], "columns": [c[0] for c in rows.description], "rows": rows.fetchall()})
                db.close()
                continue
            who, (method, path) = step["as"], step["request"].split(" ", 1)
            headers = {"Authorization": "Bearer " + tokens[who]} if who in tokens else {}
            reply = requests.request(method, app.url + path, headers=headers, json=step.get("json"), timeout=20)
            try:
                body = reply.json()
            except ValueError:
                body = reply.text
            hide = lambda d: {k: "(left out)" if k in ("password", "access_token") else v  # noqa: E731
                              for k, v in d.items()} if isinstance(d, dict) else d
            out.append({"as": who, "request": step["request"], "json": hide(step.get("json")),
                        "status": reply.status_code, "reply": hide(body)})
        errors = app.errors()
        if errors:
            out.append({"log": errors})
    return json.loads(json.dumps(out))   # tuples become lists, as they are when read back


def run_everything() -> tuple:
    import fastapi

    findings = yaml.safe_load(FINDINGS.read_text(encoding="utf-8"))["findings"] if FINDINGS.is_file() else []
    with ProcessPoolExecutor(max_workers=4) as pool:      # a process each: they are set up through the environment
        parts = [pool.submit(part) for part in (run_agent, run_contract_tests, run_rule_tests)]
        replays = {f["id"]: pool.submit(replay, f["steps"]) for f in findings}
        (report, data), data["contract_tests"], data["rule_tests"] = (part.result() for part in parts)
        data["replays"] = {name: part.result() for name, part in replays.items()}
    data["run"] = {"date": datetime.date.today().isoformat(), "python": platform.python_version(),
                   "fastapi": fastapi.__version__, "sqlite": sqlite3.sqlite_version}
    return report, data


def _comparable(data: dict) -> dict:
    """The parts that must not change from run to run. Messages may: the rule tests make new names each time."""
    return {
        "read": data["read"],
        "items": sorted(f"{i['group']}: {i['title']}" for i in data["items"]),
        "settled by a request": sorted(f"{c['verdict']}: {c['title']}" for c in data["settled_by_a_request"]),
        "permissions": sorted(f"{c['result']}: {c['role']}, {c['route']}" for c in data["permission_cells"]),
        "contract tests": sorted(f"{t['outcome']}: {t['test']}" for t in data["contract_tests"]),
        "rule tests": sorted(f"{t['outcome']}: {t['test']}" for t in data["rule_tests"]),
        "replays": {name: [s.get("status", s.get("rows", s.get("log"))) for s in steps]
                    for name, steps in data["replays"].items()},
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the tool on the demonstration API.")
    parser.add_argument("--check", action="store_true", help="compare with results/ and write nothing")
    parser.add_argument("--serve", action="store_true", help="only start the application")
    args = parser.parse_args()
    os.chdir(REPO)
    if args.serve:
        with Running() as app:
            print(f"The demonstration is running at {app.url}. Press Ctrl+C to stop it.")
            for name, email in WHO.items():
                print(f"  {name}: {email}, password {PASSWORDS[email]}")
            try:
                app.process.wait()
            except KeyboardInterrupt:
                pass
        return 0

    report, data = run_everything()
    count = lambda tests: ", ".join(f"{sum(t['outcome'] == o for t in tests)} {o}" for o in  # noqa: E731
                                    ("passed", "failed", "skipped", "error"))
    print("agent:          " + ", ".join(f"{sum(i['group'] == g for i in data['items'])} {g.replace('_', ' ')}"
                                         for g in ("wrong_now", "likely", "unclear")))
    print("contract tests: " + count(data["contract_tests"]))
    print("rule tests:     " + count(data["rule_tests"]))
    if args.check:
        now = _comparable(data)
        before = _comparable(json.loads((RESULTS / "results.json").read_text(encoding="utf-8")))
        changed = [part for part in now if now[part] != before[part]]
        for part in changed:
            print(f"\n{part} differ from the written record:")
            print(f"  record: {json.dumps(before[part])}\n  now:    {json.dumps(now[part])}")
        print("" if changed else "\nThe run matches the written record.")
        return 1 if changed else 0
    RESULTS.mkdir(exist_ok=True)
    (RESULTS / "results.json").write_text(json.dumps(data, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    (RESULTS / "tool-report.md").write_text(report, encoding="utf-8")
    print(f"Written to {RESULTS.relative_to(REPO)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
