"""The agent remembers earlier runs, says what changed, and calls nothing fixed that nobody looked at again."""

import datetime
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import agent
import agent_memory
import app_audit
import browser_audit
import full_report
import journeys
import permissions
import test_permissions as roles_app
import traceability
from browser_audit import ApiSeen, Observation, PageSeen
from test_agent import ROLE_SOURCE, ROLE_TABLE


class _App(roles_app._App):
    """The planted hole (any user can purge) can be switched off, like a fix being deployed."""

    fixed = False

    def _answer(self):
        token = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        if _App.fixed and self.path == "/admin/purge" and token == "u-token":
            self.send_response(403)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        super()._answer()

    do_GET = do_POST = do_DELETE = _answer  # noqa: N815


@pytest.fixture
def app(tmp_path, monkeypatch):
    folder = tmp_path / "src"
    folder.mkdir()
    (folder / "app.py").write_text(ROLE_SOURCE)
    _App.fixed = False
    httpd = HTTPServer(("127.0.0.1", 0), _App)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    monkeypatch.setenv("ROLE_USER_TOKEN", "u-token")
    monkeypatch.setenv("ROLE_ADMIN_TOKEN", "a-token")
    yield agent.Config(path=str(folder), policy=permissions.load(ROLE_TABLE), browse=False, allow_writes=True,
                       url=f"http://127.0.0.1:{httpd.server_port}", memory=str(tmp_path / "memory.json"))
    httpd.shutdown()
    httpd.server_close()


def _day(n):
    return datetime.date(2026, 11, 1) + datetime.timedelta(days=n - 1)


HOLE = "user may not POST /admin/purge"


def test_the_first_run_has_nothing_to_compare_with_and_is_remembered(app):
    run = agent.run(app, today=_day(1))
    assert run.changes is None and run.remembered
    step = next(s for s in run.steps if s.name == "Compare with the last run")
    assert step.status == "done" and step.detail == "the first run remembered"
    assert "This is the first run remembered" in agent.render_markdown(run)
    saved = json.loads(open(app.memory).read())
    assert saved["format"] == agent_memory.FORMAT and len(saved["runs"]) == 1
    assert saved["runs"][0]["states"][f"cell: {HOLE}"] == "wrong"
    assert saved["faults"][f"cell: {HOLE}"]["first"] == "2026-11-01"


def test_fixed_then_back_again(app):
    agent.run(app, today=_day(1))                       # the hole is there

    second = agent.run(app, today=_day(2))              # nothing changed
    assert [what for what, _ in second.changes.still_wrong] == [HOLE]
    assert second.changes.still_wrong[0][1] == "2026-11-01", "the date it was first seen"
    assert not second.changes.new and not second.changes.fixed

    _App.fixed = True
    third = agent.run(app, today=_day(3))               # fixed
    assert third.changes.fixed == [HOLE] and third.ok
    assert not third.changes.new and not third.changes.back_again
    assert "| Fixed | 1 |" in agent.render_markdown(third)

    _App.fixed = False
    fourth = agent.run(app, today=_day(4))              # the fix came undone
    assert fourth.changes.back_again == [HOLE] and not fourth.changes.new
    text = agent.render_markdown(fourth)
    assert "**Back again.** Wrong now, and settled in an earlier run. A fix came undone." in text
    assert any("fixed are back" in line for line in fourth.needs_person)
    assert json.loads(agent.to_json(fourth))["since_last_run"]["since"] == "2026-11-03"


def test_a_check_that_stops_running_is_reported_not_passed(app, monkeypatch):
    agent.run(app, today=_day(1))
    monkeypatch.delenv("ROLE_USER_TOKEN")               # the user's token is gone: those cells cannot run
    second = agent.run(app, today=_day(2))
    stopped = second.changes.stopped_running
    assert f"{HOLE} (was wrong, not tested again)" in stopped and any("(was fine)" in item for item in stopped)
    # The hole was not fixed. It was not looked at. It must not show as fixed.
    assert HOLE not in second.changes.fixed
    text = agent.render_markdown(second)
    assert "These were not passed; they were lost." in text
    assert any("did not run this time" in line for line in second.needs_person)


@pytest.mark.parametrize("change_it", [
    lambda cfg: setattr(cfg, "url", "http://127.0.0.1:9"),       # nothing answers
    lambda cfg: setattr(cfg, "url", ""),                         # no address
    lambda cfg: setattr(cfg, "policy", None),                    # no permissions table
])
def test_a_fault_that_was_not_tested_is_not_fixed_and_the_run_is_not_a_pass(app, change_it):
    agent.run(app, today=_day(1))                                # the hole is there
    change_it(app)
    run = agent.run(app, today=_day(2))
    assert run.changes.fixed == [] and f"{HOLE} (was wrong, not tested again)" in run.changes.stopped_running
    assert HOLE in run.changes.not_retested and not run.ok and run.report.exit_code == 3
    assert any("from an earlier run were not tested again" in line for line in run.report.not_done)
    assert json.loads(open(app.memory).read())["runs"][-1]["ok"] is False


def test_a_fault_stays_on_the_list_until_someone_has_looked_again(app):
    def run(day, look=True, fixed=False):
        _App.fixed = fixed
        app.url = url if look else ""
        return agent.run(app, today=_day(day)).changes

    url = app.url
    run(1)
    run(2, look=False)
    third = run(3, look=False)
    assert third.fixed == [] and f"{HOLE} (was wrong on 2026-11-01, not tested since)" in third.stopped_running
    fourth = run(4)                                              # it was there all the time: no fix came undone
    assert fourth.still_wrong == [(HOLE, "2026-11-01")] and not fourth.back_again and not fourth.new
    run(5, look=False, fixed=True)
    assert run(6, fixed=True).fixed == [HOLE], "fixed while nobody looked, and seen now"
    assert HOLE not in " ".join(run(7, look=False).not_retested), "a fault that was seen fixed is settled"


# ── A hole that a request showed ──────────────────────────────────────────────

SCHEMA = "CREATE TABLE notes (id INTEGER PRIMARY KEY);\n"
OPEN = ("@app.delete('/notes/{note_id}')\ndef delete_note(note_id, db=Depends(get_db)):\n"
        "    db.execute('DELETE FROM notes WHERE id = ?', (note_id,))\n")
LOOKS_FIXED = OPEN.replace("db=Depends(get_db)", "db=Depends(get_db), user=Depends(current_user)")
OTHER = "@app.get('/about')\ndef about():\n    return {}\n"


@pytest.fixture
def site(tmp_path):
    """An application whose every answer the test decides: site.answer(method, path, headers) → status."""
    class Handler(BaseHTTPRequestHandler):
        answer = staticmethod(lambda method, path, headers: 200)

        def log_message(self, *args):
            pass

        def _any(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.send_response(type(self).answer(self.command, self.path, self.headers))
            self.send_header("Content-Length", "0")
            self.end_headers()

        do_GET = do_POST = do_DELETE = _any  # noqa: N815

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "schema.sql").write_text(SCHEMA)
    Handler.url = f"http://127.0.0.1:{httpd.server_port}"

    def run(day, source, url=Handler.url, **options):
        (tmp_path / "src" / "app.py").write_text(source)
        options = {"browse": False, "allow_writes": True, **options}
        return agent.run(agent.Config(path=str(tmp_path / "src"), url=url, memory=str(tmp_path / "memory.json"),
                                      **options), today=_day(day))

    Handler.run = staticmethod(run)
    yield Handler
    httpd.shutdown()
    httpd.server_close()


NO_CHECK = "DELETE /notes/{note_id} changes data and shows no access check [app.py]"


def test_a_hole_that_a_request_showed_is_closed_only_when_the_same_request_is_refused(site):
    assert site.run(1, OPEN).report.exit_code == 1
    unasked = site.run(2, LOOKS_FIXED, url="")          # the source shows a check now. Is it deployed?
    assert unasked.changes.fixed == [] and unasked.changes.not_retested == [NO_CHECK]
    assert unasked.report.exit_code == 3

    asked = site.run(3, LOOKS_FIXED)                    # it is not
    assert asked.changes.still_wrong == [(NO_CHECK, "2026-11-01")] and asked.report.exit_code == 1
    wrong = asked.report.of("wrong_now")
    assert len(wrong) == 1 and "The source no longer shows it. Confirmed by a request" in wrong[0].detail

    site.answer = staticmethod(lambda method, path, headers: 500)
    unsure = site.run(4, LOOKS_FIXED)                   # an error says nothing about access
    assert unsure.changes.not_retested == [NO_CHECK] and unsure.report.of("wrong_now") == []

    site.answer = staticmethod(lambda method, path, headers: 401)
    closed = site.run(5, LOOKS_FIXED)
    assert closed.changes.fixed == [NO_CHECK] and closed.ok


def test_a_hole_is_gone_with_its_route_only_if_the_running_system_does_not_have_it_either(site):
    rest = LOOKS_FIXED.replace("/notes", "/drafts").replace("delete_note", "delete_draft")     # so that no layer is empty
    site.run(1, OPEN + rest)
    assert site.run(2, rest, url="").changes.not_retested == [NO_CHECK], "nobody asked the running system"
    assert site.run(2, rest).changes.still_wrong, "the old version still runs, and still lets everyone in"
    site.answer = staticmethod(lambda method, path, headers: 200 if path.startswith("/drafts") else 404)
    assert site.run(3, OPEN + rest).changes.not_retested == [NO_CHECK], "the route is there: perhaps only the row is gone"
    assert site.run(4, rest).changes.fixed == [NO_CHECK]


def test_a_request_that_was_fine_is_not_made_wrong_by_the_source_alone(site):
    requirements = traceability.extract_requirements("- REQ-1 Only a signed-in user may delete a note (DELETE /notes/{note_id}).\n")
    site.answer = staticmethod(lambda method, path, headers: 401)
    assert site.run(1, OPEN, requirements=requirements).ok, "the check is somewhere the audit cannot see"
    unasked = site.run(2, OPEN, url="", requirements=requirements)
    assert unasked.changes.new == [] and unasked.changes.back_again == []
    assert unasked.changes.stopped_running == [
        "DELETE /notes/{note_id} refuses a caller who is not signed in (was fine)"]


# ── What only the source showed ───────────────────────────────────────────────

BAD_SQL = ("@app.post('/notes')\ndef add(db=Depends(get_db), user=Depends(current_user)):\n"
           "    db.execute('INSERT INTO notes (title) VALUES (1)')\n    return {}\n")
GOOD_SQL = BAD_SQL.replace("(title)", "(id)")
COLUMN = "The code uses column `notes.title`, which the table does not have [app.py]"


@pytest.fixture
def source(tmp_path):
    """run(day, files, **inputs): write these files, take the others away, and let the agent read them."""
    folder = tmp_path / "src"
    folder.mkdir()

    def run(day, files, **inputs):
        for old in folder.iterdir():
            old.unlink()
        for name, text in {"schema.sql": SCHEMA, **files}.items():
            (folder / name).write_text(text)
        return agent.run(agent.Config(path=str(folder), memory=str(tmp_path / "memory.json"), **inputs), today=_day(day))

    return run


def test_a_fault_in_the_source_is_fixed_only_if_the_source_was_read(source):
    more = GOOD_SQL.replace("/notes", "/more").replace("add(", "more(")          # so that no layer is empty
    source(1, {"app.py": BAD_SQL, "more.py": more})
    unread = source(2, {"app.py": BAD_SQL + "def broken(:\n", "more.py": more}).changes
    assert unread.fixed == [] and unread.stopped_running == [f"{COLUMN} (was wrong, not tested again)"]
    empty = source(3, {"app.py": "", "more.py": ""}).changes                     # a whole layer is gone
    assert empty.fixed == [] and empty.stopped_running == [f"{COLUMN} (was wrong on 2026-11-01, not tested since)"]
    elsewhere = GOOD_SQL.replace("db.execute('INSERT INTO notes (id) VALUES (1)')", "db.execute(SQL)")
    hidden = source(4, {"app.py": elsewhere, "more.py": more})
    assert hidden.changes.fixed == [], "the statement is kept elsewhere now, and may be the same"
    fixed = source(5, {"app.py": GOOD_SQL, "more.py": more}).changes
    assert fixed.fixed == [COLUMN] and fixed.stopped_running == []
    assert source(6, {"app.py": GOOD_SQL, "more.py": more}).changes.fixed == []
    assert source(7, {"app.py": BAD_SQL, "more.py": more}).changes.back_again == [COLUMN]


def test_the_date_a_fault_was_first_seen_is_kept(source):
    for day in (1, 2, 3):
        run = source(day, {"app.py": BAD_SQL})
    assert run.changes.still_wrong == [(COLUMN, "2026-11-01")]


def test_a_file_that_could_be_read_once_is_missed_in_every_later_run(source):
    """An old file nobody could read is gone, and another took its place: that is not the same gap."""
    broken = "def broken(:\n"
    source(1, {"app.py": BAD_SQL, "util.py": OTHER, "legacy.py": broken})
    for day in (2, 3):
        assert source(day, {"app.py": GOOD_SQL, "util.py": broken}).changes.not_retested == [COLUMN]
    assert source(4, {"app.py": GOOD_SQL, "util.py": OTHER}).changes.fixed == [COLUMN]


def test_a_built_script_that_is_too_large_does_not_keep_a_fault_on_the_list(source):
    large = "//" + "x" * app_audit.MAX_FILE_BYTES
    source(1, {"app.py": BAD_SQL, "main.aaa.js": large})
    run = source(2, {"app.py": GOOD_SQL, "main.bbb.js": large, "chunk.ccc.js": large})
    assert run.changes.fixed == [COLUMN] and run.ok


def test_nothing_is_forgotten_after_fifty_runs(source, tmp_path):
    source(1, {"app.py": BAD_SQL})
    for day in range(2, 55):
        run = source(day, {"app.py": GOOD_SQL, "broken.py": "def broken(:\n"})
    assert run.changes.not_retested == [COLUMN] and run.report.exit_code == 3
    assert len(json.loads((tmp_path / "memory.json").read_text())["runs"]) == 50
    assert source(55, {"app.py": BAD_SQL}).changes.still_wrong == [(COLUMN, "2026-11-01")]


PURGE = "@app.post('/admin/purge')\ndef purge():\n    return {}\n"
STAFF = "@app.get('/staff')\ndef staff():\n    return {}\n"      # to read it without signing in is no fault by itself
STAFF_REQ = "- REQ-2 Only a signed-in user may read the staff list (GET /staff).\n"
ABOUT_REQ = "- REQ-1 The page about us can be read (GET /about).\n"
PURGE_REQ = "- REQ-2 Only a signed-in user may purge (POST /admin/purge).\n"
TABLE = ("roles: [user, admin]\nrules:\n  - {route: GET /about, allow: [anonymous, user, admin]}\n"
         "  - {route: POST /admin/purge, allow: [admin]}\n")


@pytest.mark.parametrize("before, after", [
    ({"requirements": ABOUT_REQ + STAFF_REQ}, {"requirements": ABOUT_REQ}),
    ({"requirements": ABOUT_REQ + PURGE_REQ}, {"requirements": ABOUT_REQ}),            # the requirement was taken out
    ({"requirements": ABOUT_REQ + PURGE_REQ}, {}),                                     # the whole file was
    ({"policy": TABLE}, {"policy": "\n".join(TABLE.splitlines()[:3]) + "\n"}),         # the rule was taken out
    ({"policy": TABLE}, {}),
])
def test_a_fault_is_not_fixed_by_taking_its_question_away(source, before, after):
    def given(texts):
        read = {"requirements": traceability.extract_requirements, "policy": permissions.load}
        return {name: read[name](text) for name, text in texts.items()}

    files = {"app.py": OTHER + PURGE + STAFF}
    assert source(1, files, **given(before)).report.exit_code == 1
    run = source(2, files, **given(after))
    assert run.changes.fixed == [] and len(run.changes.not_retested) == 1 and run.report.exit_code == 3


def test_a_fault_keeps_its_name_when_a_line_moves_or_a_requirement_gets_another_number(source):
    missing = "- REQ-2 A user can ask for a refund (POST /refund).\n"
    first = source(1, {"app.py": OTHER}, requirements=traceability.extract_requirements(missing))
    assert first.report.exit_code == 1
    moved = source(2, {"app.py": OTHER}, requirements=traceability.extract_requirements("\n\n" + missing))
    assert len(moved.changes.still_wrong) == 1 and not moved.changes.new and not moved.changes.fixed
    renamed = traceability.extract_requirements(PURGE_REQ)
    source(3, {"app.py": OTHER + PURGE}, requirements=renamed)
    checked = {"app.py": OTHER + PURGE.replace("purge()", "purge(user=Depends(current_user))")}
    run = source(4, checked, requirements=traceability.extract_requirements(PURGE_REQ.replace("REQ-2", "REQ-7")))
    assert any("POST /admin/purge" in title for title in run.changes.fixed), "the same question, under another number"


# ── What a browser, a test or a journey showed ────────────────────────────────


def _seen(day, memory, pages=(), api=(), links=(), left=(), gone=(), signed_in=False, passed=(), failing=(), journey=(),
          browser=True):
    """One run made up from what each check saw. Returns what changed and the memory after it."""
    observation = Observation("http://x/", [PageSeen(*page) for page in pages], [ApiSeen(*call) for call in api],
                              list(links), list(left), list(gone), signed_in=signed_in)
    run = agent.AgentRun(report=full_report.FullReport("x", _day(day).isoformat()),
                         audit=app_audit.AuditReport(app_audit.AppModel("/nowhere")))
    run.browser = browser_audit.report(observation) if browser else None
    run.tests_passed = list(passed)
    run.report.items = [full_report.Item("wrong_now", "Tests", f"The test {name} fails", "", name) for name in failing]
    run.journeys = [journeys.JourneyResult(journeys.Journey(id_, name, []), outcome) for id_, name, outcome in journey]
    record, wrong = agent_memory.snapshot(run, "/nowhere", _day(day))
    return agent_memory.compare(run, record, wrong, memory)


OK_PAGE = ("http://x/account", 200, [], [], [], [], "http://x/account")
CALL = ("GET", "/api/me/orders", 500, "/account")


@pytest.mark.parametrize("now, fixed", [
    ({"pages": [OK_PAGE]}, True),
    ({"pages": [("http://x/", 200)]}, False),                                            # nobody opened the page
    ({"browser": False}, False),
    ({"pages": [OK_PAGE[:6] + ("http://x/login?next=%2Faccount",)]}, False),             # sent to the sign-in page
    ({"pages": [OK_PAGE], "api": [("GET", "/api/me/orders", 401, "/account")]}, False),  # the page is there, its data is not
    ({"pages": [("http://x/account", 503)]}, False),
    ({"gone": ["/account"]}, True),
])
def test_a_page_has_to_be_opened_again_by_the_same_kind_of_visitor(now, fixed):
    _, memory = _seen(1, agent_memory.Memory(), pages=[OK_PAGE], api=[CALL])
    title = "The page /account calls GET /api/me/orders, and the server fails with 500 [/account]"
    changes, after = _seen(2, memory, **now)
    assert changes.fixed == ([title] if fixed else []) and changes.not_retested == ([] if fixed else [title])
    assert [f["title"] for f in after.faults.values() if f["title"] == title] == ([] if fixed else [title])


def test_the_browser_is_sent_back_to_the_pages_that_failed(site, monkeypatch):
    sent_back = []

    def browse(url, headers=None, again=()):
        sent_back.append(list(again))
        account = PageSeen(url + "/account", 500 if len(sent_back) == 1 else 200)
        return Observation(url, [PageSeen(url + "/", 200)] + ([account] if len(sent_back) == 1 or again else []))

    monkeypatch.setattr(browser_audit, "browse", browse)
    title = "The page /account did not load [/account]"
    assert site.run(1, OTHER, browse=True).report.exit_code == 1
    assert site.run(2, OTHER, browse=True).changes.fixed == [title]
    site.run(3, OTHER, browse=True)
    assert sent_back == [[], ["/account"], []]


def test_a_page_seen_signed_in_is_not_settled_by_a_visitor_who_is_not():
    _, memory = _seen(1, agent_memory.Memory(), pages=[OK_PAGE], api=[CALL], signed_in=True)
    assert _seen(2, memory, pages=[OK_PAGE])[0].fixed == []
    assert len(_seen(2, memory, pages=[OK_PAGE], signed_in=True)[0].fixed) == 1


def test_a_start_page_that_failed_once_is_settled_when_it_loads():
    for signed_in, landed in ((False, "http://x/login"), (True, "http://x/home"), (True, "http://x/")):
        _, memory = _seen(1, agent_memory.Memory(), pages=[("http://x/", 500)], signed_in=signed_in)
        changes, _ = _seen(2, memory, pages=[("http://x/", 200, [], [], [], [], landed)], signed_in=signed_in)
        assert changes.fixed == ["The page / did not load [/]"], landed
    changes, _ = _seen(2, memory, pages=[("http://x/", 200, [], [], [], [], "http://x/login")], signed_in=True)
    assert changes.fixed == [], "signed in before, and sent to the sign-in page now"


def test_a_page_for_one_order_is_the_same_page_for_another_order():
    broken = ("http://x/orders/1042?tab=items", 200, ["boom"])
    _, memory = _seen(1, agent_memory.Memory(), pages=[broken])
    again, _ = _seen(2, memory, pages=[("http://x/orders/2077?tab=notes", 200, ["boom"])])
    assert len(again.still_wrong) == 1 and not again.new
    assert _seen(2, memory, pages=[("http://x/orders/2077", 200)])[0].fixed == [], "without the tab it is another page"
    assert len(_seen(2, memory, pages=[("http://x/orders/2077?tab=items", 200)])[0].fixed) == 1
    assert "1042" not in "".join(memory.faults) and "tab=items" not in json.dumps(memory.faults)


def test_a_broken_link_is_fixed_when_it_was_followed_or_is_gone():
    home = ("http://x/", 200)
    _, memory = _seen(1, agent_memory.Memory(), pages=[home], links=[("/", "/help", 404)])
    assert _seen(2, memory, pages=[home], left=["http://x/help"])[0].fixed == [], "found again, and the page limit was reached"
    assert len(_seen(2, memory, pages=[home, ("http://x/help", 200)])[0].fixed) == 1
    assert len(_seen(2, memory, pages=[home])[0].fixed) == 1


def test_a_failing_test_is_fixed_when_it_passes_and_not_when_it_is_skipped_or_deleted():
    name = "tests/test_api.py::test_total"
    _, memory = _seen(1, agent_memory.Memory(), failing=[name], passed=["tests/test_api.py::test_about"])
    changes, memory = _seen(2, memory, passed=["tests/test_api.py::test_about"])
    assert changes.fixed == [] and len(changes.not_retested) == 1
    assert len(_seen(3, memory, passed=[name])[0].fixed) == 1


def test_two_journeys_with_one_name_are_two_journeys():
    both = [("J-1", "Sign up", "failed"), ("J-2", "Sign up", "failed")]
    _, memory = _seen(1, agent_memory.Memory(), journey=both)
    changes, memory = _seen(2, memory, journey=[("J-1", "Sign up", "failed"), ("J-2", "Sign up", "passed")])
    assert changes.fixed == ["J-2: Sign up"] and changes.still_wrong == [("J-1: Sign up", "2026-11-01")]
    changes, _ = _seen(3, memory, journey=[("J-2", "Sign up", "passed")])
    assert changes.not_retested == ["J-1: Sign up"], "taken out of the file, not fixed"
    # Without ids they are called after their place, which may change. One that fails is not hidden.
    _, memory = _seen(1, agent_memory.Memory(), journey=[("journey 1", "Pay", "failed"), ("journey 2", "Pay", "passed")])
    changes, memory = _seen(2, memory, journey=[("journey 1", "Pay", "passed"), ("journey 2", "Pay", "failed")])
    assert changes.still_wrong == [("Pay", "2026-11-01")]
    changes, _ = _seen(3, memory, journey=[("journey 1", "Pay", "not run"), ("journey 2", "Pay", "passed")])
    assert changes.fixed == [] and changes.not_retested == ["Pay"], "it may be the other one that failed"


def test_a_new_fault_is_new(app):
    _App.fixed = True
    first = agent.run(app, today=_day(1))
    assert first.ok
    _App.fixed = False
    second = agent.run(app, today=_day(2))
    assert second.changes.new == [HOLE] and not second.changes.back_again


# ── The file ──────────────────────────────────────────────────────────────────


def test_the_memory_holds_names_and_states_only(app):
    agent.run(app, today=_day(1))
    text = open(app.memory).read()
    for secret in ("u-token", "a-token", "Depends(", "def purge"):
        assert secret not in text
    data = json.loads(text)
    assert set(data) == {"format", "runs", "faults", "read"} and data["read"] == ["app.py"]
    assert set(data["runs"][0]) == {"date", "commit", "ok", "states"}
    assert set(data["runs"][0]["states"].values()) <= {"wrong", "fine", "not run", "likely", "unclear"}
    assert data["faults"][f"cell: {HOLE}"] == {
        "title": HOLE, "first": "2026-11-01", "last": "2026-11-01", "seen_by": "cell",
        "method": "POST", "path": "/admin/purge", "layers": ["backend routes"]}


def test_a_person_can_take_a_fault_off_the_list(source, tmp_path):
    source(1, {"app.py": BAD_SQL})
    memory = tmp_path / "memory.json"
    text = agent.render_markdown(source(2, {"app.py": "def broken(:\n"}))
    assert "delete its entry under `faults`" in text
    data = json.loads(memory.read_text())
    assert list(data["faults"]) == [f"finding: {COLUMN}"]
    data["faults"] = {}
    memory.write_text(json.dumps(data))
    run = source(3, {"app.py": GOOD_SQL})
    assert run.changes.not_retested == [] and run.changes.fixed == [] and run.ok


@pytest.mark.parametrize("text, reason", [
    ('{"mine": true}', "is not an agent memory file"),
    ('{"format": "ata-agent-memory/1", "runs": []}', "did not write down what each run looked at"),
    ('{"format": "ata-agent-memory/2", "runs": [], "faults": {}, "read": []}', "did not read everything that this one reads"),
    ('{"format": "ata-agent-memory/9", "runs": [], "faults": {}, "read": []}', "is from a newer version of this tool"),
    ('{"format": "ata-agent-memory/3", "runs": [{"date"', "cannot be read"), ("[" * 100_000, "cannot be read"),
    ('{"format": "ata-agent-memory/3", "runs": [{"date": "d"}], "faults": {}, "read": []}', "is damaged"),
    ('{"format": "ata-agent-memory/3", "runs": [], "faults": {"finding: x": {"title": "x"}}, "read": []}', "is damaged"),
    ('{"format": "ata-agent-memory/3", "runs": [], "faults": {"finding: x": {"title": "x", "first": "d", "last": "d", '
     '"seen_by": "source", "unread": []}}, "read": []}', "is damaged"),
    ('{"format": "ata-agent-memory/3", "runs": []}', "is damaged"),
])
def test_a_memory_that_cannot_be_used_is_left_alone_and_the_run_is_not_a_pass(source, tmp_path, text, reason):
    memory = tmp_path / "memory.json"
    memory.write_text(text)
    run = source(1, {"app.py": OTHER})
    step = next(s for s in run.steps if s.name == "Compare with the last run")
    assert step.status == "failed" and reason in step.detail and memory.read_text() == text
    assert run.report.exit_code == 3 and any(line.startswith("Compare with the last run: ") for line in run.report.not_done)
    assert not run.remembered and "Since the last run" not in agent.render_markdown(run)


def test_a_memory_that_cannot_be_written_is_said_and_no_half_file_is_left(source, tmp_path, monkeypatch):
    source(1, {"app.py": BAD_SQL})
    memory = tmp_path / "memory.json"
    before = memory.read_text()

    def full(*args):
        raise OSError("no space left on device")

    monkeypatch.setattr(agent_memory.os, "replace", full)
    run = source(2, {"app.py": GOOD_SQL})
    assert memory.read_text() == before and run.report.exit_code == 3
    assert run.report.not_done == ["Compare with the last run: this run could not be remembered: no space left on device"]
    assert run.changes.fixed == [COLUMN] and "## Since the last run" in agent.render_markdown(run)


def test_without_a_memory_nothing_is_compared(source):
    run = source(1, {"app.py": OTHER})
    assert run.remembered
    alone = agent.run(agent.Config(path=run.audit.model.root))
    assert next(s for s in alone.steps if s.name == "Compare with the last run").status == "not run" and alone.ok


def test_names_that_are_not_utf_8_survive(tmp_path):
    path = tmp_path / "m.json"
    odd = b"caf\xe9.py".decode("utf-8", "surrogateescape")          # what Python makes of such a name on Linux
    agent_memory.save(path, agent_memory.Memory([{"date": "d", "states": {f"finding: x [{odd}]": "wrong"}}], {}, [odd]))
    assert agent_memory.load(path).read == [odd] and re.fullmatch(r"[\x00-\x7f]*", path.read_text())
    assert agent_memory.load(tmp_path / "missing.json") == agent_memory.Memory()
