"""The agent remembers earlier runs, and says what changed."""

import datetime
import json
import threading
from http.server import HTTPServer

import pytest

import agent
import agent_memory
import permissions
import test_permissions as roles_app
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
    return datetime.date(2026, 11, n)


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
    assert "**Back again.** Wrong now, fine last time, and wrong in an earlier run. A fix came undone." in text
    assert any("fixed are back" in line for line in fourth.needs_person)
    assert "since_last_run" in agent.to_json(fourth) and json.loads(agent.to_json(fourth))["since_last_run"]["since"] == "2026-11-03"


def test_a_check_that_stops_running_is_reported_not_passed(app, monkeypatch):
    agent.run(app, today=_day(1))
    monkeypatch.delenv("ROLE_USER_TOKEN")               # the user's token is gone: those cells cannot run
    second = agent.run(app, today=_day(2))
    stopped = second.changes.stopped_running
    assert f"{HOLE} (was wrong)" in stopped and any("(was fine)" in item for item in stopped)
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
    assert run.changes.fixed == [] and f"{HOLE} (was wrong, not tested this time)" in run.changes.stopped_running
    assert HOLE in run.changes.not_retested and not run.ok and run.report.exit_code == 3
    assert any("from an earlier run were not tested again" in line for line in run.report.not_done)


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


SCHEMA = "CREATE TABLE notes (id INTEGER PRIMARY KEY);\n"
BAD_SQL = ("@app.post('/notes')\ndef add(db=Depends(get_db), user=Depends(current_user)):\n"
           "    db.execute('INSERT INTO notes (title) VALUES (1)')\n    return {}\n")
GOOD_SQL = BAD_SQL.replace("(title)", "(id)")


def test_a_fault_in_the_source_is_fixed_only_if_the_source_was_read(tmp_path):
    source = tmp_path / "src"
    source.mkdir()
    (source / "schema.sql").write_text(SCHEMA)
    (source / "other.py").write_text("@app.get('/about')\ndef about():\n    return {}\n")
    cfg = agent.Config(path=str(source), memory=str(tmp_path / "memory.json"))

    def run(day, text):
        (source / "app.py").write_text(text)
        return agent.run(cfg, today=_day(day)).changes

    run(1, BAD_SQL)
    fault = "The code uses column `notes.title`, which the table does not have [app.py]"
    unread = run(2, BAD_SQL + "def broken(:\n")
    assert unread.fixed == [] and unread.stopped_running == [f"{fault} (was wrong, not tested this time)"]
    (source / "other.py").unlink()
    empty = run(3, "")                                            # a whole layer is gone
    assert empty.fixed == [] and empty.stopped_running == [f"{fault} (was wrong on 2026-11-01, not tested since)"]
    fixed = run(4, GOOD_SQL)
    assert fixed.fixed == [fault] and fixed.stopped_running == []
    assert run(5, GOOD_SQL).fixed == []
    assert run(6, BAD_SQL).back_again == [fault]


def test_what_each_kind_of_finding_needs_before_it_counts_as_fixed():
    def record(states, found_by=None, checks=("Source audit", "Browser check", "Journeys")):
        return {"date": "2026-11-01", "commit": "", "ok": True, "states": states, "found_by": found_by or {},
                "checks_run": list(checks), "skipped": [], "layers": {}}

    page, journey = "finding: The page / did not load [/]", "journey: Sign up"
    then = record({page: "wrong", journey: "wrong"}, {page: "Browser"})
    seen = agent_memory.compare(record({journey: "fine"}), [then])
    assert seen.fixed == ["The page / did not load [/]", "Sign up"]
    blind = agent_memory.compare(record({}, checks=("Source audit",)), [then])
    assert blind.fixed == [] and len(blind.stopped_running) == 2
    dropped = agent_memory.compare(record({}), [then])
    assert dropped.fixed == ["The page / did not load [/]"], "a journey that was taken out of the file was not fixed"
    assert dropped.stopped_running == ["Sign up (was wrong, not tested this time)"]


def test_a_new_fault_is_new(app):
    _App.fixed = True
    first = agent.run(app, today=_day(1))
    assert first.ok
    _App.fixed = False
    second = agent.run(app, today=_day(2))
    assert second.changes.new == [HOLE] and not second.changes.back_again


def test_the_memory_holds_names_and_states_only(app, monkeypatch):
    monkeypatch.setenv("ROLE_USER_TOKEN", "u-token")
    agent.run(app, today=_day(1))
    text = open(app.memory).read()
    for secret in ("u-token", "a-token", "Depends(", "def purge"):
        assert secret not in text
    record = json.loads(text)["runs"][0]
    assert set(record) == {"date", "commit", "ok", "states", "found_by", "checks_run", "skipped", "layers"}
    assert set(record["states"].values()) <= {"wrong", "fine", "not run", "likely", "unclear"}
    assert set(record["layers"].values()) <= set(range(20)) and record["skipped"] == []


def test_a_file_that_is_not_a_memory_is_refused_and_left_alone(app, tmp_path):
    other = tmp_path / "notes.json"
    other.write_text('{"mine": true}')
    app.memory = str(other)
    run = agent.run(app, today=_day(1))
    step = next(s for s in run.steps if s.name == "Compare with the last run")
    assert step.status == "failed" and "is not an agent memory file" in step.detail
    assert other.read_text() == '{"mine": true}', "someone else's file is never written over"
    earlier = '{"format": "ata-agent-memory/1", "runs": []}'
    other.write_text(earlier)
    step = next(s for s in agent.run(app, today=_day(1)).steps if s.name == "Compare with the last run")
    assert step.status == "failed" and "did not write down what each run looked at" in step.detail
    assert other.read_text() == earlier
    other.write_text('{"mine": true}')
    assert not run.remembered and "Since the last run" not in agent.render_markdown(run)

    app.memory = ""
    run = agent.run(app, today=_day(1))
    assert next(s for s in run.steps if s.name == "Compare with the last run").status == "not run"


def test_only_the_last_fifty_runs_are_kept(tmp_path):
    path = tmp_path / "m.json"
    runs = [{"date": f"d{i}", "commit": "", "ok": True, "states": {}} for i in range(60)]
    agent_memory.save(path, runs)
    kept = agent_memory.load(path)
    assert len(kept) == 50 and kept[0]["date"] == "d10" and kept[-1]["date"] == "d59"
    assert agent_memory.load(tmp_path / "missing.json") == []
