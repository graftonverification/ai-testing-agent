"""What changed between two audits (roadmap stage 8)."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import app_audit
import audit_diff

HERE = Path(__file__).resolve().parent
DEMO = HERE / "examples" / "audit-demo"


def _copy(tmp_path):
    app = tmp_path / "app"
    shutil.copytree(DEMO, app)
    return app


def _report(app):
    return app_audit.audit(app_audit.build_model(str(app)))


def test_an_unchanged_application_has_no_changes(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    change = audit_diff.compare(_report(app), baseline)
    assert change.new == [] and change.fixed == [] and change.ok
    assert sum(change.unchanged.values()) == len(baseline.findings) > 10
    text = audit_diff.render_markdown(change)
    assert "**No change in the audit\'s findings.**" in text and "## New" not in text
    assert "Already there before this change, and still there:" in text


def test_a_new_fault_a_fix_and_moved_code_are_told_apart(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    backend = app / "backend" / "app.py"
    source = backend.read_text()
    # Fix one planted fault, add a new one, and push every line down the file.
    source = source.replace("def delete_order(order_id: int, db=Depends(get_db)):",
                            "def delete_order(order_id: int, db=Depends(get_db), user=Depends(current_user)):")
    source = "# a new comment at the top\n# and another\n" + source + (
        "\n\n@app.post(\"/api/orders/{order_id}/cancel\")\n"
        "def cancel_order(order_id: int, db=Depends(get_db), user=Depends(current_user)):\n"
        "    db.execute(\"UPDATE orders SET cancelled = 1 WHERE id = ? AND customer_id = ?\", (order_id, user.id))\n")
    backend.write_text(source)
    change = audit_diff.compare(_report(app), baseline)
    assert [f["title"] for f in change.new if f["group"] == "wrong_now"] == [
        "The code uses column `orders.cancelled`, which the table does not have"]
    assert "The spec says DELETE /api/orders/{order_id} needs authentication, but the code shows no check" in [
        f["title"] for f in change.fixed]
    assert not change.ok
    # Findings that only moved to another line are neither new nor fixed.
    moved = "The code uses column `orders.status`, which the table does not have"
    assert moved not in [f["title"] for f in change.new + change.fixed]
    text = audit_diff.render_markdown(change)
    assert text.splitlines()[2] == "**This change adds 1 problem(s) that are wrong now.**"
    assert text.index("## New") < text.index("## Fixed")


def test_new_things_to_look_at_do_not_fail_the_change(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    (app / "db" / "schema.sql").write_text(
        (app / "db" / "schema.sql").read_text() + "\nCREATE TABLE coupons (code TEXT, order_id INTEGER);\n")
    change = audit_diff.compare(_report(app), baseline)
    assert change.ok and {f["group"] for f in change.new} <= {"likely", "unclear"} and change.new
    assert "**No new faults.**" in audit_diff.render_markdown(change)


def test_the_same_finding_twice_counts_twice():
    class F:
        def __init__(self, where):
            self.group, self.title, self.detail, self.where = "likely", "Same title", "", where

    class R:
        findings = [F("a.py:1"), F("a.py:9")]
        model = app_audit.AppModel("")

    one = [{"group": "likely", "title": "Same title", "detail": "", "where": "a.py:4"}]
    change = audit_diff.compare(R, audit_diff.Baseline(one))
    assert len(change.new) == 1 and change.unchanged == {"likely": 1} and change.fixed == []


def test_a_bad_baseline_is_refused():
    whole = {"format": 2, "findings": [], "skipped": {}, "layers": {}}
    assert audit_diff.load(json.dumps(whole)).findings == []
    for text in ("not json", "{}", json.dumps({**whole, "format": 99}),
                 json.dumps({**whole, "findings": [{"title": "x"}]}), json.dumps({**whole, "skipped": None}),
                 json.dumps({**whole, "layers": {"backend routes": "many"}})):
        with pytest.raises(audit_diff.BaselineError):
            audit_diff.load(text)
    with pytest.raises(audit_diff.BaselineError, match="did not write down what it could not read. Save it again"):
        audit_diff.load(json.dumps({"format": 1, "findings": []}))


def _broken(app):
    (app / "backend" / "app.py").write_text((app / "backend" / "app.py").read_text() + "\ndef broken(:\n")


def _too_large(app):
    (app / "backend" / "app.py").write_text((app / "backend" / "app.py").read_text() + "# " + "x" * 1_000_000)


def _locked(app):
    (app / "backend" / "app.py").chmod(0)


def _locked_folder(app):
    (app / "backend").chmod(0)


def _dead_link(app):
    (app / "backend" / "app.py").unlink()
    (app / "backend" / "app.py").symlink_to(app / "nowhere.py")


def _broken_spec(app):
    (app / "openapi.yaml").write_text((app / "openapi.yaml").read_text() + "\n  : [broken\n")


def _no_backend(app):
    shutil.rmtree(app / "backend")


@pytest.mark.parametrize("change_it, named", [
    (_broken, "`backend/app.py`: could not be parsed as Python."),
    (_too_large, "`backend/app.py`: larger than 1 MB."),
    (_locked, "`backend/app.py`: could not be read."),
    (_locked_folder, "`backend`: a folder that could not be opened."),
    (_dead_link, "`backend/app.py`: could not be read."),
    (_broken_spec, "`openapi.yaml`: an API spec that could not be parsed."),
    (_no_backend, "No backend routes were found. There were 5 before, so every check that needs them was skipped."),
])
def test_what_could_not_be_examined_is_not_called_fixed(tmp_path, change_it, named):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    change_it(app)
    if change_it in (_locked, _locked_folder) and os.access(app / "backend" / "app.py", os.R_OK):
        pytest.skip("this user may read everything")
    try:
        change = audit_diff.compare(_report(app), baseline)
    finally:
        (app / "backend").exists() and (app / "backend").chmod(0o755)
    assert not change.ok and not change.new_faults
    assert change.fixed == [] and len(change.gone) >= 5
    text = audit_diff.render_markdown(change)
    assert text.splitlines()[2].startswith("**Not fully compared, so this is not a pass.**")
    assert f"- {named}" in text.replace("\\", "/") and "## Fixed" not in text
    assert f"## Not found this time, and perhaps not fixed ({len(change.gone)})" in text


def test_a_new_file_that_cannot_be_read_is_not_a_pass_either(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    (app / "backend" / "payments.py").write_text("def pay(:\n")
    change = audit_diff.compare(_report(app), baseline)
    assert not change.ok and change.new == [] and len(change.not_examined) == 1
    assert "payments.py" in change.not_examined[0]

    # A fault that is wrong now stays the first thing the report says.
    (app / "frontend" / "src" / "api.js").write_text(
        (app / "frontend" / "src" / "api.js").read_text() + "export const x = () => fetch('/api/nowhere');\n")
    both = audit_diff.compare(_report(app), baseline)
    assert audit_diff.render_markdown(both).splitlines()[2] == (
        "**This change adds 1 problem(s) that are wrong now.** Part of the application could not be examined, "
        "so there may be more.")


def test_what_was_never_read_is_named_but_does_not_fail_every_change(tmp_path):
    app = _copy(tmp_path)
    (app / "frontend" / "src" / "bundle.js").write_text("//" + "x" * 1_000_000)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    change = audit_diff.compare(_report(app), baseline)
    assert change.ok and change.not_examined == []
    assert "Not examined before this change either: `frontend/src/bundle.js` (larger than 1 MB)." in (
        audit_diff.render_markdown(change).replace("\\", "/"))


def test_large_files_that_are_not_part_of_the_application_are_not_missed(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    large = "#" + "x" * 1_000_000
    (app / "package-lock.json").write_text('{"name": "' + large + '"}')
    (app / "backend" / "migrations").mkdir()
    (app / "backend" / "migrations" / "0001.py").write_text(large)
    (app / "tests" / "test_large.py").write_text(large)
    (app / "frontend" / "src" / "api.test.js").write_text(large)
    (app / "frontend" / "node_modules").mkdir()
    (app / "frontend" / "node_modules" / "lib.js").write_text(large)
    assert audit_diff.compare(_report(app), baseline).ok
    (app / "large.json").write_text('{\n"openapi": "3.0.0",\n"x": "' + large + '"}')
    assert audit_diff.compare(_report(app), baseline).not_examined == ["`large.json`: larger than 1 MB."]


def test_an_application_below_a_folder_called_tests_is_read(tmp_path):
    app = tmp_path / "tests" / "app"
    shutil.copytree(DEMO, app)
    assert _report(app).model.layers()["backend routes"] == 5


def test_a_layer_of_which_less_was_found_is_pointed_out(tmp_path):
    app = _copy(tmp_path)
    baseline = audit_diff.load(audit_diff.to_json(_report(app)))
    assert "Less was found than before" not in audit_diff.render_markdown(audit_diff.compare(_report(app), baseline))
    (app / "db" / "schema.sql").write_text((app / "db" / "schema.sql").read_text().split(";", 1)[0] + ";\n")
    text = audit_diff.render_markdown(audit_diff.compare(_report(app), baseline))
    assert "Less was found than before (database tables: 4 before, 1 now)." in text


def test_command_line(tmp_path):
    app = _copy(tmp_path)
    base = tmp_path / "baseline.json"

    def run(*args):
        return subprocess.run([sys.executable, "cli.py", "audit", str(app)] + list(args),
                              capture_output=True, text=True, cwd=str(HERE))

    saved = run("--save", str(base))
    assert saved.returncode == 1 and json.loads(base.read_text())["format"] == 2, "the full audit still reports its faults"
    same = run("--baseline", str(base))
    assert same.returncode == 0 and "No change in the audit" in same.stdout, "known faults do not fail a change"
    (app / "frontend" / "src" / "api.js").write_text(
        (app / "frontend" / "src" / "api.js").read_text() + "export const x = () => fetch('/api/nowhere');\n")
    worse = run("--baseline", str(base), "--save", str(base))
    assert worse.returncode == 1 and "The frontend calls GET /api/nowhere" in worse.stdout
    again = run("--baseline", str(base))
    assert again.returncode == 0, "the baseline was updated after the comparison"
    assert run("--baseline", str(tmp_path / "missing.json")).returncode == 2

    # An audit that could not read a file is not a pass, and it does not become the measure for the next one.
    _broken(app)
    good = base.read_text()
    for _ in range(2):
        unread = run("--baseline", str(base), "--save", str(base))
        assert unread.returncode == 3 and "Not fully compared" in unread.stdout and "Not saved:" in unread.stderr
        assert base.read_text() == good
    run("--save", str(base))                       # saying so on purpose is possible
    assert run("--baseline", str(base)).returncode == 0
