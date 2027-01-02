"""What changed between two audits (roadmap stage 8)."""

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

import app_audit
import audit_diff
import permissions
import traceability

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
    def report(*places):
        return app_audit.AuditReport(app_audit.AppModel(""), [
            app_audit.Finding("likely", "Same title", "", place) for place in places])

    one = audit_diff.load(audit_diff.to_json(report("a.py:4")))
    change = audit_diff.compare(report("a.py:1", "a.py:9"), one)
    assert len(change.new) == 1 and change.unchanged == {"likely": 1} and change.fixed == []


def test_a_bad_baseline_is_refused():
    whole = json.loads(audit_diff.to_json(app_audit.AuditReport(app_audit.AppModel(""))))
    assert audit_diff.load(json.dumps(whole)).findings == []
    for text in ("not json", "{}", json.dumps({**whole, "format": 99}), json.dumps({**whole, "format": []}),
                 json.dumps({**whole, "findings": [{"title": "x"}]}), json.dumps({**whole, "skipped": None}),
                 json.dumps({**whole, "layers": {"backend routes": "many"}}), json.dumps({**whole, "asked": ["what"]}),
                 json.dumps({k: v for k, v in whole.items() if k != "read"}), "[" * 100_000):
        with pytest.raises(audit_diff.BaselineError):
            audit_diff.load(text)
    for earlier, reason in ((1, "did not write down what it could not read"), (2, "did not read everything that this one reads")):
        with pytest.raises(audit_diff.BaselineError, match=f"{reason}. Save it again"):
            audit_diff.load(json.dumps({**whole, "format": earlier}))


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


def _link_to_outside(app):
    (app / "backend" / "app.py").rename(app.parent / "outside.py")
    (app / "backend" / "app.py").symlink_to(app.parent / "outside.py")


def _pipe(app):
    (app / "backend" / "app.py").unlink()
    os.mkfifo(app / "backend" / "app.py")      # reading it would wait for somebody who writes


@pytest.mark.parametrize("change_it, named", [
    (_broken, "`backend/app.py`: could not be parsed as Python."),
    (_too_large, "`backend/app.py`: larger than 1 MB."),
    (_locked, "`backend/app.py`: could not be read."),
    (_locked_folder, "`backend`: a folder that could not be opened."),
    (_dead_link, "`backend/app.py`: could not be read."),
    (_link_to_outside, "`backend/app.py`: a link to a place outside this folder."),
    (_pipe, "`backend/app.py`: not a regular file."),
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


def test_an_application_that_never_had_a_route_is_not_told_so_at_every_change(tmp_path):
    (tmp_path / "web.js").write_text("fetch('/orders');\n")
    before = audit_diff.load(audit_diff.to_json(_report(tmp_path)))
    (tmp_path / "web.js").write_text("fetch('/orders');\nconsole.log('more');\n")
    change = audit_diff.compare(_report(tmp_path), before)
    assert change.ok and "how the layers fit together (no backend route was found)" in audit_diff.render_markdown(change)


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


def test_a_folder_without_anything_to_read_is_never_a_pass(tmp_path):
    (tmp_path / "main.go").write_text("package main\n")
    baseline = audit_diff.load(audit_diff.to_json(_report(tmp_path)))
    change = audit_diff.compare(_report(tmp_path), baseline)
    assert not change.ok and change.not_examined == [f"`{tmp_path.name}`: {app_audit.NOTHING_TO_READ}."]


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


def _after(app, change_it, **inputs):
    """What the audit says about a change, with the same requirements and permissions unless they are changed."""
    given = {name: inputs[name] for name in ("requirements", "policy", "links") if name in inputs}
    baseline = audit_diff.load(audit_diff.to_json(app_audit.audit(app_audit.build_model(str(app)), **given)))
    change_it(app)
    given.update({name[4:]: value for name, value in inputs.items() if name.startswith("now_")})
    return audit_diff.compare(app_audit.audit(app_audit.build_model(str(app)), **given), baseline)


def _titles(findings):
    return [f["title"] for f in findings]


REQUIREMENTS = """\
- REQ-1: Only a signed-in customer can cancel an order with DELETE /api/orders/{order_id}.
- REQ-2: The email address of a customer must be unique (customers.email).
- REQ-3: A customer can print an order with GET /api/orders/{order_id}/print.
"""
RULES = """\
roles: [anonymous, customer, admin]
rules:
  - route: DELETE /api/orders/{order_id}
    allow: [customer, admin]
"""


_requirements, _rules = traceability.extract_requirements, permissions.load


def _nothing(app):
    """The application stays as it is. Only what the audit is given changes."""


def test_a_fault_nobody_asks_about_any_more_is_not_called_fixed(tmp_path):
    asked, rules, app = _requirements(REQUIREMENTS), _rules(RULES), _copy(tmp_path)
    same = _after(app, _nothing, requirements=asked, policy=rules, now_requirements=asked[1:])
    # The permissions table still asks for sign-in on this route, so that fault is still reported.
    assert same.ok and same.fixed == [] and same.gone == []

    loose = _after(app, _nothing, requirements=asked, policy=rules, now_requirements=asked[1:], now_policy=_rules(
        RULES.replace("[customer, admin]", "[anonymous, customer, admin]")))
    assert not loose.ok and loose.fixed == [] and loose.not_examined == [
        "REQ-1: sign-in: DELETE /api/orders/{order_id}. This was asked before, and not this time.",
        "permissions table: refuse anonymous: DELETE /api/orders/{order_id}. This was asked before, and not this time."]

    # A route that was promised and is still missing, and a column that still has no unique constraint.
    fewer = _after(app, _nothing, requirements=asked, now_requirements=asked[:1])
    assert not fewer.ok and fewer.fixed == [] and [q.split(". ")[0] for q in fewer.not_examined] == [
        "REQ-2: unique: customers.email", "REQ-3: route: GET /api/orders/{order_id}/print"]
    assert len(fewer.gone) == len(_titles(fewer.gone)) >= 1

    # Without the files nothing is asked: one line for each file.
    without = _after(app, _nothing, requirements=asked, policy=rules, now_requirements=None, now_policy=None)
    assert not without.ok and without.fixed == [] and without.not_examined == [
        "No requirements were given (--requirements). The earlier audit had them.",
        "No permissions table was given (--permissions). The earlier audit had one."]
    assert "No links file was given (--links). The earlier audit had one." in _after(
        app, _nothing, links=[], now_links=None).not_examined


def test_a_question_about_something_that_was_removed_need_not_be_asked_again(tmp_path):
    asked = _requirements(REQUIREMENTS)

    def remove_the_route(app):
        backend = app / "backend" / "app.py"
        before, rest = backend.read_text().split('@app.delete("/api/orders/{order_id}")', 1)
        backend.write_text(before + "@app." + rest.split("@app.", 1)[1])

    change = _after(_copy(tmp_path), remove_the_route, requirements=asked, now_requirements=asked[1:])
    assert change.not_examined == [] and any("DELETE /api/orders/{order_id}" in t for t in _titles(change.fixed))


def test_a_requirement_that_moved_or_was_renamed_is_the_same_question(tmp_path):
    asked, app = _requirements(REQUIREMENTS), _copy(tmp_path)
    moved = _requirements("# Orders\n\nA new line.\n\n" + REQUIREMENTS)
    change = _after(app, _nothing, requirements=asked, now_requirements=moved)
    assert change.ok and change.new == [] and change.fixed == []
    renamed = _requirements(REQUIREMENTS.replace("REQ-1", "REQ-9"))
    change = _after(app, _nothing, requirements=asked, now_requirements=renamed)
    assert change.not_examined == [] and change.gone == [] and change.fixed == [], "still asked, and still wrong"


def _move_the_addresses(app):
    api = app / "frontend" / "src" / "api.js"
    api.write_text(re.sub(r"fetch\((`[^`]*`|'[^']*'|\"[^\"]*\")", "fetch(address", api.read_text())
                   + "\nexport const ping = () => fetch('/api/orders');\n")


def _move_the_statements(app):
    backend = app / "backend" / "app.py"
    backend.write_text(re.sub(r'execute\(\s*"[^"]*"', "execute(STATEMENTS.pop()", backend.read_text()))


@pytest.mark.parametrize("hide, relied_on, said", [
    (_move_the_addresses, "call ", "more frontend request(s) whose address, server or method is not written in the source."),
    (_move_the_statements, "rows ",
     "more place(s) in the backend where the database statement could not be followed."),
])
def test_what_the_source_no_longer_shows_is_not_called_fixed(tmp_path, hide, relied_on, said):
    change = _after(_copy(tmp_path), hide)
    assert not change.ok and any(line.endswith(said) for line in change.not_examined)
    assert len([f for f in change.gone if any(name.startswith(relied_on) for name in f["relies_on"])]) >= 2
    assert not any(name.startswith(relied_on) for f in change.fixed for name in f["relies_on"])


def test_one_more_unreadable_address_does_not_stop_a_change_that_fixes_nothing(tmp_path):
    def one_more(app):
        api = app / "frontend" / "src" / "api.js"
        api.write_text(api.read_text() + "export const any = (address) => fetch(address);\n")

    change = _after(_copy(tmp_path), one_more)
    assert change.ok and change.not_examined == []


def test_a_fault_in_a_part_the_earlier_audit_could_not_read_is_not_called_new(tmp_path):
    app = _copy(tmp_path)
    source = (app / "backend" / "app.py").read_text()
    _broken(app)
    change = _after(app, lambda app: (app / "backend" / "app.py").write_text(source))
    assert not change.ok and change.new == [] and len(change.unknown_faults) >= 5
    text = audit_diff.render_markdown(change)
    assert text.splitlines()[2] == (
        f"**Not fully compared, so this is not a pass.** {len(change.unknown_faults)} thing(s) are wrong now in a part "
        "the earlier audit could not read. Nobody can say whether this change added them.")
    assert f"## Could not be examined before ({len(change.unknown_before)})" in text and "## New" not in text

    # A fault in a file that was read before is new, whatever else was repaired.
    _broken(app)

    def repair_and_break(app):
        (app / "backend" / "app.py").write_text(source)
        with (app / "frontend" / "src" / "api.js").open("a") as api:
            api.write("export const x = () => fetch('/api/nowhere');\n")

    (app / "backend" / "other.py").write_text(source.replace("/api/orders", "/api/other"))
    mixed = _after(app, repair_and_break)
    assert _titles(mixed.new_faults) == ["The frontend calls GET /api/nowhere, which no backend route defines"]
    assert mixed.unknown_faults and "more are in a part the earlier audit could not read." in (
        audit_diff.render_markdown(mixed).splitlines()[2])


def test_the_same_gap_under_another_name_is_not_a_new_gap(tmp_path):
    app, large = _copy(tmp_path), "//" + "x" * 1_000_000
    bundles = app / "frontend" / "src"
    (bundles / "main.3f2a.js").write_text(large)

    def build_again(app):
        (bundles / "main.3f2a.js").rename(bundles / "main.77c0.js")

    change = _after(app, build_again)
    assert change.ok and change.never_examined == ["`frontend/src/main.77c0.js` (larger than 1 MB)"]

    def one_more(app):
        (bundles / "second.js").write_text(large)

    assert _after(app, one_more).not_examined == ["`frontend/src/second.js`: larger than 1 MB."]

    def take_the_name_of_a_file_that_was_read(app):
        (bundles / "main.77c0.js").unlink()
        (bundles / "api.js").write_text((bundles / "api.js").read_text() + large)

    assert _after(app, take_the_name_of_a_file_that_was_read).not_examined[0] == "`frontend/src/api.js`: larger than 1 MB."


@pytest.mark.parametrize("name", ["app.py", "api.js", "schema.sql", "openapi.yaml"])
def test_a_byte_order_mark_hides_nothing(tmp_path, name):
    def save_with_a_mark(app, encoding):
        path = next(app.rglob(name))
        path.write_text(path.read_text(), encoding=encoding)

    for encoding in ("utf-8-sig", "utf-16"):
        change = _after(_copy(tmp_path / encoding), lambda app: save_with_a_mark(app, encoding))
        if name == "app.py" and encoding == "utf-16":                 # Python cannot run such a file either
            assert "`backend/app.py`: not text this audit can read." in change.not_examined and change.fixed == []
        else:
            assert change.ok and change.new == [] and change.fixed == [], (name, encoding)


def _on_one_line(app, spec):
    (app / "openapi.json").write_text(json.dumps(spec))


def _large(app, spec):
    (app / "openapi.json").write_text(json.dumps({**spec, "x": "x" * 1_000_000}, sort_keys=True))


def _in_parts(app, spec):
    (app / "parts").mkdir()
    for i, (path, item) in enumerate(list(spec["paths"].items())):
        (app / "parts" / f"{i}.yaml").write_text(yaml.safe_dump(item))
        spec["paths"][path] = {"$ref": f"./parts/{i}.yaml"}
    (app / "openapi.yaml").write_text(yaml.safe_dump(spec))


def _with_a_part_missing(app, spec):
    _in_parts(app, spec)
    (app / "parts" / "0.yaml").unlink()


@pytest.mark.parametrize("write, said", [
    (_on_one_line, None), (_in_parts, None), (_large, "`openapi.json`: larger than 1 MB."),
    (_with_a_part_missing, "`openapi.yaml`: an API spec of which 1 part(s) could not be read."),
])
def test_a_spec_is_read_or_named_however_it_is_written(tmp_path, write, said):
    app = _copy(tmp_path)
    (app / "second.yaml").write_text("openapi: 3.0.0\npaths:\n  /api/orders:\n    get: {responses: {}}\n")

    def rewrite(app):
        spec = yaml.safe_load((app / "openapi.yaml").read_text())
        (app / "openapi.yaml").unlink()
        write(app, spec)

    change = _after(app, rewrite)
    spec_findings = [f for f in change.fixed if "spec" in f["title"].lower()]
    if said is None:
        assert change.not_examined == [] and all(f["where"] == "openapi.yaml" for f in spec_findings), "only the file differs"
    else:
        assert said in change.not_examined and change.fixed == []


@pytest.mark.parametrize("name, text", [
    ("chart/values.yaml", "swagger: {{ .Values.swagger }}\npaths: [\n"),
    ("deploy.yaml", "kind: Service\nmetadata: {labels: {swagger: 'yes'}}\n---\nkind: Deployment\n"),
    ("mkdocs.yml", "plugins:\n  - openapi: !!python/name:x\n"),
    ("tests/fixtures/broken.yaml", "openapi: 3.0.0\npaths: [\n"),
    ("backend/.#app.py", "def (:\n"),
])
def test_a_file_that_is_no_part_of_the_application_does_not_stop_a_change(tmp_path, name, text):
    def add(app):
        (app / name).parent.mkdir(parents=True, exist_ok=True)
        (app / name).write_text(text)

    change = _after(_copy(tmp_path), add)
    assert change.ok and change.not_examined == []


def test_a_spec_with_a_mistake_in_it_does_not_stop_the_audit(tmp_path):
    app = _copy(tmp_path)
    spec = yaml.safe_load((app / "openapi.yaml").read_text())
    for wrong in (None, 7, "text", [], [None], {"a": None}):
        for path in list(spec["paths"]):
            broken = json.loads(json.dumps(spec))
            broken["paths"][path] = {"get": wrong, "post": {"parameters": wrong, "requestBody": wrong, "responses": wrong}}
            (app / "openapi.yaml").write_text(yaml.safe_dump(broken))
            assert _report(app).model.spec_operations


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
    assert saved.returncode == 1 and json.loads(base.read_text())["format"] == audit_diff.FORMAT, "the full audit still reports its faults"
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
    # A report that cannot be written must not end like an audit that found a fault (1).
    for option in ("--save", "--output"):
        lost = run(option, str(tmp_path / "no such folder" / "file"))
        assert lost.returncode == 2 and "Cannot write" in lost.stdout and "Traceback" not in lost.stderr
