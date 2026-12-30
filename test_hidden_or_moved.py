"""A fault is fixed only when it is gone: not when it was moved, or when the source no longer shows it.

Each case is a small application before and after a change, given to the audit's comparison and
to the agent's memory."""

import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

import agent
import app_audit
import audit_diff
import permissions

FASTAPI = "from fastapi import Depends, FastAPI\n\napp = FastAPI()\n\n"
FLASK = "from flask import Flask, session\n\napp = Flask(__name__)\n\n"
SCHEMA = "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, total INTEGER);\n"
ORDERS = "@app.get('/api/orders')\ndef orders(user=Depends(current_user)):\n    return []\n\n"
UNKNOWN = "The frontend calls GET /api/ordrs, which no backend route defines"
COLUMN = "The code uses column `orders.customer`, which the table does not have"
SQL = "SELECT id FROM orders WHERE customer = ?"


@pytest.fixture
def folder(tmp_path):
    """folder(files): the application, with exactly these files."""
    root = tmp_path / "src"
    root.mkdir()

    def write(files):
        for old in sorted(root.rglob("*"), reverse=True):
            old.rmdir() if old.is_dir() else old.unlink()
        for name, text in files.items():
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text(text)
        return str(root)

    return write


@pytest.fixture
def compare(folder):
    def run(before, after, policy=None):
        def look(files):
            return app_audit.audit(app_audit.build_model(folder(files)), policy=policy)

        baseline = audit_diff.load(audit_diff.to_json(look(before)))
        return audit_diff.compare(look(after), baseline)

    return run


def _titles(findings):
    return [f["title"] for f in findings]


# ── Hidden ────────────────────────────────────────────────────────────────────


def _calls(first, then, top=""):
    """A frontend whose second call changes. A third one is added, so that there are not fewer calls than before."""
    good = "export const all = () => fetch('/api/orders');\n"
    return ({"app.py": FASTAPI + ORDERS, "web.js": f"{good}export const one = () => {first};\n"},
            {"app.py": FASTAPI + ORDERS, "web.js": f"{top}{good}export const one = () => {then};\nexport const two = () => fetch('/api/orders');\n"})


def _handler(statement, top="", more=""):
    return {"schema.sql": SCHEMA, "app.py": (
        f"{FASTAPI}{top}@app.get('/orders')\nasync def mine(conn=Depends(get_db), user=Depends(current_user)):\n"
        f"    return await conn.{statement}\n{more}")}


def _express(route, top="", more=""):
    return {"app.js": f"const app = require('express')();\n{top}app.get('/about', about);\n"
                      f"app.post({route}, (req, res) => res.json({{}}));\n{more}"}


def _flask(route, top="", more=""):
    return {"app.py": f"{FLASK}{top}@app.route('/about')\ndef about():\n    return {{}}\n\n\n"
                      f"@app.route({route}, methods=['POST'])\ndef purge():\n    return {{}}\n{more}"}


def _body(send):
    model = ("from pydantic import BaseModel\n\n\nclass NewOrder(BaseModel):\n    title: str\n    price: int\n\n\n"
             "@app.post('/api/orders')\ndef add(order: NewOrder, user=Depends(current_user)):\n    return {}\n")
    return {"app.py": FASTAPI + model, "web.js": "export function add(title) {\n" + send + "\n}\n"}


ONE_MORE = "\n\n@app.route('/help')\ndef help():\n    return {}\n"
RULES = """roles: [anonymous, admin]
rules:
  - {route: POST /admin/purge, allow: [admin]}
  - {route: GET /about, allow: [anonymous, admin]}
  - {route: GET /help, allow: [anonymous, admin]}
"""
PURGE = "POST /admin/purge must refuse a caller who is not signed in, but the code shows no access check"
SEND = "  return fetch('/api/orders', {method: 'POST', body: JSON.stringify(%s)});"

HIDDEN = {
    "the address in a constant, axios": (
        *_calls("axios.get('/api/ordrs')", "axios.get(ORDERS)", "const ORDERS = '/api/ordrs';\n"), UNKNOWN,
        "An address that can be `/api/ordrs` stands in `web.js`"),
    "the address in two parts": (
        *_calls("fetch('/api/ordrs')", "fetch(BASE + '/ordrs')", "const BASE = '/api';\n"), UNKNOWN,
        "An address that can be `/api/ordrs` stands in `web.js`"),
    "the statement in a constant": (
        _handler(f"fetch('{SQL}', user.id)"), _handler("fetch(MINE, user.id)", f"MINE = '{SQL}'\n\n\n"), COLUMN,
        "A database statement is still written in `app.py`"),
    "the statement in a text of several lines": (
        _handler(f"fetch('{SQL}', user.id)"),
        _handler("fetch(MINE, user.id)", 'MINE = """\n    SELECT id\n    FROM orders\n    WHERE customer = ?;\n"""\n\n\n'), COLUMN,
        "A database statement is still written in `app.py`"),
    "the route in a constant, Flask": (
        _flask("'/admin/purge'"), _flask("PURGE", "PURGE = '/admin/purge'\n\n\n", ONE_MORE), PURGE,
        "An address that can be `/admin/purge` stands in `app.py`"),
    "the route in a constant, Express": (
        _express("'/admin/purge'"), _express("PURGE", "const PURGE = '/admin/purge';\n", "app.get('/help', help);\n"), PURGE,
        "An address that can be `/admin/purge` stands in `app.js`"),
    # Where the address is written nowhere, only the number of such places tells.
    "an address given by the caller, axios": (
        *_calls("axios.get('/api/ordrs')", "axios.get(address)"), UNKNOWN,
        "1 more frontend request(s) whose address, server or method is not written in the source."),
    "a route from the settings, Flask": (
        _flask("'/admin/purge'"), _flask("SETTINGS.address", "SETTINGS = load()\n\n\n", ONE_MORE), PURGE,
        "1 more backend route(s) whose address is not written where the route is declared."),
    "a route from the settings, Express": (
        _express("'/admin/purge'"), _express("settings.address", "const settings = load();\n", "app.get('/help', help);\n"), PURGE,
        "1 more backend route(s) whose address is not written where the route is declared."),
    "the body in a variable": (
        _body(SEND % "{title}"), _body("  const payload = {title};\n" + SEND % "payload"),
        "POST /api/orders: the frontend does not send `price`, which the backend requires",
        "The body of POST /api/orders is not spelled out in `web.js`"),
}


@pytest.mark.parametrize("case", HIDDEN)
def test_what_a_change_hides_is_not_fixed(compare, folder, tmp_path, case):
    before, after, title, said = HIDDEN[case]
    policy = permissions.load(RULES) if title == PURGE else None
    change = compare(before, after, policy)
    assert title in _titles(change.gone) and title not in _titles(change.fixed) and not change.ok
    assert any(line.startswith(said) for line in change.not_examined), change.not_examined

    def run(day, files):
        return agent.run(agent.Config(path=folder(files), policy=policy, memory=str(tmp_path / "memory.json")),
                         today=datetime.date(2026, 11, day))

    assert run(1, before).report.exit_code != 3
    again = run(2, after)
    assert again.changes.fixed == [] or not any(title in x for x in again.changes.fixed)
    assert any(title in x for x in again.changes.not_retested) and again.report.exit_code in (1, 3)


def test_what_was_hidden_before_is_not_held_against_a_change(compare):
    before, after = _calls("axios.get('/api/ordrs')", "axios.get('/api/orders')")
    hint = "// a note: '/api/ordrs' was the old address\n"
    for files in (before, after):
        files["web.js"] = hint + "export const any = (address) => fetch(address);\n" + files["web.js"]
    change = compare(before, after)
    assert UNKNOWN in _titles(change.fixed) and change.ok and change.not_examined == []


@pytest.mark.parametrize("other", ["/help/ordrs/list", "/help/ordrs"])
def test_another_address_with_the_same_word_does_not_hide_a_repair(compare, other):
    before, after = _calls("axios.get('/api/ordrs')", "axios.get('/api/orders')", f"const HELP = '{other}';\n")
    assert UNKNOWN in _titles(compare(before, after).fixed)


def test_a_route_that_is_seen_is_not_hidden_by_a_link_to_it(compare):
    before = _flask("'/admin/purge'")
    after = {"app.py": _flask("'/admin/purge'", "MENU = ['/admin/purge']\n\n\n")["app.py"].replace("def purge", "@login_required\ndef purge")}
    change = compare(before, after, permissions.load(RULES))
    assert _titles(change.fixed) == [PURGE] and change.ok


def test_a_spec_that_no_longer_names_the_fields_hides_a_fault(compare):
    paths = OPENAPI + "paths:\n  /api/orders:\n" + _in(4, _post(AT_HOME))
    change = compare(WHOLE, _spec(openapi=paths + "components:\n  schemas:\n    NewOrder: {oneOf: [{type: object}, {type: array}]}\n"))
    assert not change.ok and change.fixed == []
    assert "The body of POST /api/orders is not spelled out in `openapi.yaml`, so it could not be compared." in change.not_examined


# ── Moved ─────────────────────────────────────────────────────────────────────

OPENAPI = "openapi: 3.0.0\ninfo: {title: Orders, version: '1'}\n"
NEW_ORDER = "type: object\nrequired: [title]\nproperties:\n  title: {type: string}\n"


def _post(reference):
    return ("post:\n  security: [{bearer: []}]\n  requestBody:\n    content:\n      application/json:\n"
            f"        schema: {{$ref: '{reference}'}}\n  responses: {{'200': {{description: ok}}}}\n")


def _in(spaces, text):
    return "".join(" " * spaces + line + "\n" for line in text.splitlines())


def _spec(**files):
    backend = _body(SEND % "{title, price}")["app.py"]
    return {"app.py": backend, **{name.replace("__", "/") + ".yaml": text for name, text in files.items()}}


SCHEMAS = "components:\n  schemas:\n    NewOrder:\n" + _in(6, NEW_ORDER)
AT_HOME = "#/components/schemas/NewOrder"
WHOLE = _spec(openapi=OPENAPI + "paths:\n  /api/orders:\n" + _in(4, _post(AT_HOME)) + SCHEMAS)
SAYS_NOTHING = "The spec does not mention `price`"


@pytest.mark.parametrize("after", [
    _spec(openapi=OPENAPI + "paths:\n  /api/orders:\n" + _in(4, _post("schemas/NewOrder.yaml")), schemas__NewOrder=NEW_ORDER),
    _spec(openapi=OPENAPI + "paths:\n  /api/orders: {$ref: './paths/orders.yaml'}\n" + SCHEMAS,
          paths__orders=_post("../openapi.yaml" + AT_HOME)),
    _spec(openapi=OPENAPI + "paths:\n  /api/orders: {$ref: './paths/orders.yaml'}\n" + SCHEMAS, paths__orders=_post(AT_HOME)),
])
def test_a_spec_in_several_files_says_the_same_as_in_one(compare, after):
    change = compare(WHOLE, after)
    assert change.ok and change.new == [] and change.fixed == [] and change.gone == [] and sum(change.unchanged.values()) >= 1


def test_a_spec_that_goes_round_in_circles_ends(compare):
    round_ = _spec(openapi=OPENAPI + "paths:\n  /api/orders: {$ref: './paths/a.yaml'}\n", paths__a="$ref: ./b.yaml\n",
                   paths__b="$ref: ./a.yaml\n")
    change = compare(WHOLE, round_)
    assert not change.ok and "`openapi.yaml`: an API spec of which 1 part(s) could not be read." in change.not_examined


def test_a_file_outside_the_application_is_not_opened(compare, tmp_path):
    (tmp_path / "secret.yaml").write_text(NEW_ORDER)
    outside = _spec(openapi=OPENAPI + "paths:\n  /api/orders:\n" + _in(4, _post("../secret.yaml")))
    assert "`openapi.yaml`: an API spec of which 1 part(s) could not be read." in compare(WHOLE, outside).not_examined


WRONG = _handler(f"fetch('{SQL}', user.id)")
IN_A_MODULE = {**_handler("fetch('SELECT id FROM orders')"), "reports.py": (
    f"from fastapi import APIRouter\n\nrouter = APIRouter()\n\n\n@router.get('/reports')\nasync def reports("
    f"conn=Depends(get_db), user=Depends(current_user)):\n    return await conn.fetch('{SQL}', user.id)\n")}


@pytest.mark.parametrize("after", [
    {"schema.sql": SCHEMA, "orders_api.py": WRONG["app.py"]},                          # the file has another name
    {"schema.sql": SCHEMA, "orders_api.py": WRONG["app.py"].replace("SELECT id", "SELECT id, total")},     # and other text
    IN_A_MODULE,                                                                       # the statement is in another file
])
def test_a_fault_that_moved_is_neither_new_nor_fixed(compare, folder, tmp_path, after):
    change = compare(WRONG, after)
    assert COLUMN not in _titles(change.new) + _titles(change.fixed) + _titles(change.gone) and change.unchanged["wrong_now"] == 1

    def run(day, files):
        return agent.run(agent.Config(path=folder(files), memory=str(tmp_path / "memory.json")), today=datetime.date(2026, 11, day))

    run(1, WRONG)
    moved = run(2, after).changes
    assert [day for title, day in moved.still_wrong if COLUMN in title] == ["2026-11-01"]
    assert not moved.new and not any(COLUMN in x for x in moved.fixed + moved.not_retested)


@pytest.mark.parametrize("ending", ["mjs", "cjs", "mts", "cts", "vue"])
def test_a_frontend_file_with_another_ending_is_still_read(compare, ending):
    before = _calls("fetch('/api/ordrs')", "")[0]
    change = compare(before, {"app.py": before["app.py"], f"web.{ending}": before["web.js"]})
    assert change.unchanged["wrong_now"] == 1 and change.fixed == [] and change.new == []


def test_another_fault_in_the_same_words_is_new(compare):
    elsewhere = {**IN_A_MODULE, "reports.py": IN_A_MODULE["reports.py"].replace("SELECT id", "SELECT total")}
    change = compare(WRONG, elsewhere)
    assert _titles(change.new_faults) == [COLUMN] == _titles(change.fixed) and not change.ok


def test_a_second_copy_of_a_fault_is_new(compare):
    change = compare(WRONG, {**WRONG, "reports.py": IN_A_MODULE["reports.py"]})
    assert _titles(change.new_faults) == [COLUMN] and not change.ok


# ── Repaired ──────────────────────────────────────────────────────────────────

STORES = """class Cache:
    def get(self, key):
        return self.values[key]


class Orders:
    def get(self, key):
        return self.db.execute("SELECT id FROM orders WHERE id = ?", (key,)).fetchone()
"""
ORM = """from sqlalchemy import Column, Integer, select
from sqlalchemy.orm import declarative_base

Base = declarative_base()


class Order(Base):
    __tablename__ = "orders"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer)


@app.get("/orders/{order_id}")
def one(order_id: int, db=Depends(get_db), user=Depends(current_user)):
    stmt = select(Order).where(Order.id == order_id)
"""
READ = "    return db.execute(stmt).scalar_one_or_none()\n"
NO_OWNER = "GET /orders/{order_id} reads `orders` without checking who owns the row"


def _signed_in(statement, value):
    return {"schema.sql": SCHEMA, "stores.py": STORES, "app.py": (
        f"{FLASK}@app.route('/orders')\n@login_required\ndef mine():\n    return db.execute('{statement}', ({value},)).fetchall()\n")}


@pytest.mark.parametrize("before, after, title", [
    (_signed_in(SQL, "session['user_id']"), _signed_in(SQL.replace("customer", "user_id"), "session.get('user_id')"), COLUMN),
    (_handler(f"fetch('{SQL}', user.id)"),
     _handler("fetch(mine_only(), user.id)", "def mine_only():\n    return 'SELECT id FROM orders WHERE user_id = ?'\n\n\n"), COLUMN),
    ({"app.py": FASTAPI + ORM + READ}, {"app.py": FASTAPI + ORM + "    stmt = stmt.where(Order.user_id == user.id)\n" + READ}, NO_OWNER),
    (_handler(f"fetch('{SQL}', user.id)"),
     _handler("fetch(MINE, user.id)", "MINE = 'SELECT id FROM orders WHERE user_id = ?'\n\n\n"), None),
])
def test_an_ordinary_repair_is_seen(compare, folder, tmp_path, before, after, title):
    change = compare(before, after)
    if title is None:             # what runs is kept elsewhere now, and nobody can see that it is the repaired one
        assert not change.ok and COLUMN in _titles(change.gone)
        return
    assert _titles(change.fixed) == [title] and change.ok and change.not_examined == []

    def run(day, files):
        return agent.run(agent.Config(path=folder(files), memory=str(tmp_path / "memory.json")), today=datetime.date(2026, 11, day))

    first, second = run(1, before), run(2, after)
    assert [title in x for x in second.changes.fixed] == ([True] if first.report.of("wrong_now") else [])
    assert second.changes.not_retested == [] and second.report.exit_code == 0


# ── Asked of the running system ───────────────────────────────────────────────

START = b"<!doctype html><title>Orders</title><div id=app></div>"


@pytest.fixture
def server():
    """server.answer(method, path) → (status, content type, body), and what was asked in server.asked."""
    class Handler(BaseHTTPRequestHandler):
        answer = staticmethod(lambda method, path: (404, "application/json", b"{}"))
        asked = []

        def log_message(self, *args):
            pass

        def _any(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            status, kind, body = type(self).answer(self.command, self.path)
            type(self).asked.append((self.command, self.path))
            self.send_response(status)
            self.send_header("Content-Type", kind)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = do_DELETE = _any  # noqa: N815

    httpd = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    Handler.url = f"http://127.0.0.1:{httpd.server_port}"
    yield Handler
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def ask(folder, tmp_path, server):
    def run(day, files, url=server.url, **options):
        options = {"browse": False, "allow_writes": True, "memory": str(tmp_path / "memory.json"), **options}
        return agent.run(agent.Config(path=folder(files), url=url, **options), today=datetime.date(2026, 11, day))

    return run


def test_a_missing_route_is_there_when_the_running_system_has_it(ask, server):
    before = _calls("fetch('/api/ordrs')", "")[0]
    now_there = {**before, "app.py": before["app.py"] + ORDERS.replace("orders", "ordrs")}
    title = f"{UNKNOWN} [web.js]"
    assert ask(1, before).report.exit_code == 1
    unasked = ask(2, now_there, url="")
    assert unasked.changes.fixed == [] and unasked.changes.not_retested == [title] and unasked.report.exit_code == 3

    server.asked.clear()
    old_version = ask(3, now_there)                        # the source has the route, and nobody deployed it
    assert ("GET", "/api/ordrs") in server.asked
    assert old_version.changes.still_wrong == [(title, "2026-11-01")] and old_version.report.exit_code == 1

    server.answer = staticmethod(lambda method, path: (200 if path in ("/", "/api/orders", "/api/ordrs") else 404,
                                                       "application/json", b"[]"))
    assert ask(4, now_there).changes.fixed == [title]


def test_a_start_page_for_every_address_is_not_an_open_route(ask, server):
    staff = {"app.py": FLASK + "@app.route('/total')\ndef total():\n    return db.execute('SELECT total FROM orders').fetchall()\n",
             "schema.sql": SCHEMA}
    hole = ("\n\n@app.route('/orders/purge', methods=['POST'])\ndef purge():\n"
            "    db.execute('DELETE FROM orders')\n    return {}\n")
    open_, gone = {**staff, "app.py": staff["app.py"] + hole}, staff
    server.answer = staticmethod(lambda method, path: (200, "application/json", b"{}") if path == "/orders/purge"
                                 else (200, "text/html", START))
    first = ask(1, open_)
    assert first.report.exit_code == 1 and len(first.report.of("wrong_now")) == 1

    server.answer = staticmethod(lambda method, path: (200, "text/html", START))
    assert ask(2, open_).changes.fixed == [], "the source still has the route: the answer shows nothing about it"
    removed = ask(3, gone)
    assert len(removed.changes.fixed) == 1 and removed.report.exit_code == 0

    server.answer = staticmethod(lambda method, path: (200, "text/html", START + (b"<b>done</b>" if "purge" in path else b"")))
    page = ask(4, open_)
    assert page.changes.back_again and page.report.exit_code == 1, "a page of its own is an answer"


@pytest.mark.parametrize("status, answers", [(502, False), (503, False), (504, False), (500, True), (404, True)])
def test_a_gateway_that_speaks_for_a_silent_application_is_no_answer(ask, server, status, answers):
    server.answer = staticmethod(lambda method, path: (status, "text/html", b""))
    run = ask(1, {"app.py": FASTAPI + ORDERS}, memory="")
    assert run.report.exit_code == (0 if answers else 3)
    assert answers or any(f"nothing answered at {server.url} (status {status}" in line for line in run.report.not_done)


def test_a_spec_is_given_to_send_requests_with(ask, tmp_path):
    spec = tmp_path / "spec.json"
    spec.write_text(json.dumps({"openapi": "3.0.0", "paths": {"/api/orders": {"get": {"responses": {}}}}}))
    files = {"app.py": FASTAPI + ORDERS}
    unsent = ask(1, files, url="", spec=str(spec), memory="")
    assert unsent.report.exit_code == 3 and any("no address of a test environment" in line for line in unsent.report.not_done)
    assert ask(1, files, spec=str(spec), memory="").report.exit_code == 0
