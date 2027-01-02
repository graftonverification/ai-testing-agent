"""Application audit (roadmap stage 4, first version): do the layers agree?"""

import subprocess
import sys
import time
from pathlib import Path

import pytest

import app_audit

DEMO = Path(__file__).resolve().parent / "examples" / "audit-demo"


def _titles(report, group):
    return [f.title for f in report.of(group)]


def test_the_demo_application_is_read_layer_by_layer():
    model = app_audit.build_model(str(DEMO))
    assert sorted(r.key for r in model.routes) == [
        ("DELETE", "/api/orders/{}"),
        ("GET", "/api/orders"),
        ("GET", "/api/orders/{}"),
        ("POST", "/api/admin/reindex"),
        ("POST", "/api/orders"),
    ]
    assert len(model.spec_operations) == 5 and model.spec_files == ["openapi.yaml"]
    assert {t.name: len(t.columns) for t in model.tables} == {
        "customers": 3, "addresses": 3, "orders": 4, "order_events": 2,
    }
    by_route = {r.key: r for r in model.routes}
    # A database dependency is not an access check; a current-user dependency is evidence of one.
    assert by_route[("DELETE", "/api/orders/{}")].auth_evidence == []
    assert by_route[("POST", "/api/orders")].auth_evidence == ["Depends(current_user)"]
    orders = next(t for t in model.tables if t.name == "orders")
    columns = {c.name: c for c in orders.columns}
    assert columns["customer_id"].foreign_key == "customers" and not columns["customer_id"].nullable
    assert columns["shipping_address_id"].foreign_key == "" and columns["id"].primary_key


def test_planted_problems_are_found_and_sorted():
    report = app_audit.audit(app_audit.build_model(str(DEMO)))
    assert _titles(report, "wrong_now") == [
        "The frontend calls PATCH /api/orders/{id}, which no backend route defines",
        "The frontend calls POST /api/orders/{id}/refund, which no backend route defines",
        "The API spec documents GET /api/orders/{orderId}/invoice, which the backend does not implement",
        "The spec says DELETE /api/orders/{order_id} needs authentication, but the code shows no check",
        "The code uses column `orders.status`, which the table does not have",
        "The code uses table `search_jobs`, which the database does not define",
        "POST /api/orders: the backend requires `coupon`, which the spec does not list",
        "GET /api/orders/{order_id}: the spec promises `status` in the response, which the backend does not return",
        "POST /api/orders: the frontend does not send `coupon`, which the backend requires",
    ]
    assert _titles(report, "likely") == [
        "POST /api/admin/reindex is not in the API spec",
        "SQL on `orders` is built by inserting a function argument into the text",
        "GET /api/orders/{order_id} reads `orders` without checking who owns the row",
        "POST /api/orders: the spec lists `gift_wrap`, which the backend does not accept",
        "GET /api/orders/{order_id}: the backend returns `internal_margin`, which the spec does not mention",
        "GET /api/orders: the frontend sends the query parameter `page`, which the backend does not read",
        "POST /api/orders: the frontend sends `giftWrap`, which the backend does not accept",
        "orders.shipping_address_id looks like a reference but has no foreign key",
        "Table order_events has no primary key",
    ]
    assert _titles(report, "unclear") == [
        "A frontend request that is put together at run time",
        "Nothing in the frontend calls POST /api/admin/reindex",
        "No route reads or writes table `customers`",
        "No route reads or writes table `addresses`",
    ]
    assert not report.ok
    markdown = app_audit.render_markdown(report)
    assert "## Wrong now (9)" in markdown and "## Not examined" in markdown
    assert "The backend defines DELETE, GET for that path." in markdown
    assert "not that the product is right" in markdown
    assert "| Routes whose data access was found | 5 of 5 |" in markdown


def test_paths_from_every_framework_compare_equal():
    same = {app_audit.normalize_path(p) for p in (
        "/orders/{order_id}", "/orders/{orderId}/", "/orders/<int:order_id>", "/orders/:id",
        "/orders/${id}", "orders/${order.id}?expand=1",
    )}
    assert same == {"/orders/{}"}
    assert app_audit.normalize_path("/") == "/" and app_audit.normalize_path("") == "/"


def test_flask_express_and_sqlalchemy_are_read(tmp_path):
    (tmp_path / "views.py").write_text(
        "from flask import Flask\n"
        "from flask_login import login_required\n"
        "app = Flask(__name__)\n"
        "@app.route('/items/<int:item_id>', methods=['GET', 'PUT'])\n"
        "@login_required\n"
        "def item(item_id): ...\n"
    )
    (tmp_path / "server.js").write_text(
        "router.post('/items', requireAuth, (req, res) => {});\n"
        "router.delete('/items/:id', (req, res) => {});\n"
        "axios.get('/items');\n"
    )
    (tmp_path / "models.py").write_text(
        "class Item(Base):\n"
        "    __tablename__ = 'items'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer, ForeignKey('users.id'), nullable=False)\n"
        "    sku = mapped_column(String, unique=True)\n"
    )
    model = app_audit.build_model(str(tmp_path))
    routes = {r.key: r.auth_evidence for r in model.routes}
    assert routes == {
        ("GET", "/items/{}"): ["@login_required"],
        ("PUT", "/items/{}"): ["@login_required"],
        ("POST", "/items"): ["requireAuth"],
        ("DELETE", "/items/{}"): [],
    }
    assert [(c.method, c.path) for c in model.calls] == [("GET", "/items")]
    items = model.tables[0]
    cols = {c.name: c for c in items.columns}
    assert items.name == "items" and cols["owner_id"].foreign_key == "users.id"
    assert cols["sku"].unique and cols["id"].primary_key

    report = app_audit.audit(model)
    assert "DELETE /items/:id changes data and shows no access check" in _titles(report, "likely")
    assert not any("PUT" in t and "access check" in t for t in _titles(report, "likely"))


def test_a_prefix_such_as_api_does_not_count_as_a_mismatch(tmp_path):
    (tmp_path / "app.py").write_text(
        "@router.get('/orders')\ndef orders(user=Depends(current_user)): ...\n"
    )
    (tmp_path / "api.ts").write_text("export const f = () => fetch('/api/v1/orders');\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert report.of("wrong_now") == [] and report.ok


def test_a_missing_layer_is_reported_as_not_examined_not_as_clean(tmp_path):
    (tmp_path / "app.py").write_text("@app.get('/x')\ndef x(): ...\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    text = " ".join(report.not_examined)
    assert "No frontend API calls were found" in text and "No an API spec" not in text
    assert "No database tables were found" in text
    # Tests, dependencies and build output are not application source.
    (tmp_path / "node_modules" / "lib").mkdir(parents=True)
    (tmp_path / "node_modules" / "lib" / "x.js").write_text("fetch('/nowhere');\n")
    (tmp_path / "test_app.py").write_text("@app.post('/only-in-a-test')\ndef t(): ...\n")
    model = app_audit.build_model(str(tmp_path))
    assert model.calls == [] and [r.path for r in model.routes] == ["/x"]


def test_a_plain_audit_is_not_a_pass_when_part_or_all_of_the_application_was_not_read(tmp_path):
    def audit():
        report = app_audit.audit(app_audit.build_model(str(tmp_path)))
        return report.exit_code, report.model.unread()

    (tmp_path / "main.go").write_text("package main\n")            # another language. An empty folder is the same
    assert audit() == (3, [f"`{tmp_path.name}`: {app_audit.NOTHING_TO_READ}"])
    (tmp_path / "app.py").write_text("@app.get('/about')\ndef about():\n    return {}\n")
    large = "x" * app_audit.MAX_FILE_BYTES + "\n"
    (tmp_path / "bundle.js").write_text("//" + large)              # built, or exported: not the application's own
    (tmp_path / "dump.sql").write_text("--" + large)
    assert audit() == (0, [])
    (tmp_path / "models.py").write_text("#" + large)
    assert audit() == (3, ["`models.py`: larger than 1 MB"])


def test_command_line(tmp_path):
    out = tmp_path / "audit.md"
    proc = subprocess.run(
        [sys.executable, "cli.py", "audit", str(DEMO), "-o", str(out)], capture_output=True, text=True
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "## Wrong now (9)" in out.read_text()
    missing = subprocess.run(
        [sys.executable, "cli.py", "audit", str(tmp_path / "nope")], capture_output=True, text=True
    )
    assert missing.returncode == 2


def test_an_id_column_is_a_reference_only_when_a_table_of_that_name_exists(tmp_path):
    (tmp_path / "db.py").write_text(
        "SCHEMA = \"\"\"\n"
        "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY);\n"
        "CREATE TABLE IF NOT EXISTS jobs (\n"
        "    id INTEGER PRIMARY KEY,\n"
        "    session_id TEXT,\n"
        "    rpc_id TEXT,\n"
        "    created_by_user_id INTEGER\n"
        ");\n"
        "\"\"\"\n"
    )
    model = app_audit.build_model(str(tmp_path))
    assert [(t.name, t.line) for t in model.tables] == [("users", 2), ("jobs", 3)], "tables created from Python"
    titles = _titles(app_audit.audit(model), "likely")
    assert titles == ["jobs.created_by_user_id looks like a reference but has no foreign key"]


def test_many_uncalled_routes_become_one_finding_and_operational_routes_none(tmp_path):
    routes = "".join(f"@app.get('/r{i}')\ndef r{i}(): ...\n" for i in range(7))
    (tmp_path / "app.py").write_text(routes + "@app.get('/health')\ndef health(): ...\n")
    (tmp_path / "ui.js").write_text("fetch('/r0');\n")
    unclear = _titles(app_audit.audit(app_audit.build_model(str(tmp_path))), "unclear")
    assert unclear == ["6 backend routes are not called by any frontend request this audit could read"]


OPEN_TITLE = "No route in this application shows an access check"


def _fastapi_app(tmp_path, guarded=False, routes=("post('/runs')", "patch('/runs/{run_id}')", "get('/runs')")):
    lines = ["from fastapi import FastAPI, Depends", "app = FastAPI()", ""]
    for index, route in enumerate(routes):
        guard = ", dependencies=[Depends(current_user)]" if guarded and index == 0 else ""
        lines += [f"@app.{route[:-1]}{guard})", f"def handler_{index}():", "    return {}", ""]
    (tmp_path / "main.py").write_text("\n".join(lines))
    return app_audit.audit(app_audit.build_model(str(tmp_path)))


def test_an_application_with_no_sign_in_anywhere_is_one_question_for_a_person(tmp_path):
    report = _fastapi_app(tmp_path)
    unclear = [f for f in report.findings if f.group == "unclear" and f.title == OPEN_TITLE]
    assert len(unclear) == 1
    assert "meant to run without it" in unclear[0].detail and "2 finding(s)" in unclear[0].detail
    # The per-route findings stay: each one can still be tested against the running system.
    assert len([t for t in _titles(report, "likely") if t.endswith("shows no access check")]) == 2


def test_one_guarded_route_means_the_others_are_gaps_not_a_design_choice(tmp_path):
    report = _fastapi_app(tmp_path, guarded=True)
    assert OPEN_TITLE not in _titles(report, "unclear")
    assert len([t for t in _titles(report, "likely") if t.endswith("shows no access check")]) == 1


def test_a_single_open_route_does_not_raise_the_question(tmp_path):
    report = _fastapi_app(tmp_path, routes=("post('/feedback')", "get('/items')"))
    assert OPEN_TITLE not in _titles(report, "unclear")


@pytest.mark.parametrize("main, first, second, handed_on", [
    ("from .routers.orders import router as first\nfrom .routers.items import router as second", "first", "second", ""),
    ("from .routers import orders as one, items as two", "one.router", "two.router", ""),
    ("from app.routers import orders, items", "orders.router", "items.router", ""),
    ("import app.routers.orders as one\nimport app.routers.items as two", "one.router", "two.router", ""),
    ("from app.routers import first, second", "first", "second", "from .orders import router as first\nfrom .items import router as second\n"),
])
def test_a_router_keeps_its_prefix_under_any_name(tmp_path, main, first, second, handed_on):
    files = {"app/routers/orders.py": "from fastapi import APIRouter\nrouter = APIRouter(prefix='/orders')\n@router.get('/{id}')\ndef one(id): ...\n",
             "app/routers/items.py": "from fastapi import APIRouter\nrouter: APIRouter = APIRouter(prefix='/items')\n@router.get('/{id}')\ndef one(id): ...\n",
             "app/routers/__init__.py": handed_on,
             "app/main.py": f"from fastapi import FastAPI\n{main}\napp = FastAPI()\napp.include_router({first}, prefix='/api')\napp.include_router({second}, prefix='/shop')\n"}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    model = app_audit.build_model(str(tmp_path))
    assert sorted(r.path for r in model.routes) == ["/api/orders/{id}", "/shop/items/{id}"]
    assert model.loose_addresses == {}, "a prefix that a route uses is not an address of its own"


def test_a_comment_does_not_move_the_lines_below_it(tmp_path):
    (tmp_path / "schema.sql").write_text("/* Orders.\n   Kept for ten years. */\nCREATE TABLE orders (\n  title TEXT -- the buyer's words\n);\nCREATE TABLE bills (title TEXT);\n")
    assert [(t.name, t.line) for t in app_audit.build_model(str(tmp_path)).tables] == [("orders", 3), ("bills", 6)]


@pytest.mark.parametrize("own, given, path", [
    ("'/orders'", "'/api/orders'", "/api/orders/<int:order_id>"), ("'/orders'", None, "/orders/<int:order_id>"), (None, "'/api/orders'", "/api/orders/<int:order_id>")])
def test_flask_takes_the_prefix_of_the_registration_in_place_of_the_blueprints_own(tmp_path, own, given, path):
    (tmp_path / "orders.py").write_text("from flask import Blueprint\nbp = Blueprint('orders', __name__" + (f", url_prefix={own}" if own else "") + ")\n"
                                        "@bp.route('/<int:order_id>')\ndef order(order_id): ...\n")
    (tmp_path / "app.py").write_text("from flask import Flask\nfrom orders import bp\napp = Flask(__name__)\n"
                                     "app.register_blueprint(bp" + (f", url_prefix={given}" if given else "") + ")\n")
    assert [r.path for r in app_audit.build_model(str(tmp_path)).routes] == [path]


def test_two_modules_with_one_name_are_two_routers(tmp_path):
    files = {"app/shop/orders.py": "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/open')\ndef open_orders(): ...\n",
             "app/admin/orders.py": "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/late')\ndef late_orders(): ...\n",
             "app/main.py": "from fastapi import FastAPI\nfrom .admin.orders import router as admin\nfrom .shop.orders import router as shop\n"
                            "app = FastAPI()\napp.include_router(shop, prefix='/shop')\napp.include_router(admin, prefix='/admin')\n"}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    assert sorted(r.path for r in app_audit.build_model(str(tmp_path)).routes) == ["/admin/late", "/shop/open"]


@pytest.mark.parametrize("text, tables", [
    ("CREATE TABLE a (id INT);\n-- %s\nCREATE TABLE b (id INT);\n" % mark, 1) for mark in
    ("Down", "==== DOWN ====", "Down Migration", "rollback:", "+goose Down", " + migrate down", "migrate:down", "Rollback\n-- takes it away again")
] + [
    ("CREATE TABLE a (id INT);\n-- %s\nCREATE TABLE b (id INT);\n" % note, 2) for note in
    ("Down payments", "Rollback: DROP TABLE a;", "Rollback\n-- DROP TABLE a;", "changes: down", "rollback drop table a;", "\n/* DROP TABLE a; */")
] + [("-- Down\n" + "-- " * 5000, 0), ("-- down" + " " * 50000 + "x\nCREATE TABLE a (id INT);\n", 1)])
def test_a_migration_is_read_up_to_its_way_back(tmp_path, text, tables):
    (tmp_path / "001.sql").write_text(text)
    assert len(app_audit.build_model(str(tmp_path)).tables) == tables


@pytest.mark.parametrize("own, given, path", [
    ("prefix=f'{API}/orders'", "", "/api/v1/orders/{id}"), ("prefix=API + '/orders'", "", "/api/v1/orders/{id}"),
    ("prefix=f'{settings.API}/orders'", "", "/api/v1/orders/{id}"), ("", ", prefix=f'{API}/orders'", "/api/v1/orders/{id}"),
    ("prefix='/orders'", ", prefix=API", "/api/v1/orders/{id}")])
def test_a_prefix_that_is_put_together_is_read(tmp_path, own, given, path):
    model = _mounted(tmp_path, own, given)
    assert [r.path for r in model.routes] == [path] and not model.routes[0].front_unknown


@pytest.mark.parametrize("own, given", [
    ("prefix=make_prefix('orders')", ""), ("prefix=f'{os.environ[NAME]}/orders'", ""), ("prefix='/orders'", ", prefix=mount(1)")])
def test_a_prefix_that_cannot_be_read_makes_no_request_wrong(tmp_path, own, given):
    """It used to be left out without a word, and every request to these routes was "wrong now"."""
    model = _mounted(tmp_path, own, given)
    report = app_audit.audit(model)
    assert model.routes[0].front_unknown and not report.of("wrong_now")
    assert any("where their router is mounted" in line for line in report.not_examined)


def _mounted(tmp_path, own, given):
    (tmp_path / "app.py").write_text(
        "from fastapi import APIRouter, FastAPI\n\nAPI = '/api/v1'\n" f"router = APIRouter({own})\n\n\n"
        "@router.get('/{id}')\ndef one(id): ...\n\n\napp = FastAPI()\n" f"app.include_router(router{given})\n")
    (tmp_path / "web").mkdir()
    (tmp_path / "web" / "a.ts").write_text("fetch(`/api/v1/orders/${id}`);\n")
    return app_audit.build_model(str(tmp_path))


@pytest.mark.parametrize("app, forgotten", [
    ("from orders import router as orders\nfrom bills import router as bills\napp.include_router(bills)\n", True),
    ("from orders import router as orders\nfrom bills import router as bills\napp.include_router(bills)\napp.include_router(orders)\n", False),
    ("import orders, bills\nfor module in (orders, bills):\n    app.include_router(module.router)\n", False),
    ("import orders, bills\napp.include_router(bills.router)\nfor router in more:\n    app.include_router(router)\n", False),
    ("", False)])
def test_a_router_that_was_never_included_is_reported(tmp_path, app, forgotten):
    """It used to count as if it stood at the front of the application, so nothing was said."""
    router = "from fastapi import APIRouter\n\nrouter = APIRouter(prefix='/{0}')\n\n\n@router.get('/')\ndef every_one(): ...\n"
    (tmp_path / "orders.py").write_text(router.format("orders"))
    (tmp_path / "bills.py").write_text(router.format("bills"))
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\n\napp = FastAPI()\n" + app)
    (tmp_path / "web.ts").write_text("fetch('/orders/');\nfetch('/bills/');\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert [f.title for f in report.of("likely")] == (
        ["The frontend calls GET /orders/, and the router that would answer it is mounted nowhere"] if forgotten else [])
    assert not report.of("wrong_now")


ASKS_ONLY = ("def current_user(request: Request):\n    token = request.cookies.get('token')\n    try:\n        return jwt.decode(token, KEY)\n"
             "    except InvalidToken:\n        return None\n")
TAKES_ANY = "@app.post('/orders')\ndef create(order: dict, user=Depends(current_user)):\n    db.add(Order(**order))\n"


@pytest.mark.parametrize("source, open_to_all", [
    (ASKS_ONLY + TAKES_ANY, True),
    (ASKS_ONLY + TAKES_ANY.replace("**order", "**order, made_by=user"), True),
    (ASKS_ONLY.replace("return None", "return ''") + TAKES_ANY, True),
    (ASKS_ONLY + TAKES_ANY.replace("order: dict, user=Depends(current_user)", "order: dict").replace("'/orders'", "'/orders', dependencies=[Depends(current_user)]"), True),
    (ASKS_ONLY + "User = Annotated[Optional[dict], Depends(current_user)]\n" + TAKES_ANY.replace("user=Depends(current_user)", "user: User"), True),
    # A wrong token fails, and somebody who sends none at all gets through.
    (ASKS_ONLY.replace("    try:\n        return", "    if token is None:\n        return None\n    return").replace("    except InvalidToken:\n        return None\n", "") + TAKES_ANY, True),
    # The handler stops a stranger itself.
    (ASKS_ONLY + TAKES_ANY.replace("    db.add", "    if not user:\n        raise HTTPException(401)\n    db.add"), False),
    (ASKS_ONLY + TAKES_ANY.replace("**order", "**order, made_by=user.id"), False),
    # The check refuses, or something that it asks does.
    (ASKS_ONLY.replace("return None", "raise HTTPException(401)") + TAKES_ANY, False),
    (ASKS_ONLY.replace("    try:\n        return", "    return").replace("    except InvalidToken:\n        return None\n", "") + TAKES_ANY, False),
    (ASKS_ONLY.replace("request: Request", "request: Request, scheme=Depends(oauth2_scheme)") + TAKES_ANY, False),
    (ASKS_ONLY.replace("request: Request", "request: Request, signed=Depends(signed_in)") + "def signed_in():\n    raise HTTPException(401)\n" + TAKES_ANY, False),
    # Nobody can tell which of the two is meant, or what it does.
    (ASKS_ONLY + ASKS_ONLY + TAKES_ANY, False), (TAKES_ANY, False)])
def test_a_check_that_hands_back_nothing_for_a_stranger_is_no_access_check(tmp_path, source, open_to_all):
    """Found in an open-source application: its other routes test the empty name, and one forgot to."""
    (tmp_path / "app.py").write_text("from fastapi import Depends, FastAPI\n\napp = FastAPI()\n" + source)
    found = [f for f in app_audit.audit(app_audit.build_model(str(tmp_path))).of("likely")
             if f.title == "POST /orders changes data and shows no access check"]
    assert bool(found) == open_to_all
    assert not found or "`current_user` stands in front of it, but it lets callers through who are not signed in" in found[0].detail


def test_a_handler_that_hands_the_empty_name_on_to_code_that_nobody_can_see(tmp_path):
    """save(order, user) may refuse it, or not. So a person has to look, and the finding says where."""
    (tmp_path / "app.py").write_text("from fastapi import Depends, FastAPI\nfrom shop_library import save\n\napp = FastAPI()\n" + ASKS_ONLY
                                     + TAKES_ANY.replace("db.add(Order(**order))", "save(order, user)"))
    (found,) = [f for f in app_audit.audit(app_audit.build_model(str(tmp_path))).findings if f.title == "POST /orders changes data and shows no access check"]
    assert found.group == "likely" and "Whether the code of `create` turns them away, this audit cannot tell" in found.detail


def test_an_application_with_thousands_of_routes_is_read_in_seconds(tmp_path):
    many = range(1500)
    (tmp_path / "app.py").write_text("".join(f"@app.get('/shop/{i}/orders/{{id}}')\ndef get_{i}(id): ...\n@app.post('/shop/{i}/orders')\ndef add_{i}(): ...\n" for i in many))
    (tmp_path / "web.js").write_text("".join(f"fetch(`/shop/{i}/orders/${{id}}`);\n" for i in many) + "fetch('/shop/none');\n")
    began = time.time()
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert time.time() - began < 15
    assert [f.title for f in report.of("wrong_now")] == ["The frontend calls GET /shop/none, which no backend route defines"]
