"""Python applications: who checks the caller of a route, and at which address the routes of a router answer.

For access checks each case says what really happens to somebody who is not signed in: "refused", "let in", or "unknown"
when the source does not show it.
"""

import pytest

import app_audit


@pytest.fixture
def model(tmp_path):
    def run(files):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        return app_audit.build_model(str(tmp_path))
    return run


def _stranger(model):
    route = next(r for r in model.routes if r.method in ("DELETE", "POST"))
    if route.auth_evidence:
        return "refused"
    return "let in" if route.idle_check or app_audit.how_sure(model, route)[0] == "wrong_now" else "unknown"


# ── FastAPI: what a route depends on ──────────────────────────────────────────

FASTAPI = "from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request\napp = FastAPI()\n"
REMOVE = "@app.delete('/orders/{id}')\ndef remove(id: int, who=Depends(CHECK)):\n    db.execute('DELETE FROM orders WHERE id = ?', (id,))\n"
ROLES = "class RoleChecker:\n    def __init__(self, role):\n        self.role = role\n    def __call__(self, user=Depends(read_user)):\n        BODY\n"


@pytest.mark.parametrize("source, check, happens", [
    ("def tenant(request: Request):\n    if 'Authorization' not in request.headers:\n        raise HTTPException(401)\n", "tenant", "refused"),      # under any name
    ("def current_user(request: Request):\n    token = request.headers.get('Authorization')\n    if not token:\n        return GUEST\n    return decode(token)\n",
     "current_user", "let in"),
    ("def deny():\n    raise HTTPException(401)\ndef current_user(request: Request):\n    user = SESSIONS.get(request.cookies.get('sid'))\n    if not user:\n        deny()\n"
     "    return user\n", "current_user", "refused"),
    ("def current_user(request: Request):\n    try:\n        return decode(request.cookies['token'])\n    except ExpiredSignatureError:\n        return None\n", "current_user", "let in"),
    (ROLES.replace("BODY", "if user.role != self.role:\n            raise HTTPException(403)"), "RoleChecker('staff')", "refused"),
    (ROLES.replace("BODY", "if user.role != self.role:\n            raise HTTPException(403)") + "only_staff = RoleChecker('staff')\n", "only_staff", "refused"),
    ("def paging(limit: int = 10):\n    if limit > 100:\n        raise HTTPException(422)\n    return limit\n", "paging", "let in"),
    ("def verify_csrf(request: Request):\n    if not request.headers.get('X-CSRF'):\n        raise HTTPException(403)\n", "verify_csrf", "let in"),
])
def test_what_a_dependency_does_with_a_stranger(model, source, check, happens):
    assert _stranger(model({"app.py": FASTAPI + source + REMOVE.replace("CHECK", check)})) == happens


@pytest.mark.parametrize("body, happens", [
    ("if not user:\n        raise HTTPException(401)", "refused"), ("orders = db.query(Order).filter_by(user_id=user)", "refused"), ("total = len(user)", "refused"),
    ("log.info('removed by %s', user)", "let in")])
def test_a_check_that_hands_back_nothing_counts_when_the_handler_looks_at_it(model, body, happens):
    source = "def current_user(request: Request):\n    return SESSIONS.get(request.cookies.get('sid'))\n"
    assert _stranger(model({"app.py": f"{FASTAPI}{source}@app.delete('/orders/{{id}}')\ndef remove(id: int, user=Depends(current_user)):\n    {body}\n    db.remove(id)\n"})) == happens


# ── Flask: what sees every request first ──────────────────────────────────────

FLASK = "from flask import Flask, abort, redirect, request, session\napp = Flask(__name__)\n"
DROP = "@app.route('/orders/<int:id>', methods=['DELETE'])\ndef remove(id):\n    db.execute('DELETE FROM orders WHERE id = ?', (id,))\n    return ''\n"


@pytest.mark.parametrize("before, happens", [
    ("@app.before_request\ndef first():\n    if 'user' not in session:\n        abort(401)\n", "refused"),
    ("@app.before_request\ndef first():\n    if request.path != '/login' and 'user' not in session:\n        abort(401)\n", "unknown"),
    ("@app.before_request\ndef first():\n    g.started = time.time()\n", "let in"), ("", "let in")])
def test_what_sees_every_request_first(model, before, happens):
    assert _stranger(model({"app.py": FLASK + before + DROP})) == happens


@pytest.mark.parametrize("inside, happens", [
    ("if 'user' not in session:\n        return redirect('/login')", "refused"), ("if not session.get('user'):\n        abort(403)", "refused"),
    ("answer = requests.get(SHOP)\n    if answer.status_code == 401:\n        return 'the shop does not answer'", "let in"),
    ("order = session.get(Order, id)\n    if not order:\n        abort(404)", "let in")])
def test_what_a_handler_does_by_itself(model, inside, happens):
    assert _stranger(model({"app.py": FLASK + DROP.replace("    db.", f"    {inside}\n    db.")})) == happens


@pytest.mark.parametrize("path, public", [("/login", True), ("/auth/signup", True), ("/signin-logs", False), ("/oauth-clients", False), ("/orders", False)])
def test_routes_that_are_called_before_anybody_is_signed_in(path, public):
    assert app_audit.open_by_design(app_audit.Route("POST", path, "app.py", 1)) == public


# ── Where a router answers ────────────────────────────────────────────────────

ROUTER = "from fastapi import APIRouter\nrouter = APIRouter()\n@router.get('/all')\ndef every(): ...\n"
MAIN = "from fastapi import FastAPI\nimport orders\napp = FastAPI()\n"


@pytest.mark.parametrize("files, addresses, unsure", [
    ({"main.py": MAIN + "app.include_router(router=orders.router, prefix='/orders')\n", "orders.py": ROUTER}, ["/orders/all"], False),
    # A function of the application makes the router.
    ({"main.py": MAIN + "app.include_router(orders.make(db), prefix='/orders')\n",
      "orders.py": "from fastapi import APIRouter\ndef make(db):\n    router = APIRouter()\n    @router.get('/all')\n    def every(): ...\n    return router\n"}, ["/orders/all"], False),
    # An application under another one.
    ({"main.py": MAIN + "app.mount('/shop', orders.shop)\n", "orders.py": "from fastapi import FastAPI\nshop = FastAPI()\n@shop.get('/all')\ndef every(): ...\n"}, ["/shop/all"], False),
    # The source does not say where: only how the address ends.
    ({"main.py": MAIN + "for one, front in PLACES:\n    app.include_router(one, prefix=front)\n", "orders.py": ROUTER}, ["/all"], True)])
def test_the_address_of_a_router(model, files, addresses, unsure):
    routes = model(files).routes
    assert [r.path for r in routes] == addresses and [r.front_unknown for r in routes] == [unsure]


@pytest.mark.parametrize("files", [
    {"main.py": MAIN + "app.include_router(orders.router, prefix='/public')\napp.include_router(orders.router, prefix='/staff', dependencies=[Depends(require_staff)])\n",
     "orders.py": ROUTER.replace("get('/all')", "delete('/all')")},
    {"main.py": "from flask import Flask\nfrom orders import router\napp = Flask(__name__)\napp.register_blueprint(router, url_prefix='/public')\n"
                "app.register_blueprint(router, url_prefix='/staff', name='staff')\n",
     "orders.py": "from flask import Blueprint\nrouter = Blueprint('orders', __name__)\n@router.route('/all', methods=['DELETE'])\ndef every(): ...\n"}])
def test_a_router_may_be_mounted_at_two_addresses(model, files):
    found = model({**files, "web.js": "fetch('/public/all', { method: 'DELETE' }); fetch('/staff/all', { method: 'DELETE' }); fetch('/all', { method: 'DELETE' });\n"})
    assert {r.path: r.auth_evidence for r in found.routes} == {"/public/all": [], "/staff/all": ["Depends(require_staff)"] if "dependencies" in files["main.py"] else []}
    assert [f.title for f in app_audit.audit(found).of("wrong_now")] == ["The frontend calls DELETE /all, which no backend route defines"]


def test_two_routers_of_one_name_that_functions_make_are_not_mixed_up(model):
    make = "def {0}():\n    router = APIRouter()\n    @router.get('/{0}')\n    def one(): ...\n    return router\n"
    found = model({"main.py": "from fastapi import APIRouter, FastAPI\n" + make.format("orders") + make.format("users")
                   + "app = FastAPI()\napp.include_router(orders(), prefix='/a')\napp.include_router(users(), prefix='/b')\n",
                   "web/a.js": "fetch('/a/orders'); fetch('/b/users');\n"})
    assert all(r.front_unknown for r in found.routes) and not app_audit.audit(found).of("wrong_now")


def test_an_application_that_is_mounted_does_not_run_the_checks_of_the_other_one(model):
    found = model({"main.py": "from fastapi import Depends, FastAPI\ndef require_user():\n    raise HTTPException(401)\napp = FastAPI(dependencies=[Depends(require_user)])\nshop = FastAPI()\n"
                              "@app.delete('/orders')\ndef a(): ...\n@shop.delete('/orders')\ndef b(): ...\napp.mount('/shop', shop)\n"})
    assert {r.path: bool(r.auth_evidence) for r in found.routes} == {"/orders": True, "/shop/orders": False}


@pytest.mark.parametrize("main, asked, group", [
    ("from fastapi_users import FastAPIUsers\nusers = FastAPIUsers(manager, [backend])\napp.include_router(users.get_auth_router(backend), prefix='/auth/jwt')\n", "/auth/jwt/login", ""),
    ("from strawberry.fastapi import GraphQLRouter\ngraph = GraphQLRouter(schema)\napp.include_router(graph, prefix='/graphql')\n", "/graphql", ""),
    ("import socketio\nsockets = socketio.ASGIApp(server)\napp.mount('/ws', sockets)\n", "/ws/info", ""),
    ("from fastapi.staticfiles import StaticFiles\napp.mount('/files', StaticFiles(directory='files'))\n", "/files/a.json", ""),
    ("from fastapi.staticfiles import StaticFiles\napp.mount('/', StaticFiles(directory='web', html=True))\n", "/order", "wrong_now"),       # that only hands out files
    ("from some_library import router\napp.include_router(router)\n", "/whoami", "likely"),                                                  # who knows what it answers
    ("", "/order", "wrong_now")])
def test_what_a_library_answers_is_no_missing_route(model, main, asked, group):
    report = app_audit.audit(model({"main.py": "from fastapi import FastAPI\napp = FastAPI()\n@app.get('/health')\ndef health(): ...\n" + main, "web/a.js": f"fetch('{asked}');\n"}))
    assert [f.group for f in report.findings if f.title.startswith("The frontend calls")] == ([group] if group else [])
