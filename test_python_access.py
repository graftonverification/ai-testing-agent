"""Python applications: who checks the caller of a route, and at which address the routes of a router answer.

For access checks each case says what really happens to somebody who is not signed in: "refused", "let in", or "unknown"
when the source does not show it.
"""

import pytest

import app_audit
import py_access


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


# A whole application: each case says what stands before the handler, what the handler takes, what stands beside its route, and its code.
WHOLE = ("import os, secrets\nfrom typing import *\nfrom fastapi import *\nfrom fastapi.security import *\nfrom starlette.middleware.base import BaseHTTPMiddleware\n"
         "from starlette.responses import JSONResponse\nfrom jose import JWTError, jwt\nfrom fastapi_users import FastAPIUsers\nfrom fastapi_login import LoginManager\nfrom db import db, get_db\n\n"
         "SECRET = os.environ['SECRET']\noauth = OAuth2PasswordBearer(tokenUrl='t')\nsoft = OAuth2PasswordBearer(tokenUrl='t', auto_error=False)\nbearer = HTTPBearer()\nusers = FastAPIUsers(1, [2])\napp = FastAPI()\n\n\n")
READS = "def who(token: str = Depends(oauth)):\n    try:\n        payload = jwt.decode(token, SECRET, algorithms=['HS256'])\n    except JWTError:\n        raise HTTPException(401)\n    return payload\n"
SOFT = READS.replace("Depends(oauth)", "Depends(soft)").replace("raise HTTPException(401)", "return None")
ROLE = "\n\nclass Role:\n    def __init__(self, role):\n        self.role = role\n\n    def __call__(self, user=Depends(who)):\n        return user\n\n\nadmin = Role('admin')\n"
TOKEN = "def who(token: str = Header(None)):\n"
MIDDLE = "@app.middleware('http')\nasync def first(request: Request, call_next):\n    INSIDE\n    return await call_next(request)\n"
NO_KEY = "if request.headers.get('x-key') != SECRET:\n        return JSONResponse({'detail': 'no'}, status_code=401)"


@pytest.mark.parametrize("before, takes, beside, body, happens", [
    (READS, "user=Depends(who)", "", "", "refused"),
    (SOFT, "user=Depends(who)", "", "", "let in"),
    (SOFT, "user=Depends(who)", "", "if not user:\n        raise HTTPException(status_code=401)", "refused"),
    (READS + ROLE, "user=Depends(admin)", "", "", "refused"),
    (READS + "\n\ndef active(user=Depends(who)):\n    return user\n\n\nActive = Annotated[dict, Depends(active)]\n", "user: Active", "", "", "refused"),
    ("", "db=Depends(get_db)", "", "", "let in"),
    # A key in a header: looked at, or only read.
    ("key = APIKeyHeader(name='X-Key')\n\n\ndef check(k: str = Security(key)):\n    if k != SECRET:\n        raise HTTPException(403)\n", "", ", dependencies=[Security(check)]", "", "refused"),
    ("def check(x_key: str = Header(None)):\n    return x_key\n", "", ", dependencies=[Depends(check)]", "", "let in"),
    ("basic = HTTPBasic()\n\n\ndef who(c: HTTPBasicCredentials = Depends(basic)):\n    if not secrets.compare_digest(c.password, SECRET):\n        raise HTTPException(401)\n",
     "", ", dependencies=[Depends(who)]", "", "refused"),
    (TOKEN + "    if os.environ.get('DEV'):\n        return 'dev'\n    if token != SECRET:\n        raise HTTPException(401)\n", "user=Depends(who)", "", "", "refused"),
    (TOKEN + "    if token == SECRET:\n        raise HTTPException(401)\n", "user=Depends(who)", "", "", "let in"),           # the wrong way round
    (TOKEN + "    if token != SECRET:\n        print('no')\n    return token\n", "user=Depends(who)", "", "", "let in"),
    # What refuses for another reason.
    ("def limit(request: Request):\n    if request.client.host in BLOCKED:\n        raise HTTPException(429)\n", "", ", dependencies=[Depends(limit)]", "", "let in"),
    ("def found(id: int, db=Depends(get_db)):\n    item = db.get(id)\n    if item is None:\n        raise HTTPException(404)\n    return item\n", "item=Depends(found)", "", "", "let in"),
    # Middleware.
    (MIDDLE.replace("INSIDE", NO_KEY), "", "", "", "refused"),
    (MIDDLE.replace("INSIDE", NO_KEY.replace("if ", "if request.url.path.startswith('/admin') and ", 1)), "", "", "", "let in"),
    (MIDDLE.replace("INSIDE", "print(request.headers.get('authorization'))"), "", "", "", "let in"),
    ("", "request: Request", "", "if not request.state.user:\n        raise HTTPException(401)", "refused"),
    # In the code of the handler.
    (READS.replace(": str = Depends(oauth)", ""), "authorization: str = Header()", "", "user = who(authorization)", "refused"),
    (READS.replace(": str = Depends(oauth)", "").replace("raise HTTPException(401)", "return {}"), "authorization: str = Header(None)", "", "user = who(authorization)\n    print(user.get('sub'))", "let in"),
    # Objects that a library makes: the name of the variable says nothing.
    ("me = users.current_user(active=True)\n", "user=Depends(me)", "", "", "refused"),
    ("me = users.current_user(optional=True)\n", "user=Depends(me)", "", "", "let in"),
    ("current_user = users.current_user(optional=True)\n", "user=Depends(current_user)", "", "", "let in"),
    ("manager = LoginManager(SECRET, '/login')\n", "user=Depends(manager)", "", "", "refused"),
    ("from sqlalchemy.orm import sessionmaker\nSessionLocal = sessionmaker()\n", "db=Depends(SessionLocal)", "", "", "let in"),
    ("class JWTBearer(HTTPBearer):\n    async def __call__(self, request: Request):\n        creds = await super().__call__(request)\n        if not self.verify(creds.credentials):\n"
     "            raise HTTPException(status_code=403)\n        return creds.credentials\n\n    def verify(self, token):\n        try:\n"
     "            return bool(jwt.decode(token, SECRET, algorithms=['HS256']))\n        except JWTError:\n            return False\n", "", ", dependencies=[Depends(JWTBearer())]", "", "refused"),
    # HTTPBearer() only wants to have a token. Somebody has to look at it.
    ("", "", ", dependencies=[Depends(bearer)]", "", "let in"),
    ("", "token=Depends(bearer)", "", "", "let in"),
    ("def get_token(c=Depends(bearer)):\n    return c.credentials\n", "token: str = Depends(get_token)", "", "", "let in"),
    ("def get_token(c=Depends(bearer)):\n    return c.credentials\n", "token: str = Depends(get_token)", "", "user = jwt.decode(token, SECRET, algorithms=['HS256'])", "refused"),
    ("", "token=Depends(bearer)", "", "httpx.post('https://users.example', headers={'Authorization': token.credentials})", "refused"),        # the other server looks at it
    (MIDDLE.replace("INSIDE", NO_KEY), "", ", dependencies=[Depends(bearer)]", "", "refused"),
])
def test_who_gets_through_to_a_handler_of_fastapi(model, before, takes, beside, body, happens):
    source = f"{WHOLE}{before}\n\n@app.post('/orders'{beside})\ndef add({takes}):\n    {body or 'pass'}\n    db.execute('INSERT INTO orders (id) VALUES (1)')\n"
    assert _stranger(model({"app.py": source})) == happens


def test_the_report_says_that_nothing_looks_at_a_token(model):
    found = app_audit.audit(model({"app.py": WHOLE + "@app.post('/orders', dependencies=[Depends(bearer)])\ndef add():\n    db.execute('INSERT INTO orders (id) VALUES (1)')\n"}))
    (one,) = [f for f in found.findings if "shows no access check" in f.title]
    assert one.group == "likely" and "nothing on this route looks whether it is a valid one" in one.detail


@pytest.mark.parametrize("name, is_one", [
    *((name, True) for name in "get_current_user require_session check_session user_session session_required validate_session get_current_session admin_session authorize authorise requires_auth "
                               "get_token verify_token token_required jwt_required login_required roles_required permission_required protected api_key_guard is_admin".split()),
    *((name, False) for name in "get_session SessionLocal async_session session_scope session_factory get_mongo_session DBSession aiohttp_session get_tenant_session with_db_session get_author "
                                "author_service get_tokenizer count_tokens token_bucket requirements guardrails guardian_service verify_csrf".split())])
def test_names_that_say_that_somebody_looks_who_is_calling(name, is_one):
    """They are all there is to go by when the code is that of a library."""
    assert py_access.named_a_check(name) is is_one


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


AROUND = "def login_required(view):\n    @functools.wraps(view)\n    def wrapped(*args, **kwargs):\n        INSIDE\n        return view(*args, **kwargs)\n    return wrapped\n\n\n"
STAR, WHOLE_MODULE = "from flask import *\n", "import flask\nimport flask_login\n"


@pytest.mark.parametrize("imports, before, beside, body, happens", [
    (STAR, AROUND.replace("INSIDE", "if 'user_id' not in session:\n            return redirect(url_for('login'))"), "@login_required\n", "", "refused"),
    (STAR, AROUND.replace("INSIDE", "if 'user_id' not in session:\n            app.logger.warning('guest')"), "@login_required\n", "", "let in"),
    (STAR, AROUND.replace("INSIDE", "if g.user is None:\n            abort(401)"), "@login_required\n", "", "refused"),
    (STAR, "", "", "if not session.get('user_id'):\n        return jsonify(error='no'), 401", "refused"),
    (STAR, "", "", "user = session.get('user') or abort(403)", "refused"),
    (STAR, "@app.before_request\ndef first():\n    if request.endpoint in ('login', 'static'):\n        return\n    if not session.get('user'):\n        return redirect('/login')\n\n\n", "", "", "unknown"),
    (STAR, "@app.before_request\ndef first():\n    g.user = session.get('user')\n\n\n", "", "", "let in"),
    (WHOLE_MODULE, AROUND.replace("INSIDE", "if flask.g.user is None:\n            flask.abort(401)"), "@login_required\n", "", "refused"),
    (WHOLE_MODULE, AROUND.replace("INSIDE", "if flask.g.user is None:\n            print('guest')"), "@login_required\n", "", "let in"),
    (WHOLE_MODULE, "", "", "if 'user_id' not in flask.session:\n        return flask.redirect('/login')", "refused"),
    (WHOLE_MODULE, "", "", "if flask.request.headers.get('X-Key') != KEY:\n        flask.abort(403)", "refused"),
    (WHOLE_MODULE, "", "@flask_login.login_required\n", "", "refused"),
    (WHOLE_MODULE, "", "", "if not flask_login.current_user.is_authenticated:\n        return flask.redirect('/login')", "refused"),
    (WHOLE_MODULE, "", "", "if flask_login.current_user.is_authenticated:\n        print('in')", "let in"),
    ("from flask import *\nfrom flask_jwt_extended import jwt_required\n", "", "@jwt_required()\n", "", "refused"),
    ("from flask import *\nfrom flask_jwt_extended import jwt_required\n", "", "@jwt_required(optional=True)\n", "", "let in"),
    ("from flask import *\nfrom flask_caching import Cache\ncache = Cache()\n", "", "@cache.cached(timeout=50)\n", "", "let in"),
])
def test_who_gets_through_to_a_handler_of_flask(model, imports, before, beside, body, happens):
    app = "app = flask.Flask(__name__)\n\n\n" if imports == WHOLE_MODULE else "app = Flask(__name__)\n\n\n"
    source = f"import functools\n{imports}from db import db\n\n{app}{before}@app.post('/orders')\n{beside}def add():\n    {body or 'pass'}\n    db.execute('INSERT INTO orders (id) VALUES (1)')\n    return 'ok'\n"
    assert _stranger(model({"app.py": source})) == happens


@pytest.mark.parametrize("asked_by, happens", [
    ("staff.before_request", "let in"), ("orders.before_request", "refused"), ("staff.before_app_request", "refused"), ("app.before_request", "refused")])
def test_a_check_of_one_blueprint_does_not_stand_in_front_of_another_one(model, asked_by, happens):
    source = (f"{STAR}app = Flask(__name__)\nstaff = Blueprint('staff', __name__, url_prefix='/staff')\norders = Blueprint('orders', __name__)\n\n\n"
              f"@{asked_by}\ndef first():\n    if 'user_id' not in session:\n        abort(401)\n\n\n@orders.post('/orders')\ndef add():\n    return 'ok'\n\n\n"
              "app.register_blueprint(staff)\napp.register_blueprint(orders)\n")
    assert _stranger(model({"app.py": source})) == happens


@pytest.mark.parametrize("files, happens", [
    ({"app.py": "from flask_login import current_user\n"}, "refused"), ({"app.py": "from auth import current_user\n", "auth.py": "from flask_login import current_user\n"}, "refused"),
    ({"app.py": "from werkzeug.local import LocalProxy\ncurrent_user = LocalProxy(lambda: find())\n"}, "refused"),
    ({"app.py": ""}, "let in"),                       # somebody took the sign-in away and forgot this line
    ({"app.py": "def other():\n    current_user = find()\n    return current_user\n"}, "let in")])
def test_a_current_user_that_comes_from_nowhere_is_nobody(model, files, happens):
    source = FASTAPI + files["app.py"] + "@app.post('/orders')\ndef add(order: dict):\n    db.add(Order(**order, owner_id=current_user.id))\n"
    assert _stranger(model({**files, "app.py": source})) == happens


def test_a_decorator_that_stands_over_the_route_is_never_asked(model):
    source = f"import functools\n{STAR}app = Flask(__name__)\n\n\n" + AROUND.replace("INSIDE", "if 'user_id' not in session:\n            abort(401)")
    assert _stranger(model({"app.py": source + "@login_required\n@app.post('/orders')\ndef add():\n    db.execute('INSERT INTO orders (id) VALUES (1)')\n    return 'ok'\n"})) == "let in"


def test_what_a_star_import_brings_from_another_file(model):
    guard = f"import functools\n{STAR}\n\n" + AROUND.replace("INSIDE", "if 'user_id' not in session:\n            abort(401)")
    source = f"{STAR}from guards import *\n\napp = Flask(__name__)\n\n\n@app.post('/orders')\n@login_required\ndef add():\n    return 'ok'\n"
    assert _stranger(model({"app.py": source, "guards.py": guard})) == "refused"


# ── Routes that are there for everybody ───────────────────────────────────────


def _route(text, handler="", named=""):
    method, path = text.split()
    return app_audit.Route(method, path, "app.py", 1, handler, named=named)


@pytest.mark.parametrize("routes, public", [
    ("POST /login, POST /auth/signup, POST /logout, DELETE /logout, POST /password-reset, PATCH /reset-password/{token}, GET /auth/google/callback, POST /magic-link", True),
    ("POST /signin-logs, POST /oauth-clients, POST /orders, POST /cash-registers", False),
    # An account is made and a sign-in is renewed by somebody who is not signed in. A device is not.
    ("POST /register, POST /api/v1/users/register, POST /registerUser, POST /register/verify, POST /students/register, POST /shop/register, POST /registration, GET /register", True),
    ("POST /auth/refresh, POST /refresh, POST /token/refresh, POST /refresh-token, POST /auth/refresh_token", True),
    ("POST /devices/register, POST /vehicles/register, POST /device/register, POST /events/{id}/register, DELETE /registrations/{plate}, PUT /registration", False),
    ("POST /reports/refresh, POST /cache/refresh, POST /dashboard/refresh", False),
    # Another service calls this one, or this application calls others, and keeps a list of them.
    ("POST /webhook, POST /webhooks/stripe, POST /stripe/webhooks, POST /api/webhooks/{provider}, POST /stripe/webhook, POST /api/public/contact", True),
    ("POST /webhooks, POST /api/webhooks, POST /projects/{id}/webhooks, POST /webhooks/{webhook_id}, DELETE /webhooks/{id}", False),
])
def test_routes_that_are_called_before_anybody_is_signed_in(routes, public):
    assert [one for one in routes.split(", ") if app_audit.open_by_design(_route(one)) != public] == []


@pytest.mark.parametrize("route, handler, named, public", [
    ("POST /join", "register_user", "", True), ("POST /users", "register", "", True), ("POST /accounts", "register_account_with_email", "", True), ("POST /x", "refresh_access_token", "", True),
    ("POST /vehicles", "register_vehicle", "", False), ("POST /vehicles", "register", "", False), ("POST /feeds", "refresh_feed", "", False), ("POST /cache", "refresh", "", False),
    ("POST /users", "", "userController.register", True), ("POST /users", "", "authController.registerUser", True), ("POST /devices", "", "deviceController.register", False)])
def test_what_a_handler_registers(route, handler, named, public):
    assert app_audit.open_by_design(_route(route, handler, named)) == public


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
