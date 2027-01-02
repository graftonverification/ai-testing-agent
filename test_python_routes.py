"""Routes of Python applications that are registered with a call, or that a class answers (py_routes.py)."""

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


def _routes(model):
    return sorted(f"{r.method or 'ANY'} {r.path}" for r in model.routes)


FASTAPI = "from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request\napp = FastAPI()\n"
FLASK = "from flask import Flask, abort, session\nfrom flask.views import MethodView, View\napp = Flask(__name__)\n"
BOOKS = "class Books(MethodView):\n    def get(self):\n        return []\n\n    def post(self):\n        return {}, 201\n\n\n"
REST = "from flask import Flask\nfrom flask_restful import Api, Resource\napp = Flask(__name__)\napi = Api(app, prefix='/v1')\n\n\n"
RESTX = "from flask import Flask\nfrom flask_restx import Api, Resource\napp = Flask(__name__)\napi = Api(app)\nns = api.namespace('books', path='/books')\n\n\n"


@pytest.mark.parametrize("source, routes", [
    (FASTAPI + "def orders(): ...\napp.add_api_route('/orders', orders)\napp.add_api_route('/orders', orders, methods=['POST', 'PUT'])\n", ["GET /orders", "POST /orders", "PUT /orders"]),
    (FLASK + "def orders(): ...\napp.add_url_rule('/orders', 'orders', orders, methods=['DELETE'])\n", ["DELETE /orders"]),
    (FLASK + "def orders(): ...\napp.add_url_rule('/orders', view_func=orders)\n", ["GET /orders"]),
    (FLASK + BOOKS + "app.add_url_rule('/books', view_func=Books.as_view('books'))\n", ["GET /books", "POST /books"]),
    (FLASK + BOOKS + "app.add_url_rule('/books', view_func=Books.as_view('books'), methods=['GET'])\n", ["GET /books"]),
    (FLASK + BOOKS + "view = Books.as_view('books')\napp.add_url_rule('/books', view_func=view)\n", None),
    (FLASK + "class One(View):\n    methods = ['GET', 'POST']\n\n    def dispatch_request(self):\n        return ''\n\n\napp.add_url_rule('/one', view_func=One.as_view('one'))\n", ["GET /one", "POST /one"]),
    (FLASK + BOOKS + "class Novels(Books):\n    def delete(self): ...\n\n\napp.add_url_rule('/novels', view_func=Novels.as_view('novels'))\n", ["DELETE /novels", "GET /novels", "POST /novels"]),
    (REST + "class Todo(Resource):\n    def get(self, id): ...\n    def delete(self, id): ...\n\n\napi.add_resource(Todo, '/todos/<int:id>', '/tasks/<int:id>')\n",
     ["DELETE /v1/tasks/<int:id>", "DELETE /v1/todos/<int:id>", "GET /v1/tasks/<int:id>", "GET /v1/todos/<int:id>"]),
    (RESTX + "@ns.route('/<int:id>')\nclass Book(Resource):\n    def get(self, id): ...\n    def put(self, id): ...\n", ["GET /books/<int:id>", "PUT /books/<int:id>"]),
])
def test_what_a_call_registers(model, source, routes):
    found = _routes(model({"app.py": source}))
    if routes is None:                            # the view has a name of its own: read, or told as a route that answers every method
        assert found and all(route.endswith("/books") for route in found)
    else:
        assert found == routes


def test_handlers_of_another_file(model):
    found = model({"handlers.py": "def orders(): ...\n\n\ndef remove(id): ...\n",
                   "main.py": FASTAPI + "import handlers\nfrom handlers import remove as drop\napp.add_api_route('/orders', handlers.orders)\napp.add_api_route('/orders/{id}', drop, methods=['DELETE'])\n"})
    assert {(r.path, r.handler) for r in found.routes} == {("/orders", "orders"), ("/orders/{id}", "remove")}


@pytest.mark.parametrize("text", ["for path, view in VIEWS:\n    app.add_url_rule(path, view_func=view)\n", "app.add_url_rule(PATHS['orders'], view_func=orders)\n"])
def test_routes_whose_address_is_not_written_there(model, text):
    """There may be a route that nobody sees, so nobody can say that a request goes nowhere."""
    source = FLASK + "def orders(): ...\n@app.route('/health')\ndef health(): ...\n" + text
    report = app_audit.audit(model({"app.py": source, "web/a.js": "fetch('/orders'); fetch('/health');\n"}))
    assert [(f.group, f.title) for f in report.findings] == [("unclear", "The source does not show which route answers GET /orders")]


# ── A router that belongs to a class ──────────────────────────────────────────

SHOP = "class Shop:\n    def __init__(self, db=None):\n        self.router = APIRouter(prefix='/shop')\n        self.router.add_api_route('/orders', self.orders)\n\n    def orders(self): ...\n\n\n"
DECORATED = "class Shop:\n    def __init__(self):\n        self.router = APIRouter(prefix='/shop')\n\n        @self.router.get('/orders')\n        def orders(): ...\n\n\n"
AT_THE_TOP = "class Shop:\n    router = APIRouter(prefix='/shop')\n\n    @router.get('/orders')\n    def orders(): ...\n\n\n"
BLUEPRINT = ("from flask import Blueprint\n\n\nclass Shop:\n    def __init__(self):\n        self.bp = Blueprint('shop', __name__, url_prefix='/shop')\n"
             "        self.bp.add_url_rule('/orders', view_func=self.orders)\n\n    def orders(self): ...\n\n\n")


@pytest.mark.parametrize("files, routes", [
    ({"app.py": FASTAPI + SHOP + "app.include_router(Shop().router)\n"}, ["GET /shop/orders"]),
    ({"app.py": FASTAPI + SHOP + "shop = Shop()\napp.include_router(shop.router, prefix='/v1')\n"}, ["GET /v1/shop/orders"]),
    ({"app.py": FASTAPI + "from shop import shop\napp.include_router(shop.router)\n", "shop.py": FASTAPI + SHOP + "shop = Shop(1)\n"}, ["GET /shop/orders"]),
    ({"app.py": FASTAPI + DECORATED + "app.include_router(Shop().router)\n"}, ["GET /shop/orders"]),
    ({"app.py": FASTAPI + AT_THE_TOP + "app.include_router(Shop.router)\n"}, ["GET /shop/orders"]),
    ({"app.py": FASTAPI + "router = APIRouter(prefix='/other')\n@router.get('/one')\ndef one(): ...\n\n\n" + AT_THE_TOP + "app.include_router(Shop.router)\napp.include_router(router)\n"},
     ["GET /other/one", "GET /shop/orders"]),
    ({"app.py": FASTAPI + SHOP + SHOP.replace("Shop", "Users").replace("/shop", "/users") + "app.include_router(Shop().router)\napp.include_router(Users().router)\n"},
     ["GET /shop/orders", "GET /users/orders"]),
    ({"app.py": FLASK + BLUEPRINT + "app.register_blueprint(Shop().bp)\n"}, ["GET /shop/orders"]),
    ({"app.py": FASTAPI.replace("app = FastAPI()\n", "") + "class Server:\n    def __init__(self):\n        self.app = FastAPI()\n        self.app.add_api_route('/orders', self.orders)\n\n"
                "    def orders(self): ...\n"}, ["GET /orders"]),
])
def test_a_router_that_belongs_to_a_class(model, files, routes):
    found = model(files)
    assert _routes(found) == routes and not any(r.front_unknown for r in found.routes)


@pytest.mark.parametrize("source", [
    "class Base:\n    def __init__(self, prefix):\n        self.router = APIRouter(prefix=prefix)\n\n\nclass Shop(Base):\n    def __init__(self):\n        super().__init__('/shop')\n"
    "        self.router.add_api_route('/orders', self.orders)\n\n    def orders(self): ...\n\n\napp.include_router(Shop().router)\n",
    "class Shop:\n    def __init__(self, router):\n        self.router = router\n        self.router.add_api_route('/orders', self.orders)\n\n    def orders(self): ...\n\n\n"
    "r = APIRouter(prefix='/shop')\nShop(r)\napp.include_router(r)\n"])
def test_a_router_that_a_class_gets_from_elsewhere(model, source):
    """Only the end of its addresses is known, so no request is called wrong for what stands in front."""
    found = model({"app.py": FASTAPI + source, "web/a.js": "fetch('/shop/orders');\n"})
    assert [r.front_unknown for r in found.routes] == [True] and not app_audit.audit(found).of("wrong_now")


# ── What stands in front of them ──────────────────────────────────────────────

REFUSES = "def login_required(view):\n    def inner(*args, **kwargs):\n        if 'user' not in session:\n            abort(401)\n        return view(*args, **kwargs)\n    return inner\n\n\n"
REMOVES = "class Books(MethodView):\n    AROUND\n    def delete(self):\n        db.execute('DELETE FROM books')\n        return ''\n\n\n"


@pytest.mark.parametrize("source, refused", [
    (REMOVES.replace("AROUND", "decorators = [login_required]") + "app.add_url_rule('/books', view_func=Books.as_view('books'))\n", True),
    (REMOVES.replace("    def delete", "    @login_required\n    def delete").replace("    AROUND\n", "") + "app.add_url_rule('/books', view_func=Books.as_view('books'))\n", True),
    (REMOVES.replace("    AROUND\n", "") + "app.add_url_rule('/books', view_func=Books.as_view('books'))\n", False),
])
def test_what_stands_around_the_methods_of_a_class(model, source, refused):
    (route,) = model({"app.py": FLASK + REFUSES + source}).routes
    assert bool(route.auth_evidence) is refused


def test_what_a_route_that_is_registered_with_a_call_depends_on(model):
    source = (FASTAPI + "def who(request: Request):\n    if 'Authorization' not in request.headers:\n        raise HTTPException(401)\n\n\ndef remove(id: int): ...\n\n\n"
              "app.add_api_route('/a/{id}', remove, methods=['DELETE'], dependencies=[Depends(who)])\napp.add_api_route('/b/{id}', remove, methods=['DELETE'])\n")
    assert {r.path: bool(r.auth_evidence) for r in model({"app.py": source}).routes} == {"/a/{id}": True, "/b/{id}": False}


def test_a_router_that_a_star_import_brings(model):
    found = model({"routers.py": "from fastapi import APIRouter\norders = APIRouter()\n\n\n@orders.get('/all')\ndef every(): ...\n",
                   "main.py": FASTAPI + "from routers import *\napp.include_router(orders, prefix='/orders')\n"})
    assert _routes(found) == ["GET /orders/all"]
