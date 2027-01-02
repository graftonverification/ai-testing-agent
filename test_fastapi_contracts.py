"""What a FastAPI application takes and answers, beside what its frontend sends and what its API description says.

A difference is said as a fact, so each case is a small application with the differences that it really has.
"""

import json

import pytest

import app_audit

HEAD = "from typing import *\nfrom fastapi import *\nfrom pydantic import *\n\napp = FastAPI()\n\n\n"
GET, POST = "@app.get('/api/x')\n", "@app.post('/api/x')\n"


@pytest.fixture
def faults(tmp_path):
    def run(files):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        found = app_audit.audit(app_audit.build_model(str(tmp_path))).findings
        return sorted(f"{f.group}: {f.title}" for f in found if f.group in ("wrong_now", "likely") and "shows no access check" not in f.title)
    return run


def lacks(name):
    return f"wrong_now: POST /api/x: the frontend does not send `{name}`"


def too_much(name):
    return f"likely: POST /api/x: the frontend sends `{name}`"


def about(found, expected):
    """Each expected fault is there, and no other one is."""
    return len(found) == len(expected) and all(any(f.startswith(e) for f in found) for e in expected)


# ── What stands behind ? ──────────────────────────────────────────────────────

ALIAS = "def x(from_date: str = Query(..., alias='from')):\n    return []\n"
PAGING = "def paging(page: int = 1, size: int = 20):\n    return page, size\n\n\n"
PAGES = "class Paging:\n    def __init__(self, page: int = 1, size: int = 20):\n        self.page = page\n\n\n"


@pytest.mark.parametrize("source, query, expected", [
    (GET + ALIAS, "from=${a}", []),
    (GET + "def x(from_date: Annotated[str, Query(alias='from')]):\n    return []\n", "from=${a}", []),
    ("FROM = 'from'\n" + GET + ALIAS.replace("'from'", "FROM"), "from=${a}", []),
    (GET + ALIAS, "until=${a}", ["likely: GET /api/x: the frontend sends the query parameter `until`", "wrong_now: GET /api/x: the frontend does not send the query parameter `from`"]),
    # What a dependency asks for belongs to the route.
    (PAGING + GET + "def x(p=Depends(paging)):\n    return []\n", "page=${a}&size=${b}", []),
    (PAGING + GET + "def x(p=Depends(paging)):\n    return []\n", "seite=${a}", ["likely: GET /api/x: the frontend sends the query parameter `seite`"]),
    (PAGES + GET + "def x(p: Paging = Depends()):\n    return []\n", "page=${a}", []),
    (PAGING + "Page = Annotated[tuple, Depends(paging)]\n\n\n" + GET + "def x(p: Page):\n    return []\n", "page=${a}", []),
    ("def check(token: str = Query(...)):\n    return token\n\n\n@app.get('/api/x', dependencies=[Depends(check)])\ndef x():\n    return []\n", "token=${a}", []),
    ("def tenant(tenant: str):\n    return tenant\n\n\nrouter = APIRouter(prefix='/api', dependencies=[Depends(tenant)])\n\n\n@router.get('/x')\ndef x():\n    return []\n\n\n"
     "app.include_router(router)\n", "tenant=${a}", []),
    # A check of a library may read a token there, and nothing else.
    ("from our_auth import current_user\n" + GET + "def x(user=Depends(current_user)):\n    return []\n", "token=${a}", []),
    ("from our_auth import current_user\n" + GET + "def x(user=Depends(current_user)):\n    return []\n", "limit=${a}", ["likely: GET /api/x: the frontend sends the query parameter `limit`"]),
    # Nobody can see what these ask for.
    ("from fastapi_pagination import Params\n" + GET + "def x(p: Params = Depends()):\n    return []\n", "page=${a}", []),
    (GET + "def x(request: Request):\n    return request.query_params['q']\n", "q=${a}", []),
])
def test_query_parameters(faults, source, query, expected):
    assert about(faults({"app.py": HEAD + source, "web.js": f"export const load = (a, b) => fetch(`/api/x?{query}`);\n"}), expected)


def test_flask_reads_its_query_parameters_from_the_request(faults):
    source = "from flask import Flask, request\napp = Flask(__name__)\n\n\n@app.get('/api/x')\ndef x():\n    return request.args.get('q')\n"
    assert faults({"app.py": source, "web.js": "export const load = (a) => fetch(`/api/x?q=${a}`);\n"}) == []


# ── What is sent ──────────────────────────────────────────────────────────────

CARD = "class Card(BaseModel):\n    token: str\n\n\n"
CARDS = CARD + "class Bank(BaseModel):\n    iban: str\n\n\n"
TITLED = "class Post(BaseModel):\n    CONFIGtitle: str\n    note: Optional[str]\n\n\n" + POST + "def x(p: Post):\n    return 1\n"


@pytest.mark.parametrize("source, body, expected", [
    # One of two models is enough, and nobody can see which one is meant.
    (CARDS + POST + "def x(p: Union[Card, Bank]):\n    return 1\n", "iban: a", []),
    (CARDS + "Pay = Annotated[Union[Card, Bank], Field(discriminator='kind')]\n\n\n" + POST + "def x(p: Pay):\n    return 1\n", "iban: a", []),
    (CARDS + "Pay = Card | Bank\n\n\n" + POST + "def x(p: Pay):\n    return 1\n", "iban: a", []),
    (CARD + POST + "def x(p: Card | None = None):\n    return 1\n", "iban: a", [lacks("token"), too_much("iban")]),
    # A validator that runs first may fill in what is missing.
    ("class Post(BaseModel):\n    title: str\n    slug: str\n\n    @model_validator(mode='before')\n    @classmethod\n    def fill(cls, data):\n"
     "        data.setdefault('slug', data['title'].lower())\n        return data\n\n\n" + POST + "def x(p: Post):\n    return 1\n", "title: a", []),
    ("class Post(BaseModel):\n    model_config = ConfigDict(extra='allow')\n    title: str\n\n\n" + POST + "def x(p: Post):\n    return 1\n", "title: a, color: b", []),
    # Optional[str] without a default has to be sent with Pydantic 2, and not with Pydantic 1.
    (TITLED.replace("CONFIG", "model_config = ConfigDict(from_attributes=True)\n    "), "title: a", [lacks("note")]),
    (TITLED.replace("CONFIG", ""), "title: a", []),
])
def test_the_body_of_a_request(faults, source, body, expected):
    web = f"export const send = (a, b) =>\n  fetch('/api/x', {{ method: 'POST', body: JSON.stringify({{ {body} }}) }});\n"
    assert about(faults({"app.py": HEAD + source, "web.js": web}), expected)


def test_a_list_is_no_model(faults):
    web = "export const s = (a) => fetch('/api/x', { method: 'POST', body: JSON.stringify([{ token: a }]) });\n"
    assert faults({"app.py": HEAD + CARD + POST + "def x(p: List[Card]):\n    return 1\n", "web.js": web}) == []


@pytest.mark.parametrize("client, expected", [
    ("import applyCaseMiddleware from 'axios-case-converter';\nexport const api = applyCaseMiddleware(axios.create({ baseURL: '/api' }));\n", []),
    ("import { decamelizeKeys } from 'humps';\nexport const api = axios.create({ baseURL: '/api' });\n"
     "api.interceptors.request.use((c) => ({ ...c, data: decamelizeKeys(c.data) }));\n", []),
    ("export const api = axios.create({ baseURL: '/api' });\n", [lacks("card_token"), too_much("cardToken")]),
])
def test_a_frontend_that_turns_its_names_into_those_of_the_backend(faults, client, expected):
    """cardToken goes out as card_token."""
    assert about(faults({
        "app.py": HEAD + "class Card(BaseModel):\n    card_token: str\n\n\n" + POST + "def x(p: Card):\n    return 1\n",
        "api.js": "import axios from 'axios';\n" + client,
        "web.js": "import { api } from './api';\nexport const s = (a) => api.post('/x', { cardToken: a });\n"}), expected)


# ── What is answered ──────────────────────────────────────────────────────────

BASKET = "class Basket(BaseModel):\n    price: float\n\n"
ANSWERS = "\n\n" + GET + "def x() -> Basket:\n    return None\n"


@pytest.mark.parametrize("source, promised, missing", [
    (BASKET + "    @property\n    def total(self) -> float:\n        return self.price\n" + ANSWERS, "price total", "total"),
    (BASKET + "    @computed_field\n    @property\n    def total(self) -> float:\n        return self.price\n" + ANSWERS, "price total", ""),
    (BASKET + "    @computed_field(alias='sum', return_type=float)\n    @property\n    def total(self):\n        return self.price\n" + ANSWERS, "price sum", ""),
    (BASKET + "    @model_serializer\n    def out(self):\n        return {'total': self.price}\n" + ANSWERS, "total", ""),
    (BASKET + "\nfrom fastapi.responses import JSONResponse\n\n\n@app.get('/api/x', response_model=Basket)\ndef x():\n    return JSONResponse({'total': 3})\n", "total", ""),
    ("class User(BaseModel):\n    name: str\n    password_hash: str = Field(exclude=True)\n\n\n" + GET + "def x() -> User:\n    return None\n", "name", ""),
    ("from fastapi_users import schemas\n\n\nclass Named(BaseModel):\n    name: str\n\n\nclass User(schemas.BaseUser[int], Named):\n    city: str\n\n\n" + GET
     + "def x() -> User:\n    return None\n", "name city email", ""),
    ("T = TypeVar('T')\n\n\nclass Page(BaseModel, Generic[T]):\n    items: List[T]\n    total: int\n\n\nclass Item(BaseModel):\n    name: str\n\n\nclass ItemPage(Page[Item]):\n"
     "    more: bool\n\n\n" + GET + "def x() -> ItemPage:\n    return None\n", "items total more", ""),
])
def test_what_the_description_promises_and_the_code_answers(faults, source, promised, missing):
    schema = {"type": "object", "properties": {name: {"type": "string"} for name in promised.split()}}
    description = {"openapi": "3.1.0", "info": {"title": "x", "version": "1"}, "paths": {"/api/x": {"get": {
        "responses": {"200": {"description": "ok", "content": {"application/json": {"schema": schema}}}}}}}}
    expected = [f"wrong_now: GET /api/x: the spec promises `{missing}`"] if missing else []
    assert about(faults({"app.py": HEAD + source, "openapi.json": json.dumps(description)}), expected)


# ── Who may call it ───────────────────────────────────────────────────────────

EXPRESS = "import express from 'express';\nconst app = express();\n"
ROUTE = "app.post('/api/x', (req, res) => res.json({}));\n"
KEY = ("import os\nfrom fastapi import *\n\n\ndef check_key(x_key: str = Header('')):\n    if x_key != os.environ['KEY']:\n        raise HTTPException(status_code=401)\n\n\n")
LIST = KEY + "PROTECTED = [Depends(check_key)]\n"
HANDLER = "def x():\n    return 1\n"
BEARER = [{"bearer": []}]


def description(security=None, for_all=None):
    post = {"responses": {"200": {"description": "ok"}}, **({"security": security} if security is not None else {})}
    return json.dumps({"openapi": "3.0.3", "info": {"title": "x", "version": "1"}, "paths": {"/api/x": {"post": post}},
                       "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}}, **({"security": for_all} if for_all is not None else {})})


@pytest.mark.parametrize("files, said, open_", [
    ({"server.js": EXPRESS + ROUTE}, description(BEARER), True),
    ({"server.js": EXPRESS + ROUTE}, description(for_all=BEARER), True),
    ({"server.js": EXPRESS + ROUTE}, description([{}, *BEARER]), False),                 # with or without: {} is one of the ways
    ({"server.js": EXPRESS + ROUTE}, description(for_all=[{}, *BEARER]), False),
    # A validator of the whole description may refuse the request, and the source does not show it.
    ({"server.js": EXPRESS + "import * as OpenApiValidator from 'express-openapi-validator';\napp.use(OpenApiValidator.middleware({ apiSpec: './openapi.json' }));\n" + ROUTE},
     description(BEARER), False),
    # dependencies= may be given by name.
    ({"app.py": LIST + "app = FastAPI()\n\n\n@app.post('/api/x', dependencies=PROTECTED)\n" + HANDLER}, description(BEARER), False),
    ({"app.py": LIST + "app = FastAPI()\n\n\n@app.post('/api/x', dependencies=PROTECTED + [Depends(lambda: 1)])\n" + HANDLER}, description(BEARER), False),
    ({"app.py": LIST + "router = APIRouter()\n\n\n@router.post('/api/x')\n" + HANDLER + "\n\napp = FastAPI()\napp.include_router(router, dependencies=PROTECTED)\n"}, description(BEARER), False),
    ({"deps.py": LIST + "ADMIN = [*PROTECTED]\n", "app.py": "from fastapi import *\nimport deps\napp = FastAPI(dependencies=deps.ADMIN)\n\n\n@app.post('/api/x')\n" + HANDLER}, description(BEARER), False),
    ({"app.py": KEY + "guard = Depends(check_key)\napp = FastAPI()\n\n\n@app.post('/api/x', dependencies=[guard])\n" + HANDLER}, description(BEARER), False),
    ({"app.py": KEY + "guard = Depends(check_key)\napp = FastAPI()\n\n\n@app.post('/api/x')\ndef x(key=guard):\n    return 1\n"}, description(BEARER), False),
    ({"app.py": KEY + "PROTECTED = []\napp = FastAPI()\n\n\n@app.post('/api/x', dependencies=PROTECTED)\n" + HANDLER}, description(BEARER), True),
])
def test_a_description_that_asks_for_a_sign_in(faults, files, said, open_):
    expected = ["wrong_now: The spec says POST /api/x needs authentication"] if open_ else []
    assert about(faults({**files, "openapi.json": said}), expected)
