"""Request and response shapes compared between the layers (roadmap stage 4, third step)."""

import ast
import time

import pytest

import app_audit
import js_data_access
import shapes


def _titles(report, group=None):
    return [f.title for f in report.findings if group is None or f.group == group]


def _models(source):
    return shapes.pydantic_models([("m.py", ast.parse(source))])


def test_pydantic_models_are_read_with_inheritance_and_defaults():
    models = _models(
        "class Base(BaseModel):\n"
        "    id: int\n"
        "class Item(Base):\n"
        "    model_config = {}\n"
        "    name: str\n"
        "    note: Optional[str] = None\n"
        "    tags: List[str] = Field(default_factory=list)\n"
        "    size: int = Field(..., gt=0)\n"
        "    kind: ClassVar[str] = 'x'\n"
        "    _private: int = 0\n"
        "class NotAModel:\n"
        "    name: str\n"
    )
    assert models == {"Base": {"id": True},
                      "Item": {"id": True, "name": True, "note": False, "tags": False, "size": True}}


NAMES = "class Order(BaseModel):\n{0}    user_id: int\n    note: str = ''\n"
CAMEL = {"userId": True, "note": False}


@pytest.mark.parametrize("told, sent, answered", [
    ("    model_config = ConfigDict(alias_generator=to_camel)\n", CAMEL, ["userId", "note"]),
    ("    model_config = ConfigDict(alias_generator=AliasGenerator(to_camel))\n", None, None),
    ("    model_config = {'alias_generator': to_pascal}\n", {"UserId": True, "Note": False}, ["UserId", "Note"]),
    ("    class Config:\n        alias_generator = to_camel\n", CAMEL, ["userId", "note"]),
    ("    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)\n", {"userId": False, "user_id": False, "note": False}, ["userId", "note"]),
    ("    kind: str = Field(alias='type')\n", {"type": True, "user_id": True, "note": False}, ["type", "user_id", "note"]),
    ("    kind: str = Field(validation_alias='in', serialization_alias='out')\n", {"in": True, "user_id": True, "note": False}, ["out", "user_id", "note"]),
    ("    kind: Annotated[str, Field(alias='type')]\n", {"type": True, "user_id": True, "note": False}, ["type", "user_id", "note"]),
    ("    model_config = ConfigDict(alias_generator=our_rule)\n", None, None), ("    model_config = OURS\n", None, None), ("    kind: str = Field(alias=NAME)\n", None, None)])
def test_a_model_may_have_other_names_for_its_fields(told, sent, answered):
    """What a request calls a field, and what a response calls it. None: the source does not say, so nothing is compared."""
    found = _models(NAMES.format(told))["Order"]
    assert found.unknown == (sent is None)
    assert sent is None or (found, found.answered) == (sent, answered)


def test_a_function_of_the_application_may_be_named_like_one_of_pydantic():
    assert _models("def to_camel(name):\n    return name.upper()\n" + NAMES.format("    model_config = ConfigDict(alias_generator=to_camel)\n"))["Order"].unknown


@pytest.mark.parametrize("sent, wrong", [("{ userId: 1 }", []), ("{ user_id: 1 }", ["POST /orders: the frontend does not send `userId`, which the backend requires"])])
def test_a_request_must_use_the_other_name(tmp_path, sent, wrong):
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n" + NAMES.format("    model_config = ConfigDict(alias_generator=to_camel)\n")
                                     + "@app.post('/orders')\ndef add(order: Order): ...\n")
    (tmp_path / "web.js").write_text(f"fetch('/orders', {{ method: 'POST', body: JSON.stringify({sent}) }});\n")
    assert [t for t in _titles(app_audit.audit(app_audit.build_model(str(tmp_path))), "wrong_now") if "does not send" in t] == wrong


def test_a_fastapi_handler_declares_body_query_and_response():
    source = (
        "class Item(BaseModel):\n"
        "    name: str\n"
        "@app.post('/items/{item_id}', response_model=List[Item])\n"
        "def save(item_id: int, item: Item, page: int = 1, q: str = Query(...), token: str = Header(None),\n"
        "         db=Depends(get_db), background: BackgroundTasks = None):\n"
        "    ...\n"
        "@app.post('/raw')\n"
        "async def raw(request: Request): ...\n"
        "@login_required\n"
        "def not_a_route(x: int): ...\n"
    )
    tree = ast.parse(source)
    models = shapes.pydantic_models([("a.py", tree)])
    funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    save = shapes.handler_shape(funcs["save"], "/items/{item_id}", models)
    assert (save.body, save.query, save.response, save.source) == (
        {"name": True}, {"page": False, "q": True}, ["name"], "Item")
    raw = shapes.handler_shape(funcs["raw"], "/raw", models)
    assert raw.body is None and raw.body_open and raw.query is None
    assert shapes.handler_shape(funcs["not_a_route"], "/", models) is None


def test_parameters_say_in_many_ways_where_they_come_from():
    source = (
        "class Item(BaseModel):\n    name: str\n"
        "class Page(BaseModel):\n    page: int\n    size: int = 20\n"
        "class Channel(str, Enum):\n    web = 'web'\n"
        "ItemId = NewType('ItemId', int)\n"
        "Limit = Annotated[int, Query(le=100)]\n"
        "Me = Annotated[User, Depends(current_user)]\n"
        "@app.post('/items')\n"
        "def save(item: Annotated[Item, Body()], me: Me, key: Annotated[str, Header()], channel: Channel, other: ItemId, limit: Limit = 10,\n"
        "         lang: Literal['en', 'de'] = 'en', dry: Annotated[bool, Query()] = False, tasks: BackgroundTasks = None) -> Item: ...\n"
        "@app.get('/items')\n"
        "def find(page: Annotated[Page, Query()], me: Me) -> List[Item]: ...\n"
        "@app.put('/items')\n"
        "def nested(item: Item = Body(embed=True)) -> dict: ...\n"
        "@app.delete('/items')\n"
        "def unknown(item: Thing) -> Item: ...\n")
    trees = [("a.py", ast.parse(source))]
    known = shapes.pydantic_models(trees), shapes.type_aliases(trees), shapes.simple_types(trees)
    funcs = {n.name: n for n in ast.walk(trees[0][1]) if isinstance(n, ast.FunctionDef)}
    read = {name: shapes.handler_shape(func, "/items", *known) for name, func in funcs.items()}
    assert (read["save"].body, read["save"].hidden, read["save"].response) == ({"name": True}, set(), ["name"])
    assert read["save"].query == {"channel": True, "other": True, "limit": False, "lang": False, "dry": False}
    assert (read["find"].query, read["find"].body, read["find"].response) == ({"page": True, "size": False}, None, ["name"])
    assert read["nested"].hidden == {"body", "response"} and read["unknown"].hidden == {"body"}


def _sent(call):
    source = f"const save = (title, price) => {call};\n"
    return shapes.call_shape(source, source.index("=> ") + 3, "/items", "post" if call.startswith("axios.post") else
                             "get" if call.startswith("axios") else "")


@pytest.mark.parametrize("call, body, query, hidden", [
    ("fetch('/items', { method: 'POST', body: JSON.stringify({ title, ...(note && { note }) }) })", {"title": True}, None, {"body"}),
    ("axios.post('/items', { title, price },)", {"title": True, "price": True}, None, set()),
    ("axios.post('/items', { title }, { headers })", {"title": True}, None, set()),
    ("axios.post('/items', data)", None, None, {"body"}),
    ("axios.post('/items', null, { params: { page: 1 } })", None, {"page": True}, set()),
    ("axios.get('/items', { params: { page, size: 20 } })", None, {"page": True, "size": True}, set()),
    ("axios.get('/items', { params: { page, ...filters } })", None, {"page": True}, {"query"}),
    ("axios.get('/items', { params })", None, None, {"query"}),
    ("axios.get('/items', options)", None, None, {"query", "body"}),
    ("axios.get('/items',)", None, None, set()),
    ("fetch('/items?' + parameters)", None, None, {"query"}),
    ("fetch('/items', { method: 'POST', body: form })", None, None, {"body"}),
])
def test_what_a_request_sends_and_what_nobody_can_see(call, body, query, hidden):
    shape = _sent(call)
    assert (shape.body, shape.query, shape.hidden) == (body, query, hidden)


@pytest.mark.parametrize("above, declared, type_", [
    # The argument of another function above goes by the same name.
    ("(data: Login) => send(data);", "const add = (data: NewItem) =>", "NewItem"),
    ("(data: Login) => send(data);", "const add = (id: number, data?: NewItem): Promise<Item> =>", "NewItem"),
    ("(data: Login) => send(data);", "const add = (data: NewItem = {}) =>", "NewItem"),
    ("(data: Login) => send(data);", "const data: NewItem = { title };", "NewItem"),
    ("(data: Login) => send(data);", "function add(data: NewItem) { if (!data) { return; } check(data); return", "NewItem"),
    ("(data: Login) => send(data);", "function add(data: NewItem) { if (data === null) { return; } check(data); return", "NewItem"),
    *[("(data: Login) => send(data);", declared, "") for declared in (
        "const add = (data: Omit<Item, 'id'>) =>", "const add = (data: Login & { title: string }) =>", "const add = (data: { title: string }) =>",
        "const add = (data: NewItem[]) =>", "const add = (data: NewItem | null) =>", "const add = (data) =>", "const add = data =>", "const add = ({ data }) =>",
        "const add = (id, data, more): Promise<Item> =>", "function add(id, data) { return", "const { data, error } = await read();", "const data = await read();")],
])
def test_the_type_of_what_is_sent_is_the_one_of_this_function(above, declared, type_):
    source = f"export const login = {above}\nexport {declared} axios.post('/items', data);\n"
    assert shapes.call_shape(source, source.index("axios.post"), "/items", "post").body_type == type_


def test_frontend_bodies_are_read_from_literals_and_typescript_types():
    source = (
        "interface NewItem { name: string; note?: string; 'unit-price': number }\n"
        "type Patch = { name?: string } & Other\n"
        "export const a = (name) => fetch('/items?page=1&q=${q}', {\n"
        "  method: 'POST', body: JSON.stringify({ name, nested: { deep: 1 }, 'quoted-key': [1, 2], fn() {} }) })\n"
        "export const b = (item: NewItem) => axios.post('/items', item)\n"
        "export const c = (rest) => axios.put('/items/1', { ...rest, name: 'x' })\n"
        "export const d = (body) => fetch('/items', { method: 'POST', body: JSON.stringify(body) })\n"
        "export const e = (p: Patch) => fetch('/items/1', { method: 'PATCH', body: JSON.stringify(p) })\n"
    )
    calls = app_audit.js_calls(source, "api.ts")
    shapes.resolve_body_types([c.shape for c in calls], shapes.ts_types(source))
    by = {(c.method, c.path.split("?")[0]): c.shape for c in calls}
    posts = [c.shape for c in calls if c.method == "POST"]   # fetch calls first (a, d), then axios (b)
    assert posts[0].body == {"name": True, "nested": True, "quoted-key": True, "fn": True}
    assert posts[0].query == {"page": True, "q": True}
    assert posts[2].body == {"name": True, "note": False, "unit-price": True} and not posts[2].body_open
    assert posts[1].body is None, "a body passed as an untyped variable is unknown, not empty"
    put = by[("PUT", "/items/1")]
    assert put.body == {"name": True} and put.body_open
    patch = by[("PATCH", "/items/1")]
    assert patch.body == {"name": False} and patch.body_open, "an intersection type may carry more fields"


def test_spec_shapes_follow_references():
    spec = {
        "components": {"schemas": {
            "Base": {"type": "object", "required": ["id"], "properties": {"id": {}}},
            "Item": {"allOf": [{"$ref": "#/components/schemas/Base"},
                               {"type": "object", "properties": {"name": {}}}]},
        }},
    }
    operation = {
        "parameters": [{"name": "q", "in": "query", "required": True}, {"name": "id", "in": "path"}],
        "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Item"}}}},
        "responses": {"200": {"content": {"application/json": {
            "schema": {"type": "array", "items": {"$ref": "#/components/schemas/Base"}}}}}},
    }
    shape = shapes.operation_shape(operation, {"parameters": [{"name": "page", "in": "query"}]}, spec)
    assert shape.body == {"id": True, "name": False}
    assert shape.query == {"page": False, "q": True} and shape.response == ["id"]
    assert shapes.operation_shape({"responses": {}}, {}, {}).body is None


BACKEND = (
    "class NewItem(BaseModel):\n"
    "    name: str\n"
    "    price: float\n"
    "    note: Optional[str] = None\n"
    "@app.post('/items')\n"
    "def add(item: NewItem, user=Depends(current_user)): ...\n"
    "@app.get('/items')\n"
    "def listing(page: int = 1, user=Depends(current_user)): ...\n"
)


def _report(tmp_path, frontend, backend=BACKEND):
    (tmp_path / "app.py").write_text(backend)
    (tmp_path / "api.ts").write_text(frontend)
    return app_audit.audit(app_audit.build_model(str(tmp_path)))


def test_a_frontend_that_agrees_with_the_backend_is_clean(tmp_path):
    report = _report(tmp_path,
        "interface NewItem { name: string; price: number; note?: string }\n"
        "export const add = (item: NewItem) => fetch('/items', { method: 'POST', body: JSON.stringify(item) })\n"
        "export const list = () => fetch('/items?page=2')\n"
        "export const quick = (name) => axios.post('/items', { name, price: 1 })\n")
    assert _titles(report) == []


def test_missing_and_unknown_fields_between_frontend_and_backend(tmp_path):
    report = _report(tmp_path,
        "export const add = (name) => fetch('/items', { method: 'POST', body: JSON.stringify({ name, colour: 'red' }) })\n"
        "export const list = () => fetch('/items?page=2&limit=5')\n")
    assert _titles(report, "wrong_now") == ["POST /items: the frontend does not send `price`, which the backend requires"]
    assert _titles(report, "likely") == [
        "POST /items: the frontend sends `colour`, which the backend does not accept",
        "GET /items: the frontend sends the query parameter `limit`, which the backend does not read",
    ]


def test_unknown_shapes_are_never_compared(tmp_path):
    # A spread, an untyped variable, a raw-request handler and a Flask route: nothing can be said.
    backend = BACKEND + (
        "@app.post('/raw')\n"
        "async def raw(request: Request, user=Depends(current_user)): ...\n"
        "@bp.route('/flask', methods=['POST'])\n"
        "@login_required\n"
        "def flask_view(): ...\n")
    report = _report(tmp_path,
        "export const a = (rest) => fetch('/items', { method: 'POST', body: JSON.stringify({ ...rest }) })\n"
        "export const b = (body) => fetch('/items', { method: 'POST', body: JSON.stringify(body) })\n"
        "export const c = () => fetch('/raw', { method: 'POST', body: JSON.stringify({ anything: 1 }) })\n"
        "export const d = () => fetch('/flask', { method: 'POST', body: JSON.stringify({ anything: 1 }) })\n"
        "export const e = () => fetch('/items')\n", backend)
    assert _titles(report) == []


def test_spec_and_backend_disagreements(tmp_path):
    (tmp_path / "openapi.yaml").write_text(
        "openapi: 3.0.0\n"
        "paths:\n"
        "  /items:\n"
        "    post:\n"
        "      requestBody:\n"
        "        content:\n"
        "          application/json:\n"
        "            schema:\n"
        "              type: object\n"
        "              required: [name]\n"
        "              properties: {name: {}, note: {}, colour: {}}\n"
        "      responses: {'201': {description: ok}}\n"
        "    get:\n"
        "      parameters:\n"
        "        - {name: page, in: query}\n"
        "        - {name: sort, in: query}\n"
        "      responses: {'200': {description: ok}}\n")
    report = _report(tmp_path, "", BACKEND.replace("price: float", "price: float\n    name2: str = ''"))
    assert _titles(report, "wrong_now") == ["POST /items: the backend requires `price`, which the spec does not list"]
    assert _titles(report, "likely") == [
        "GET /items: the spec lists the query parameter `sort`, which the backend does not read",
        "POST /items: the spec lists `colour`, which the backend does not accept",
    ]


def test_a_bracket_in_the_words_of_a_page_is_not_code():
    source = "show(() => { return <p>No orders yet :(</p>; }, { price });\nshow(1);"
    assert shapes._balanced(source, 4) == source.splitlines()[0][4:-1]


@pytest.mark.parametrize("answer, fields", [
    ("Page[Order]", ["items", "total"]), ("Order", ["price"]), ("List[Order]", ["price"]), ("Optional[Order]", ["price"]),
    ("Union[Order, Page]", None), ("Order | dict", None)])
def test_the_model_a_route_answers_with(answer, fields):
    source = ("class Order(BaseModel):\n    price: int\n\n\nclass Page(BaseModel, Generic[T]):\n    items: List[T]\n    total: int\n\n\n"
              f"@app.get('/orders')\ndef orders() -> {answer}:\n    return []\n")
    tree = ast.parse(source)
    shape = shapes.handler_shape(tree.body[-1], "/orders", shapes.pydantic_models([("app.py", tree)]))
    assert shape.response == fields and ("response" in shape.hidden) == (fields is None)


@pytest.mark.parametrize("address, missing", [("'/find?page=1'", True), ("'/find?page=1&' + more", False), ("`/find?page=1&${more}`", False)])
def test_a_parameter_is_missing_only_if_the_whole_query_is_written_out(tmp_path, address, missing):
    backend = BACKEND + "\n\n@app.get('/find')\ndef find(q: str, page: int = 1):\n    return []\n"
    report = _report(tmp_path, f"export const find = (more) => fetch({address})\n", backend)
    title = "GET /find: the frontend does not send the query parameter `q`, which the backend requires"
    assert (title in _titles(report, "wrong_now")) == missing


@pytest.mark.parametrize("words", [
    "Choose a picture (image/*)", "Choose a file, */* is allowed", "Press ` to choose", "Don't need it?", "5' wide", "l'été n'est pas", "under /orders/*", "a ) b ] c }", "50 / 2",
])
def test_the_words_of_a_page_are_not_code(words):
    page = (f"<p>{words}</p> <button onClick={{() => fetch(`/api/orders/${{id}}`, {{ method: 'DELETE' }})}}>Remove</button>\n"
            "/* then *//* the other */ const add = (title) => fetch('/api/orders', { method: 'POST' }); // ask 'them'\n")
    calls = app_audit.js_calls(shapes.script(page).code, "Orders.jsx")
    assert [(c.method, c.path) for c in calls] == [("DELETE", "/api/orders/${id}"), ("POST", "/api/orders")]


@pytest.mark.parametrize("quote", ["'", '"'])
def test_a_quote_behind_a_value_is_part_of_the_words(quote):
    """In a text inside another one the reader sees code, and a quote right behind a value would open a text there."""
    page = (f"const list = (orders) => `<ul>${{orders.map((o) => `<li>${{o.customer}}{quote}s order</li>`).join('')}}</ul>`;\n"
            "export const remove = (id) => fetch(`/api/orders/${id}`, { method: 'DELETE' });\n")
    calls = app_audit.js_calls(shapes.script(page).code, "orders.js")
    assert [(c.method, c.path) for c in calls] == [("DELETE", "/api/orders/${id}")]


@pytest.mark.parametrize("line, texts", [
    ("return'a'", ["a"]), ("case'a':", ["a"]), ("import a from'b';", ["b"]), ("x = {'a':1, \"b\":'c'}", ["a", "b", "c"]), ("sql`SELECT 1`; css `b`", ["SELECT 1", "b"]),
    ("the users' list 'a'", ["a"]), ("a /* never closed f('b')", ["b"]), ("/**/f('a')", ["a"]), ("/*/ 'a' */ f('b')", ["b"]),
])
def test_where_a_text_begins(line, texts):
    script = shapes.script(line)
    assert [line[begin:end].strip("'\"`") for begin, end in script.texts] == texts


@pytest.mark.parametrize("expression, whole, texts", [
    ("'/orders/' + id + '/items'", "/orders/${id}/items", ["/orders/", "/items"]),
    ("'/orders/' + 'open/' + id", "/orders/open/${id}", ["/orders/open/"]),
    ("'/orders/' + order.id.toString()", "/orders/${id}", ["/orders/"]),
    ("'/orders?page=' + page + '&size=' + size", "/orders?page=${page}&size=${size}", ["/orders?page=", "&size="]),
    ("'/orders' + query + '&size=' + size", "/orders${query}", ["/orders"]),       # nobody knows what stands behind it
    ("BASE + '/orders'", "", []),
])
def test_an_address_put_together_with_a_plus(expression, whole, texts):
    assert shapes.address_of(expression) == (whole, texts)


@pytest.mark.parametrize("text", ["(" * 60000 + "}" * 60000, "([{" * 30000 + ")" * 30000, "x /* y " * 30000, "a'" * 60000, "a ` b " * 60001, "\n" * 200000, "a" * 200000])
def test_a_long_file_is_read_at_once(text):
    begin = time.time()
    code = shapes.script(text).code
    app_audit.js_clients([("a.js", code)])
    app_audit.js_calls(code, "a.js")
    js_data_access.index_functions([("a.js", code)])
    assert time.time() - begin < 20
