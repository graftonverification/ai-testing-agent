"""The ways people really write a repair, and the ways a fault really goes out of sight.

Each case is one change to a small application. A repair must end as fixed, whatever stands beside it;
a fault that is still there must never. Most of these were once judged wrongly."""

import pytest

import app_audit
import audit_diff

FASTAPI = ("from fastapi import Depends, FastAPI\nfrom pydantic import BaseModel\n\napp = FastAPI()\n\n\n"
           "class NewOrder(BaseModel):\n    title: str\n    price: int\n%s\n\n")
FLASK = "from flask import Flask, session\n\napp = Flask(__name__)\n\n\n"
EXPRESS = "const app = require('express')();\nconst db = require('./db');\n"
SCHEMA = "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, title TEXT);\n"
OPENAPI = "openapi: 3.0.3\ninfo: {title: Orders, version: '1'}\n"

NO_PRICE = "POST /api/orders: the frontend does not send `price`, which the backend requires"
NO_ROUTE = "The frontend calls GET /api/me/orders, which no backend route defines"
NO_COLUMN = "The code uses column `orders.customer`, which the table does not have"
NO_OWNER = "GET /api/orders/:id reads `orders` without checking who owns the row"
NO_CHECK = "POST /api/orders changes data and shows no access check"
NOT_IN_SPEC = "POST /api/orders: the backend requires `price`, which the spec does not list"
NO_QUERY = "GET /api/search: the frontend does not send the query parameter `q`, which the backend requires"


@pytest.fixture
def compare(tmp_path):
    def look(files, name):
        for file, text in files.items():
            (tmp_path / name / file).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name / file).write_text(text)
        return app_audit.audit(app_audit.build_model(str(tmp_path / name)))

    def run(before, after):
        return audit_diff.compare(look(after, "after"), audit_diff.load(audit_diff.to_json(look(before, "before"))))

    return run


def _titles(findings):
    return [f["title"] for f in findings]


def _backend(parameters="", more="", head=""):
    """POST /api/orders takes a title and a price."""
    return FASTAPI % head + f"@app.post('/api/orders')\ndef add(order: NewOrder, user=Depends(current_user){parameters}):\n    return {{}}\n{more}"


def _send(body, top="", more="", call="fetch('/api/orders', { method: 'POST', body: JSON.stringify(%s) })"):
    return {"app.py": _backend(), "web.ts": f"{top}export const add = (title, price) => {call % body};\n{more}"}


LISTS = FASTAPI % "" + "@app.get('/api/orders')\ndef orders(user=Depends(current_user)):\n    return []\n"


def _asks(line):
    return {"app.py": LISTS, "menu.tsx": line + "\n"}


def _js(statement, top=""):
    return {"schema.sql": SCHEMA, "app.js": f"{EXPRESS}{top}app.get('/orders', requireAuth, async (req, res) => {{\n  {statement}\n}});\n"}


def _py(lines, top=""):
    body = "".join(f"    {line}\n" for line in lines.splitlines())
    return {"schema.sql": SCHEMA, "app.py": f"{FLASK}{top}@app.route('/orders')\n@login_required\ndef orders():\n    user = session['user']\n{body}"}


def _one(body, top=""):
    return {"schema.sql": SCHEMA, "app.js": f"{EXPRESS}{top}app.get('/api/orders/:id', requireAuth, async (req, res) => {{\n{body}\n}});\n"}


ROW = "  const row = await db.query('SELECT id, title FROM orders WHERE id = $1', [req.params.id]);\n  res.json(row);"
OWN_ROW = ROW.replace("id = $1'", "id = $1 AND user_id = $2'").replace("params.id]", "params.id, req.user.id]")
WRONG = "SELECT id FROM orders WHERE customer = %s"
RIGHT = "SELECT id FROM orders WHERE user_id = %s"
PLAIN = "return db.execute('%s', (user,)).fetchall()"
SEARCH = {"app.py": FASTAPI % "" + "@app.get('/api/search')\ndef search(q: str, user=Depends(current_user)):\n    return []\n"}


def _search(call):
    return {**SEARCH, "web.js": f"export const search = (q) => {call};\n"}


def _purge(body):
    """Beside a route that goes on reading the database: with none left, the whole layer would be missing."""
    return {"schema.sql": SCHEMA, "app.py": (
        f"{FLASK}@app.route('/purge')\n@login_required\ndef purge():\n    {body}\n\n\n"
        "@app.route('/titles')\n@login_required\ndef titles():\n    return db.execute('SELECT title FROM orders').fetchall()\n")}


TITLES = "app.get('/titles', requireAuth, async (req, res) => { res.json(await db.query('SELECT title FROM orders')); });\n"


def _in(spaces, text):
    return "".join(" " * spaces + line + "\n" for line in text.splitlines())


def _spec(properties, response="{description: ok}"):
    return {"app.py": _backend(), "openapi.yaml": (
        f"{OPENAPI}paths:\n  /api/orders:\n    post:\n      requestBody:\n        content:\n          application/json:\n"
        f"            schema: {{type: object, required: [title], properties: {{{properties}}}}}\n      responses: {{'200': {response}}}\n")}


ROUTER = ("from fastapi import APIRouter, Depends\n\nrouter = APIRouter(prefix='/orders', tags=['orders'])\n\n\n@router.get('')\ndef orders(user=Depends(current_user)):\n"
          "    return []\n\n\n@router.post('')\ndef add(%s):\n    return {}\n")
BLUEPRINT = ("from flask import Blueprint\n\nbp = Blueprint('orders', __name__, url_prefix='/api/orders')\n\n\n@bp.route('')\n@login_required\ndef orders():\n    return []\n\n\n"
             "@bp.route('', methods=['POST'])\n@login_required\ndef add():\n    return {}\n")
PAGE = ("export function Upload() {\n  return (\n    <form>\n      <p>Choose a picture</p>\n      <button onClick={() => fetch('/api/me/orders')}>Mine</button>\n    </form>\n  );\n}\n"
        "export const all = () => fetch('/api/orders');\n")
INVOICES = "CREATE TABLE invoices (id INTEGER PRIMARY KEY, user_id INTEGER);\n"
NO_INVOICES = "The code uses table `invoices`, which the database does not define"


def _invoices(schema):
    return {**_py(PLAIN % RIGHT.replace("orders", "invoices")), "schema.sql": schema}


REPAIRED = {
    # The application is split into files, and the check is added in the same change.
    "split into routers": (
        {"api/main.py": LISTS + "\n\n@app.post('/api/orders')\ndef add():\n    return {}\n"},
        {"api/main.py": "from fastapi import FastAPI\n\nfrom .routers import orders\n\napp = FastAPI()\napp.include_router(orders.router, prefix='/api')\n",
         "api/routers/orders.py": ROUTER % "user=Depends(current_user)"}, NO_CHECK),
    "split into blueprints": (
        {"shop/app.py": FLASK + "@app.route('/api/orders')\n@login_required\ndef orders():\n    return []\n\n\n@app.route('/api/orders', methods=['POST'])\ndef add():\n    return {}\n"},
        {"shop/app.py": "from flask import Flask\n\nfrom .orders import bp\n\napp = Flask(__name__)\napp.register_blueprint(bp)\n", "shop/orders.py": BLUEPRINT}, NO_CHECK),
    # Words that look like code, beside the repair.
    **{f"the page says: {words}": (
        {"app.py": LISTS, "Upload.jsx": PAGE}, {"app.py": LISTS, "Upload.jsx": PAGE.replace("a picture", words).replace("/api/me/orders", "/api/orders")}, NO_ROUTE)
       for words in ("a picture (image/*)", "a file, */* is allowed", "or press ` for help", "one you don't need")},
    **{f"the table added under the note {note}": (_invoices(SCHEMA), _invoices(schema), NO_INVOICES) for note, schema in {
        "-- Down payments": SCHEMA + "\n-- Down payments and what is still owed\n" + INVOICES,
        "-- Rollback: DROP TABLE": "-- Rollback: DROP TABLE invoices;\n" + INVOICES + SCHEMA,
        "--rollback of Liquibase": "--liquibase formatted sql\n\n--changeset anna:1\n" + SCHEMA + "--rollback DROP TABLE orders;\n\n--changeset anna:2\n" + INVOICES}.items()},
    # The request goes another way.
    "the address of the client moves into its base": (
        _send("{ title }", top="const http = axios.create();\n", call="http.post('/api/orders', %s)"),
        _send("{ title, price }", top="const http = axios.create({ baseURL: '/api' });\n", call="http.post('/orders', %s)"), NO_PRICE),
    "a request to another server beside it": (
        _asks("fetch('/api/me/orders');"), _asks("fetch('/api/orders');\nfetch('https://api.github.com/user/repos');"), NO_ROUTE),
    "a query put behind the address": (_asks("fetch('/api/me/orders');"), _asks("fetch('/api/orders' + query);"), NO_ROUTE),
    # Something else says a word of the address.
    "a link to a page of that name": (_asks("fetch('/api/me/orders');"), _asks("fetch('/api/orders');\nconst menu = <Link to=\"/orders\">Orders</Link>;"), NO_ROUTE),
    "then the page is opened": (_asks("fetch('/api/me/orders');"), _asks("fetch('/api/orders');\nrouter.push('/orders');"), NO_ROUTE),
    "a menu with a page of that name": (_asks("fetch('/api/me/orders');"), _asks("fetch('/api/orders');\nconst MENU = ['/orders'];"), NO_ROUTE),
    "a key of a cache": (_asks("fetch('/api/me/orders');"), _asks("useQuery({ queryKey: ['orders'], queryFn: () => fetch('/api/orders') });"), NO_ROUTE),
    "the address with a type": (_asks("axios.get<Order[]>('/api/me/orders');"), _asks("axios.get<Order[]>('/api/orders');"), NO_ROUTE),
    "a new address from the settings in another file": (
        _asks("fetch('/api/me/orders');"),
        {**_asks("fetch('/api/orders');"), "version.js": "export const version = () => fetch(API + '/version');\n"}, NO_ROUTE),
    "a new address from the settings beside it": (_send("{ title }"), _send("{ title, price }", more="export const version = () => fetch(API + '/version');\n"), NO_PRICE),
    # The object that is sent.
    "a comment in the object": (_send("{ title }"), _send("{\n  title, // the buyer's words\n  price, /* in cents */\n}"), NO_PRICE),
    "a field that is sent sometimes": (_send("{ title }"), _send("{ title, price, ...(note && { note }) }"), NO_PRICE),
    "other fields first": (_send("{ title }"), _send("{ ...draft, title, price }"), NO_PRICE),
    "a post with a type": (_send("{ title }"), _send("{ title, price }", call="axios.post<Order>('/api/orders', %s)"), NO_PRICE),
    "the helper that shows what it sends": (
        {**_send("{ title, price }"), "quick.ts": "export const quick = (title) => fetch('/api/orders', { method: 'POST', body: JSON.stringify({ title }) });\n"},
        {**_send("{ title, price }"), "quick.ts": "export const quick = (title) => add(title, 0);\n"}, NO_PRICE),
    # The handler that takes it.
    **{f"the backend no longer needs it, and takes {parameter}": (
        _send("{ title }"),
        {**_send("{ title }"), "app.py": _backend(f", {parameter}", head=head).replace("price: int", "price: int = 0")}, NO_PRICE)
       for parameter, head in (("dry_run: Annotated[bool, Query()] = False", ""), ("owner: Annotated[User, Depends(current_user)] = None", ""),
                               ("lang: Literal['en', 'de'] = 'en'", ""), ("tasks: BackgroundTasks = None", ""),
                               ("channel: Channel = Channel.web", "\n\nclass Channel(str, Enum):\n    web = 'web'\n"))},
    "the request is taken out, and the list gets a query": (
        {"app.py": LISTS, "web.ts": "export const all = () => fetch('/api/orders');\nexport const hide = (id) => fetch(`/api/orders/${id}/hide`, { method: 'POST' });\n"},
        {"app.py": LISTS, "web.ts": "export const all = (query) => fetch(`/api/orders${query}`);\n"},
        "The frontend calls POST /api/orders/{id}/hide, which no backend route defines"),
    # The query.
    "a comma after the last argument": (_search("axios.get(`/api/search?term=${q}`)"), _search("axios.get(\n  `/api/search?q=${q}`,\n)"), NO_QUERY),
    "the query as parameters of axios": (_search("axios.get(`/api/search?term=${q}`)"), _search("axios.get('/api/search', { params: { q } })"), NO_QUERY),
    # The statement.
    "other statements beside it, Python": (_py(PLAIN % WRONG), _py("db.execute('PRAGMA foreign_keys = ON')\ndb.execute('BEGIN')\n" + PLAIN % RIGHT), NO_COLUMN),
    "a statement in two steps": (_py(PLAIN % WRONG), _py(PLAIN % f"WITH mine AS ({RIGHT}) SELECT id FROM mine"), NO_COLUMN),
    "the find of an array": (
        {**_js(f"res.json(await db.query('{WRONG}', [req.user.id]));"), "a.js": "function find(id) {\n  return db.query('SELECT id FROM orders WHERE id = $1', [id]);\n}\n",
         "b.js": "function find(id) {\n  return cache[id];\n}\n"},
        {**_js(f"const rows = await db.query('{RIGHT}', [req.user.id]);\n  res.json(rows.find((row) => row.id > 0));"),
         "a.js": "function find(id) {\n  return db.query('SELECT id FROM orders WHERE id = $1', [id]);\n}\n", "b.js": "function find(id) {\n  return cache[id];\n}\n"}, NO_COLUMN),
    "the column added by a migration": (_py(PLAIN % WRONG), {**_py(PLAIN % WRONG), "migrations/002.sql": "ALTER TABLE orders ADD COLUMN customer INTEGER;\n"}, NO_COLUMN),
    "rows of another table under the old name": tuple(
        {**_py(lines), "schema.sql": SCHEMA + "CREATE TABLE purchases (id INTEGER PRIMARY KEY, user_id INTEGER);\n"}
        for lines in (PLAIN % WRONG, "orders = " + PLAIN[len("return "):] % RIGHT.replace("orders", "purchases") + "\nreturn orders")) + (NO_COLUMN,),
    # The access check.
    "an owner check under a comment with an apostrophe": (_one(ROW), _one("  // Only the owner's row may be read.\n" + OWN_ROW), NO_OWNER),
    "a check, and a new route with an address from the settings": (
        {"app.py": _backend().replace(", user=Depends(current_user)", "")},
        {"app.py": _backend(more="\n\n@app.get(f'{settings.PREFIX}/version')\ndef version():\n    return {}\n")}, NO_CHECK),
    # The database is not asked any more.
    **{f"nothing is changed any more, only {now}": (
        _purge("db.execute('DELETE FROM orders')\n    return {}"), _purge(now),
        "GET /purge changes `orders`") for now in ("return redirect(url_for('orders'))", "abort(410)", "return render_template('orders.html')")},
    "the page only shows a form now": (
        _js("await db.query('DELETE FROM orders'); res.json({});", TITLES), _js("res.render('orders', { title: 'Your orders' });", TITLES),
        "GET /orders changes `orders`"),
    # The spec.
    "the field added to the spec, and a tag with a word of the address": (
        _spec("title: {type: string}"), {**_spec("title: {type: string}, price: {type: integer}"), "names.py": "TAGS = ['orders']\n"}, NOT_IN_SPEC),
}


@pytest.mark.parametrize("case", REPAIRED)
def test_a_repair_is_seen_whatever_stands_beside_it(compare, case):
    before, after, title = REPAIRED[case]
    change = compare(before, after)
    assert title in _titles(change.fixed), (_titles(change.gone), change.not_examined)
    assert change.gone == [] and change.not_examined == [] and change.ok


LONG = "".join(f"  if (req.query.option{i} === 'yes') {{ options.push('option {i}'); }}\n" for i in range(80))
FLASK_SQL = ("from flask_sqlalchemy import SQLAlchemy\n\ndb = SQLAlchemy()\n\n\nclass Order(db.Model):\n    __tablename__ = 'orders'\n"
             "    id = db.Column(db.Integer, primary_key=True)\n    user_id = db.Column(db.Integer)\n\n\n")


def _orm(read):
    return {"app.py": f"{FLASK}{FLASK_SQL}@app.route('/api/orders/<int:order_id>')\n@login_required\ndef one(order_id):\n    return {read}\n"}


ORM_OWNER = "GET /api/orders/<int:order_id> reads `orders` without checking who owns the row"
STILL_SEEN = {
    "only a comment with an apostrophe is new": (_one(ROW), _one("  // Only the owner's row may be read.\n" + ROW.replace("id, title", "id, title, user_id")), NO_OWNER),
    "the handler grew": (_one(ROW), _one(LONG + ROW), NO_OWNER),
    "small letters, in a variable": (
        _py(PLAIN % WRONG.lower()), _py("mine = '" + WRONG.lower().replace("id from", "id, title from") + "'\nreturn db.execute(mine, (user,)).fetchall()"), NO_COLUMN),
    **{f"the model asked by {read}": (_orm("db.session.get(Order, order_id)"), _orm(read), ORM_OWNER)
       for read in ("Order.query.get_or_404(order_id)", "Order.query.filter_by(id=order_id).first_or_404()", "db.get_or_404(Order, order_id)",
                    "db.session.query(Order).filter(Order.id == order_id).one()")},
    "a statement in pieces": (
        _js(f"res.json(await db.query('{WRONG}', [req.user.id]));"),
        _js("res.json(await db.query('SELECT id ' +\n    'FROM orders ' +\n    'WHERE customer = %s', [req.user.id]));"), NO_COLUMN),
    "an axios instance with a base address": (
        _send("{ title }"), _send("{ title }", top="const http = axios.create({ baseURL: '/api' });\n", call="http.post('/orders', %s)"), NO_PRICE),
    "a second file that asks for the same and is read first": (
        _asks("fetch('/api/me/orders');"), {**_asks("fetch('/api/me/orders');"), "about.js": "export const mine = () => fetch('/api/me/orders');\n"}, NO_ROUTE),
    **{f"the base address of the client is {base} now": (
        _send("{ title }", top="const http = axios.create({ baseURL: '/api' });\n", call="http.post('/orders', %s)"),
        _send("{ title }", top=f"const http = axios.create({{ baseURL: {base} }});\n", call="http.post('/orders', %s)"), NO_PRICE)
       for base in ("import.meta.env.VITE_API_URL", "process.env.API_URL || '/api'")},
    "another file, and the base address of the client in the settings": (
        _send("{ title }", top="const http = axios.create({ baseURL: '/api' });\n", call="http.post('/orders', %s)"),
        {"app.py": _backend(), "orders.ts": "const http = axios.create({ baseURL: API });\nexport const add = (title) => http.post('/orders', { title });\n"}, NO_PRICE),
    "a file with another name": (
        {**_asks("fetch('/api/orders');"), "load.js": "export const load = (page) => fetch(page.address);\n"},
        {**_asks("fetch('/api/orders');"), "read.js": "export const load = (page) => fetch(page.address);\n"},
        "A frontend request that is put together at run time"),
}


@pytest.mark.parametrize("case", STILL_SEEN)
def test_a_fault_that_is_written_in_another_way_is_still_the_same(compare, case):
    before, after, title = STILL_SEEN[case]
    change = compare(before, after)
    assert title not in _titles(change.fixed) + _titles(change.new) + _titles(change.gone) and sum(change.unchanged.values()) >= 1


NO_DELETE = "The frontend calls DELETE /api/orders/{id}, which no backend route defines"
DELETES = "export const all = () => fetch('/api/orders');\n%sexport const remove = (id%s) => fetch(%s, %s);\n"
MAY_BE = "An address that can be `/api/orders/{id}` stands in `web.ts`"
ONE_ORDER = "\n\n@app.get('/api/orders/{order_id}')\ndef order(order_id: int, user=Depends(current_user)):\n    return {}\n"
NO_TERM = "GET /api/search: the frontend sends the query parameter `term`, which the backend does not read"


def _deletes(address, options, top="", more=""):
    return {"app.py": LISTS, "web.ts": DELETES % (top, more, address, options)}


OUT_OF_SIGHT = {
    **{f"the method given as {options}": (_deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"), _deletes("`/api/orders/${id}`", options, top, more), NO_DELETE, MAY_BE)
       for options, top, more in (("REMOVE", "const REMOVE = { method: 'DELETE' };\n", ""), ("{ method }", "", ", method = 'DELETE'"),
                                  ("{ method: hard ? 'DELETE' : 'GET' }", "", ", hard"))},
    "the method out of sight, and another method has a route": (
        {**_deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"), "app.py": LISTS + ONE_ORDER},
        {**_deletes("`/api/orders/${id}`", "{ method }", more=", method = 'DELETE'"), "app.py": LISTS + ONE_ORDER}, NO_DELETE, MAY_BE),
    "the method out of sight, and more behind the address": (
        _deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"), _deletes("`/api/orders/${id}${rest}`", "options", more=", rest, options"), NO_DELETE, MAY_BE),
    "the query put behind the address as a whole": (
        _search("fetch(`/api/search?q=${q}&term=1`)"), _search("fetch(`/api/search${query(q)}`)"), NO_TERM, "The query of GET /api/search"),
    "the address made by a function in the same file": (
        _deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"),
        _deletes("orderUrl(id)", "{ method: 'DELETE' }", top="const orderUrl = (id) => `/api/orders/${id}`;\n"), NO_DELETE, MAY_BE),
    "the rest of the address in a variable": (
        {**_deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"), "keys.py": FLASK + "@app.delete('/api/orders')\n@login_required\ndef none(): ...\n"},
        {**_deletes("'/api/orders' + rest", "{ method: 'DELETE' }", more=", rest = `/${id}`"), "keys.py": FLASK + "@app.delete('/api/orders')\n@login_required\ndef none(): ...\n"},
        NO_DELETE, MAY_BE),
    "a client with a base address from the settings": (
        _deletes("`/api/orders/${id}`", "{ method: 'DELETE' }"),
        {"app.py": LISTS, "web.ts": "const http = axios.create({ baseURL: API });\nexport const all = () => http.get('/api/orders');\nexport const remove = (id) => http.delete(`/api/orders/${id}`);\n"},
        NO_DELETE, MAY_BE),
    "the conditions of a statement in a list": (
        _py(PLAIN % WRONG), _py("where = ['customer = %s']\nreturn db.execute('SELECT id FROM orders WHERE ' + ' AND '.join(where), (user,)).fetchall()"),
        NO_COLUMN, "1 more place(s) in the backend"),
    "the fields of a statement in a constant": (
        _js(f"res.json(await db.query('{WRONG}', [req.user.id]));"),
        _js("res.json(await db.query('SELECT ' + FIELDS + ' FROM orders WHERE customer = %s', [req.user.id]));", top="const FIELDS = 'id, title';\n"),
        NO_COLUMN, "1 more place(s) in the backend"),
    **{f"the statement in a constant, run by {run}": (
        _js(f"res.json(await db.query('{WRONG}', [req.user.id]));"),
        _js(f"res.json(await {run});", top=f"const MINE = '{WRONG.replace('id FROM', 'id, title FROM')}';\n"), NO_COLUMN, "1 more place(s) in the backend")
       for run in ("db.query(MINE, [req.user.id])", "db.prepare(MINE).all(req.user.id)", "db.any(MINE, [req.user.id])")},
    # What these libraries ask the database is not read.
    **{f"the rows asked for by {asked}": (
        _js(f"res.json(await db.query('{WRONG}', [req.user.id]));", TITLES), _js(f"res.json(await {asked});", TITLES), NO_COLUMN,
        "`orders` is still named in `app.js`")
       for asked in ("knex('orders').where({ customer: req.user.id })", "Order.findAll({ where: { customer: req.user.id } })",
                     "orderRepository.find({ where: { customer: req.user.id } })", "db.select().from(orders).where(eq(orders.customer, req.user.id))")},
    **{f"the rows asked for by {asked}": (
        {**_py(PLAIN % WRONG), "titles.py": _purge("return {}")["app.py"]}, {**_py(f"return {asked}"), "titles.py": _purge("return {}")["app.py"]},
        NO_COLUMN, "`orders` is still named in `app.py`")
       for asked in ("Order.objects.filter(customer=user)", "db.execute(orders.select().where(orders.c.customer == user)).all()",
                     "client.table('orders').select('*').eq('customer', user).execute()")},
    "a statement that goes on in a constant": (
        _py(PLAIN % WRONG), _py("return db.execute('SELECT id ' + MINE, (user,)).fetchall()", top="MINE = 'FROM orders WHERE customer = %s'\n\n\n"),
        NO_COLUMN, "1 more place(s) in the backend"),
    "a constant that was there before": (
        {"app.py": LISTS, "paths.js": "export const PATHS = { mine: '/api/me/orders' };\n", "web.js": "export const mine = () => fetch('/api/me/orders');\n"},
        {"app.py": LISTS, "paths.js": "export const PATHS = { mine: '/api/me/orders' };\n", "web.js": "export const mine = () => fetch(PATHS.mine);\n"},
        NO_ROUTE, "1 more frontend request(s)"),
    "a helper that was there before": (
        {**_send("{ title, price }"), "help.ts": "export const create = (data) => axios.post('/api/orders', data);\n",
         "quick.ts": "export const quick = (title) => axios.post('/api/orders', { title });\n"},
        {**_send("{ title, price }"), "help.ts": "export const create = (data) => axios.post('/api/orders', data);\n",
         "quick.ts": "export const quick = (title) => create({ title });\n"},
        NO_PRICE, "The body of POST /api/orders is not spelled out in `help.ts`"),
    "the body read by the handler itself, beside a dependency in the new style": (
        _send("{ title }"),
        {**_send("{ title }"), "app.py": FASTAPI % "" + "@app.post('/api/orders')\nasync def add(request: Request, user: Annotated[User, Depends(current_user)]):\n"
         "    return NewOrder(**await request.json())\n"}, NO_PRICE, "The body of POST /api/orders is not spelled out in `app.py`"),
}


@pytest.mark.parametrize("case", OUT_OF_SIGHT)
def test_a_fault_that_went_out_of_sight_is_not_called_fixed(compare, case):
    before, after, title, said = OUT_OF_SIGHT[case]
    change = compare(before, after)
    assert title in _titles(change.gone) and title not in _titles(change.fixed) and not change.ok
    assert any(line.startswith(said) for line in change.not_examined), change.not_examined


# ── One fault, or two ─────────────────────────────────────────────────────────


def _report(name, statement):
    return f"{FLASK}@app.route('/{name}')\n@login_required\ndef {name}():\n    return db.execute(\"{statement}\", (session['user'],)).fetchall()\n"


def test_a_fault_that_was_likely_and_is_certain_now_is_new(compare):
    client = "const http = axios.create({ baseURL: %s });\n"
    change = compare(*(_send("{ title }", top=client % base, call="http.post('/orders', %s)") for base in ("API", "'/api'")))
    assert _titles(change.new) == [NO_PRICE] and not change.ok


def test_a_fault_is_not_fixed_when_only_its_server_went_into_a_setting(compare):
    client = "const http = axios.create({ %s });\n"
    right = _send("{ title, price }")["web.ts"].replace("add", "full")          # and this one is certain, before and after
    change = compare(*(_send("{ title }", top=client % options, call="http.post('/api/orders', %s)", more=right)
                       for options in ("timeout: 1000", "baseURL: API")))
    assert _titles(change.fixed) == _titles(change.new) == [] and change.unchanged == {"likely": 1}


def test_each_address_is_taken_apart_once(compare):
    """Each finding is compared with every address in the source: with 400 of both this took six seconds."""
    routes = "".join(f"@app.post('/api/things{i}')\ndef add{i}():\n    return {{}}\n\n\n" for i in range(60))
    web = "".join(f"export const add{i} = (query) => fetch(`/api/things{i}${{query}}`, {{ method: 'POST' }});\n" for i in range(60))
    for function in (app_audit._parts, app_audit._bare):
        function.cache_clear()
    change = compare(*[{"app.py": FASTAPI % "" + routes, "web.ts": web}] * 2)
    assert change.ok and change.unchanged["likely"] == 60
    assert app_audit._parts.cache_info().misses < 500 and app_audit._bare.cache_info().misses < 500


def test_a_new_fault_is_not_an_old_one_from_a_file_that_was_deleted(compare):
    kept = {"schema.sql": SCHEMA, "app.py": _report("export", RIGHT)}
    change = compare({**kept, "legacy.py": _report("legacy", WRONG)}, {**kept, "app.py": _report("export", WRONG.replace("id FROM", "title FROM"))})
    assert _titles(change.new_faults) == [NO_COLUMN] and NO_COLUMN in _titles(change.fixed) and not change.ok


def test_a_hole_that_opens_in_one_service_is_not_the_one_that_was_closed_in_another(compare):
    open_, closed = "def add():\n    db.execute('DELETE FROM orders')\n", "@login_required\ndef add():\n    db.execute('DELETE FROM orders')\n"
    route = FLASK + "@app.route('/orders', methods=['POST'])\n%s    return {}\n"
    spec = OPENAPI + "paths:\n  /orders:\n    post: {security: [{bearer: []}], responses: {'200': {description: ok}}}\n"
    change = compare({"shop/app.py": route % open_, "admin/app.py": route % closed, "openapi.yaml": spec, "schema.sql": SCHEMA},
                     {"shop/app.py": route % closed, "admin/app.py": route % open_, "openapi.yaml": spec, "schema.sql": SCHEMA})
    assert [f["where"].split(":")[0] for f in change.new_faults] == ["admin/app.py"] and not change.ok


@pytest.mark.parametrize("in_one_route", [False, True])
def test_of_two_like_faults_the_one_that_was_repaired_is_named(compare, in_one_route):
    two = _report("first", WRONG) + _report("second", WRONG.replace("id FROM", "title FROM"))[len(FLASK):]
    if in_one_route:
        two = _report("both", WRONG).replace("    return", "    mine =") + _report("", WRONG.replace("id FROM", "title FROM")).splitlines()[-1] + "\n"
    before = {"schema.sql": SCHEMA, "app.py": two}
    line = {name: next(i for i, text in enumerate(two.splitlines(), 1) if f"SELECT {name} FROM" in text) for name in ("id", "title")}
    for column, name in line.items():
        wrong = WRONG.replace("id FROM", f"{column} FROM")
        change = compare(before, {**before, "app.py": two.replace(wrong, wrong.replace("customer", "user_id"))})
        assert [(f["title"], f["where"]) for f in change.fixed] == [(NO_COLUMN, f"app.py:{name}")] and change.unchanged["wrong_now"] == 1


def test_a_field_repaired_of_two_leaves_the_old_fault_and_a_new_one_beside_it_is_new(compare):
    two = _backend().replace("price: int", "price: int\n    size: int")
    sends = "export const add = (title, price, size) => fetch('/api/orders', { method: 'POST', body: JSON.stringify(%s) });\n"
    neither, one = {"app.py": two, "web.ts": sends % "{ title }"}, {"app.py": two, "web.ts": sends % "{ title, price }"}
    left = compare(neither, one)
    assert left.ok and left.new == [] and left.fixed == [] and left.gone == []
    more = compare(one, neither)
    assert len(more.new_faults) == 1 and more.fixed == [] and not more.ok, "one more field is missing than before"


def test_a_note_about_an_unused_route_is_not_settled_when_there_are_too_many_to_name(compare):
    def app(count, called):
        routes = "".join(f"@app.get('/r{i}')\ndef r{i}(user=Depends(current_user)): ...\n" for i in range(count))
        return {"app.py": FASTAPI % "" + routes, "ui.js": "".join(f"fetch('/r{i}');\n" for i in called)}
    few = app(5, called=[0])                            # r1, r2, r3 and r4 are not called: one note for each
    more = compare(few, app(9, called=[0, 4]))          # now r1, r2, r3 and five new ones: one note for all
    assert _titles(more.fixed) == ["Nothing in the frontend calls GET /r4"]
    assert [title[:1] for title in _titles(more.new)] == ["7"] and more.ok
    fewer = compare(app(9, called=[0]), app(3, called=[0]))       # 8 were not called; 6 of them are gone, r1 and r2 are left
    assert fewer.new == [] and fewer.fixed == [] and fewer.unchanged["unclear"] == 2 and fewer.ok
    none = compare(app(9, called=[0]), app(3, called=[0, 1, 2]))
    assert [title[:1] for title in _titles(none.fixed)] == ["8"]
    nobody = compare(few, app(5, called=[]))            # the frontend asks for nothing any more, so nobody can say
    assert len(nobody.gone) == 4 and nobody.fixed == [] and not nobody.ok


# ── The spec, in as many files as people like ─────────────────────────────────

POST = ("requestBody:\n  content:\n    application/json:\n      schema: {$ref: '%s'}\nresponses: {'200': {description: ok}}\n")
FIELDS = "type: object\nrequired: [title]\nproperties:\n  title: {type: string}\n"
AT_HOME = "#/components/schemas/NewOrder"
PATHS = "paths:\n  /api/orders:\n    post:\n"
ONE_FILE = {"app.py": _backend(), "openapi.yaml": OPENAPI + PATHS + _in(6, POST % AT_HOME) + "components:\n  schemas:\n    NewOrder:\n" + _in(6, FIELDS)}
IN_FILES = {
    "one file for each operation": {
        "openapi.yaml": OPENAPI + "paths:\n  /api/orders:\n    post: {$ref: './paths/orders-post.yaml'}\n",
        "paths/orders-post.yaml": POST % "../schemas/NewOrder.yaml", "schemas/NewOrder.yaml": FIELDS},
    "a file that lists the paths": {
        "openapi.yaml": OPENAPI + "paths: {$ref: './paths/index.yaml'}\n", "paths/index.yaml": "/api/orders: {$ref: './orders.yaml'}\n",
        "paths/orders.yaml": "post:\n" + _in(2, POST % "../schemas/NewOrder.yaml"), "schemas/NewOrder.yaml": FIELDS},
    "a file that lists the schemas": {
        "openapi.yaml": OPENAPI + PATHS + _in(6, POST % AT_HOME) + "components:\n  schemas: {$ref: './schemas/index.yaml'}\n",
        "schemas/index.yaml": "NewOrder: {$ref: './NewOrder.yaml'}\n", "schemas/NewOrder.yaml": FIELDS},
}


@pytest.mark.parametrize("case", IN_FILES)
def test_a_spec_in_files_says_the_same_and_a_lost_file_is_noticed(compare, tmp_path, case):
    after = {"app.py": _backend(), **IN_FILES[case]}
    change = compare(ONE_FILE, after)
    assert change.ok and change.new == [] and change.fixed == [] and change.unchanged["wrong_now"] == 1

    for number, lost in enumerate(name for name in after if name.count("/")):
        for text in (None, "a: [broken"):
            root = tmp_path / f"lost{number}{text is None}"
            for name, content in after.items():
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                if name != lost or text:
                    (root / name).write_text(text if name == lost else content)
            report = app_audit.audit(app_audit.build_model(str(root)))
            assert "openapi.yaml" in report.model.files_skipped and report.exit_code != 0, (lost, text)


def test_a_pointer_into_a_list_is_followed(tmp_path):
    parameter = "{name: page, in: query, schema: {type: integer}}"
    (tmp_path / "app.py").write_text(FASTAPI % "" + "".join(
        f"@app.get('/api/{name}')\ndef {name}(page: int = 1, user=Depends(current_user)):\n    return []\n\n\n" for name in ("orders", "bills")))
    (tmp_path / "openapi.yaml").write_text(
        f"{OPENAPI}paths:\n  /api/orders:\n    get:\n      parameters: [{parameter}]\n      responses: {{'200': {{description: ok}}}}\n"
        "  /api/bills:\n    get:\n      parameters: [{$ref: '#/paths/~1api~1orders/get/parameters/0'}]\n      responses: {'200': {description: ok}}\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert report.model.files_skipped == {} and _titles_of(report, "wrong_now", "likely") == []


def _titles_of(report, *groups):
    return [f.title for f in report.findings if f.group in groups]


def test_a_field_added_to_the_answer_is_a_repair_however_the_model_is_named(compare):
    promises = _spec("title: {type: string}, price: {type: integer}",
                     "{description: ok, content: {application/json: {schema: {type: object, properties: {id: {}, price: {}}}}}}")
    answer = "\n\nclass Order(BaseModel):\n    id: int\n%s"
    route = "@app.post('/api/orders'%s)\ndef add(order: NewOrder, user=Depends(current_user))%s:\n    return {}\n"
    before = {**promises, "app.py": FASTAPI % (answer % "") + route % (", response_model=Order", "")}
    after = {**promises, "app.py": FASTAPI % (answer % "    price: int\n") + route % ("", " -> Order")}
    change = compare(before, after)
    assert _titles(change.fixed) == ["POST /api/orders: the spec promises `price` in the response, which the backend does not return"]
    assert change.ok and change.not_examined == []
