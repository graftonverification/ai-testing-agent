"""Where a request of the frontend ends: at a route, at a file that is handed out, at another program, at a function of a host,
or nowhere. Only the last one is a fault, and it is said as a fact: "which no backend route defines".
"""

import pytest

import app_audit

POST = ", { method: 'POST' }"
SERVER = "import express from 'express';\nconst app = express();\n"


@pytest.fixture
def nowhere(tmp_path):
    """The requests that end nowhere, as the audit says it, and "?" for each of which it cannot tell which route answers."""
    def run(files):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        found = app_audit.audit(app_audit.build_model(str(tmp_path))).findings
        wrong = [f.title.replace("The frontend calls ", "").replace(", which no backend route defines", "") for f in found if f.group == "wrong_now"]
        return sorted(wrong) + ["?" for f in found if "does not show which route answers" in f.title]
    return run


def server(*routes, more="app.listen(3000);\n"):
    return {"server.js": SERVER + "".join(f"app.{r.split()[0]}('{r.split()[1]}', (req, res) => res.json(1));\n" for r in routes) + more}


def web(*requests):
    """The requests of a frontend, each with what stands behind its address."""
    return {"web/src/a.js": "".join(f"export const go{i} = (a, b) => fetch(`{address}`{how});\n" for i, (address, how) in enumerate(r if isinstance(r, tuple) else (r, "") for r in requests))}


@pytest.mark.parametrize("routes, request_, says", [
    # A value may be one of the words that the routes have there, but an id is none.
    (["get /reports/daily", "get /reports/weekly"], "/reports/${a.period}", ["?"]),
    (["get /reports/daily", "get /reports/weekly"], "/reports/${a.id}", ["GET /reports/{id}"]),
    (["get /reports/daily"], ("/reports/${a.period}", POST), ["POST /reports/{period}"]),
    (["get /reports/daily", "get /reports/:id"], "/reports/${a.period}", []),
    (["get /reports/daily/totals"], "/reports/${a.period}", ["GET /reports/{period}"]),
    (["get /archive/:year{/:month}"], "/archive/${a}", []),                   # Express 5
    (["get /archive/:year{/:month}"], "/archive/${a}/${b}", []),
])
def test_a_value_in_an_address(nowhere, routes, request_, says):
    assert nowhere({**server(*routes), **web(request_)}) == says


@pytest.mark.parametrize("request_, says", [
    ("/locales/${a}/common.json", []), ("/locales/${a}/other.json", ["GET /locales/{a}/other.json"]), ("/icons/${a}", []),
    (("/icons/${a}", POST), ["POST /icons/{a}"]), ("/favicon.ico", []), ("/other.ico", ["GET /other.ico"])])
def test_a_file_that_the_frontend_hands_out(nowhere, request_, says):
    files = {"public/locales/en/common.json": "{}", "public/icons/a.svg": "<svg/>", "public/favicon.ico": ""}
    assert nowhere({**server("get /x/y"), **web(request_), **files}) == says


@pytest.mark.parametrize("address, listen, says", [
    ("http://localhost:3000/y", "app.listen(3000);\n", ["GET /y"]),
    ("http://localhost:5001/y", "app.listen(3000);\n", []),                                      # another program on the same computer
    ("http://localhost:5001/y", "app.listen(process.env.PORT);\n", ["GET /y"]),                  # nobody says where this one listens
    ("http://localhost:5001/y", "const PORT = process.env.PORT || 5001;\napp.listen(PORT);\n", ["GET /y"]),
])
def test_an_address_on_the_same_computer(nowhere, address, listen, says):
    assert nowhere({**server("get /x", more=listen), **web(address)}) == says


def test_a_port_that_answers_the_other_requests_is_the_one_of_this_application(nowhere):
    """docker run -p 5001:3000"""
    assert nowhere({**server("get /x", "get /z"), **web("http://localhost:5001/x", "http://localhost:5001/z", "http://localhost:5001/y")}) == ["GET /y"]


@pytest.mark.parametrize("request_, file, text, says", [
    ("/.netlify/functions/mail", "netlify/functions/mail/index.ts", "export const handler = async () => ({ statusCode: 200 });\n", []),
    ("/.netlify/functions/other", "netlify/functions/mail.ts", "export const handler = async () => ({ statusCode: 200 });\n", ["GET /.netlify/functions/other"]),
    ("/api/mail", "netlify/functions/mail.mts", "export default async (req) => new Response('ok');\nexport const config = { path: '/api/mail' };\n", []),
    ("/api/orders/${a.id}", "api/orders/[id].js", "module.exports = (req, res) => res.json({ id: req.query.id });\n", []),
    ("/api/users", "api/orders.js", "export default function handler(req, res) { res.json([]); }\n", ["GET /api/users"]),
    ("/api/users", "src/api/users.js", "export default function getUsers(request) { return request.json(); }\n", ["GET /api/users"]),      # of the frontend
])
def test_a_function_that_a_host_runs(nowhere, request_, file, text, says):
    assert nowhere({**server("get /x"), **web(request_), file: text}) == says


def test_the_report_says_of_a_function_only_that_it_is_there(tmp_path):
    (tmp_path / "netlify/functions").mkdir(parents=True)
    (tmp_path / "netlify/functions/mail.js").write_text("exports.handler = async () => ({ statusCode: 200 });\n")
    (tmp_path / "server.js").write_text(server("get /x")["server.js"])
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert any("/.netlify/functions/mail" in line for line in report.not_examined)


NGINX = "server {\n  location /stock/ {\n    proxy_set_header Host $host;\n    proxy_pass http://stock:3000BEHIND;\n  }\n}\n"


@pytest.mark.parametrize("route, request_, file, text, says", [
    ("get /items", "/stock/items", "nginx/default.conf", NGINX.replace("BEHIND", "/"), []),
    ("get /items", "/stock/items", "nginx/default.conf", NGINX.replace("BEHIND", ""), ["GET /stock/items"]),      # nothing is taken away
    ("get /v1/items", "/stock/items", "nginx.conf", NGINX.replace("BEHIND", "/v1/"), []),
    ("get /items", "/api/items", "nginx.conf", "location /api {\n  rewrite ^/api/(.*)$ /$1 break;\n  proxy_pass http://app:3000;\n}\n", []),
    ("get /items", "/api/items", "Caddyfile", "example.org {\n  handle_path /api/* {\n    reverse_proxy app:3000\n  }\n}\n", []),
])
def test_what_a_proxy_takes_away_from_an_address(nowhere, route, request_, file, text, says):
    assert nowhere({**server(route), **web(request_), file: text}) == says


def test_a_request_through_a_proxy_that_ends_nowhere(nowhere):
    """Said only when another request shows that this application stands behind the proxy."""
    proxy = {"nginx/default.conf": NGINX.replace("BEHIND", "/")}
    assert nowhere({**server("get /items"), **web("/stock/items", "/stock/shelves"), **proxy}) == ["GET /shelves"]
    assert nowhere({**server("get /items"), **web("/stock/shelves"), **proxy}) == []


def test_an_address_that_is_put_together_at_run_time_is_no_file(tmp_path):
    files = {**server("get /x/y"), **web("/${a}"), "public/favicon.ico": ""}
    for name, text in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    found = app_audit.audit(app_audit.build_model(str(tmp_path))).findings
    assert [f.group for f in found if "put together at run time" in f.title] == ["unclear"]


def test_a_client_that_a_hook_hands_out(nowhere):
    hook = ("import axios from 'axios';\nconst client = axios.create({ baseURL: '/' });\nexport default function useClient() {\n"
            "  client.interceptors.request.use((c) => c);\n  return client;\n}\n")
    page = "import useClient from './useClient';\nexport function A() {\n  const api = useClient();\n  api.get('/items');\n  api.get('/shelves');\n}\n"
    assert nowhere({**server("get /items"), "web/useClient.js": hook, "web/a.jsx": page}) == ["GET /shelves"]


def test_what_a_hook_gives_is_no_router(tmp_path):
    (tmp_path / "server.js").write_text(server("get /items")["server.js"])
    (tmp_path / "a.jsx").write_text("import { useApi } from 'some-lib';\nexport function A() {\n  const api = useApi();\n  api.post('/shelves', {});\n}\n")
    assert [r.path for r in app_audit.build_model(str(tmp_path)).routes] == ["/items"]


@pytest.mark.parametrize("line, routes", [
    ("router.get('boards.list', '/', async (ctx) => { ctx.body = []; });", [("GET", "/boards")]),                # the first text is its name
    ("router.del('boards.remove', '/:id', async (ctx) => { ctx.status = 204; });", [("DELETE", "/boards/:id")]),
    ("router.get('/:id', async (ctx) => { ctx.body = 1; });", [("GET", "/boards/:id")])])
def test_routes_of_koa_that_have_a_name(tmp_path, line, routes):
    (tmp_path / "app.js").write_text("const Koa = require('koa');\nconst Router = require('@koa/router');\nconst router = new Router({ prefix: '/boards' });\n"
                                     f"{line}\nconst app = new Koa();\napp.use(router.routes());\napp.listen(3000);\n")
    assert [(r.method, r.path.rstrip("/")) for r in app_audit.build_model(str(tmp_path)).routes] == routes


@pytest.mark.parametrize("address", ["process.env.BASE_PATH ?? '/shop'", "process.env.BASE_PATH || '/shop'"])
def test_an_address_that_a_setting_may_change_is_the_one_in_the_source(nowhere, address):
    shop = "import express from 'express';\nexport const shop = express.Router();\nshop.get('/items', (req, res) => res.json(1));\n"
    start = f"import {{ shop }} from './shop.js';\n{SERVER}app.use({address}, shop);\napp.listen(3000);\n"
    assert nowhere({"shop.js": shop, "server.js": start, **web("/shop/items", "/shop/shelves")}) == ["GET /shop/shelves"]
