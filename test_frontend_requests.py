"""What a frontend asks for, and from which server.

A request is compared with the backend only as far as the source shows its address, its method and its server.
What it does not show is a question, never a fault."""

import pytest

import app_audit

BACKEND = """from fastapi import Depends, FastAPI
from pydantic import BaseModel

app = FastAPI()


class NewOrder(BaseModel):
    title: str
    price: int


@app.get("/api/orders")
def orders(user=Depends(current_user)): ...


@app.get("/api/orders/{order_id}")
def order(order_id: int, user=Depends(current_user)): ...


@app.post("/api/orders")
def add(new: NewOrder, user=Depends(current_user)): ...
"""
RUN_TIME = ("unclear", "A frontend request that is put together at run time")
NO_PRICE = "POST /api/orders: the frontend does not send `price`, which the backend requires"


def no_route(asked):
    return "wrong_now", f"The frontend calls {asked}, which no backend route defines"


@pytest.fixture
def model(tmp_path):
    def build(files):
        for name, text in {"app.py": BACKEND, **files}.items():
            (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
            (tmp_path / name).write_text(text)
        return app_audit.build_model(str(tmp_path))
    return build


def said(model):
    """What the audit says about the requests, without the notes about routes that nobody calls."""
    return [(f.group, f.title) for f in app_audit.audit(model).findings
            if "frontend" in f.title and "Nothing in the frontend" not in f.title and "backend routes" not in f.title]


@pytest.mark.parametrize("request_, expected", [
    # A value right behind a word can be a query, and it can be more of the path.
    ("fetch(`/api${path}`)", [RUN_TIME]),
    ("fetch('/api' + path)", [RUN_TIME]),
    ("fetch(`/api/order${kind}`)", [RUN_TIME]),
    # A choice inside a value: the question mark there does not begin a query.
    ("fetch(`/api/${mine ? 'orders' : 'bills'}`)", [RUN_TIME]),
    ("fetch(`/api/${id ? `orders/${id}` : 'orders'}/lines`)", [RUN_TIME]),
    ("fetch(`/shop/${mine ? 'orders' : 'bills'}`)", [no_route("GET /shop/")]),
    ("fetch('/api/orders' + query)", []),
    ("fetch(`/api/orders${query}`)", []),
    ("fetch(`/api/orders/${id}${query}`)", []),
    ("fetch(`/api/orders${all ? '?all=1' : ''}`)", []),
    ("fetch('/api/orders?' + new URLSearchParams(query))", []),
    ("fetch(`/api/refunds${query}`)", [no_route("GET /api/refunds")]),
    ("fetch('/api/orders' + rest, { method: 'DELETE' })", [no_route("DELETE /api/orders")]),
    # No word of the address is known: a helper that every request goes through.
    ("fetch(`/api${path}`, { method: 'PATCH' })", [RUN_TIME]),
    ("fetch(`/api/${path}`, { method: 'PATCH' })", [RUN_TIME]),
    ("fetch(`/${path}`)", [RUN_TIME]),
    ("fetch('/')", [no_route("GET /")]),
    ("fetch(['/api/orders', id].join('/'), { method: 'DELETE' })", [RUN_TIME]),
    # Where nobody can tell which route it is, what it sends is not compared either.
    ("fetch(`/api/orders${path}`, { method: 'POST', body: JSON.stringify({ title }) })", []),
    ("fetch(`/api/orders/${id ? id : 'new'}/lines`, { method: 'POST', body: JSON.stringify({ sku }) })", []),
    # A question mark inside a value.
    ("fetch(`/api/orders/${order?.id}`)", []),
    ("fetch(`/api/orders/${props.orders[0]?.order.id}`)", []),
    ("fetch(`/api/orders/${order?.id.toString()}`)", []),
    ("fetch(`/api/orders/${id ?? other}`)", []),
    ("fetch(`/api/orders/${order?.id}/lines`, { method: 'POST', body: JSON.stringify({ sku }) })", [no_route("POST /api/orders/{id}/lines")]),
    ("client.post({ url: `/api/orders/${order?.id}/lines` })", [no_route("POST /api/orders/{id}/lines")]),
    ("fetch(`/api/orders/${order?.id.toString()}/lines`)", [no_route("GET /api/orders/{id}/lines")]),
    ("fetch(`/api/orders/${order?.id ?? 0}/lines`)", [no_route("GET /api/orders/{id}/lines")]),
    # Put together with a plus.
    ("fetch('/api/orders/' + id)", []),
    ("fetch('/api/orders/' + id + '/items')", [no_route("GET /api/orders/{id}/items")]),
    ("fetch('/api/orders/' + order.id.toString(), { method: 'DELETE' })", [no_route("DELETE /api/orders/{id}")]),
    ("axios.delete('/api/orders/' + id)", [no_route("DELETE /api/orders/{id}")]),
    # The method is not GET only because nobody can see it.
    ("fetch('/api/orders', options)", []),
    ("fetch('/api/orders', { method, body })", []),
    ("fetch('/api/orders', { ...options })", []),
    ("fetch(`/api/orders/${id}`, { method: isNew ? 'POST' : 'GET' })", []),
    ("fetch('/api/refunds', options)", [RUN_TIME]),
    ("fetch('/api/refunds', { ...options })", [RUN_TIME]),
    ("fetch('/api/refunds', { method: `${verb}` })", [RUN_TIME]),
    ("fetch('/api/refunds', { cache: 'no-store' })", [no_route("GET /api/refunds")]),
    ("fetch('/api/orders', { method: 'POST' as const, body: JSON.stringify({ title }) })", [("wrong_now", NO_PRICE)]),
    ("axios({ method: 'post', url: '/api/refunds' })", [no_route("POST /api/refunds")]),
    ("axios({ method, url: '/api/refunds' })", [RUN_TIME]),
    # Another server, or perhaps another one.
    ("fetch('http://localhost:8000/api/refunds')", [no_route("GET /api/refunds")]),
    ("fetch(`https://${HOST}/api/refunds`)", [RUN_TIME]),
    ("fetch('https://shop.example/api/orders', { method: 'POST', body: JSON.stringify({ title }) })", [("likely", NO_PRICE)]),
    # A machine in the local network, or another container, may be this application.
    ("fetch('http://192.168.1.20:8000/api/refunds')", [RUN_TIME]),
    ("fetch('http://backend:8000/api/refunds')", [RUN_TIME]),
    ("fetch('http://host.docker.internal:8000/api/refunds')", [RUN_TIME]),
    ("fetch('http://shop.local/api/orders', { method: 'POST', body: JSON.stringify({ title }) })", [("likely", NO_PRICE)]),
    ("fetch('https://api.shop.example/api/refunds')", []),
    ("fetch(`https://api.shop.${tld}/api/refunds`)", [RUN_TIME]),
])
def test_a_request_is_wrong_only_when_the_source_shows_it_whole(model, request_, expected):
    assert said(model({"web.ts": f"export const ask = (path) => {request_};\n"})) == expected


@pytest.mark.parametrize("route, asked", [("/orders/open", "/api/orders/"), ("/api/orders/open", "/orders/"), ("/orders/open", "/api/v1/orders/")])
def test_a_server_in_front_may_add_or_take_away_the_word_api(model, route, asked):
    """Then nobody can tell which route a request goes on to: /api/orders/${...} may be /orders/open."""
    built = model({"app.py": f"@app.get('{route}')\ndef open_orders(): ...\n",
                   "web.ts": f"export const ask = (mine) => fetch(`{asked}${{mine ? 'open' : 'late'}}`);\n"})
    assert said(built) == [RUN_TIME]


SHOP = "@app.get('/shop/orders')\ndef orders(): ...\n\n\n@app.post('/shop/orders')\ndef add(new: NewOrder): ...\n"


@pytest.mark.parametrize("top, asks, expected", [
    ("const API_URL = '/shop/orders';", "fetch(`${API_URL}`)", []),
    ("const API_URL = '/shop/orders';", "fetch(`${API_URL}/${id}`)", [no_route("GET /shop/orders/{id}")]),
    ("const API_URL: string = '/shop/orders' as const;", "axios.delete(`${API_URL}/${id}`)", [no_route("DELETE /shop/orders/{id}")]),
    ("const SHOP = '/shop';\nconst API_URL = `${SHOP}/orders`;", "axios({ method: 'delete', url: `${API_URL}` })", [no_route("DELETE /shop/orders")]),
    ("const API_URL = '/shop/bills';", "client.delete({ url: `${API_URL}` })", [no_route("DELETE /shop/bills")]),
    ("const API_URL = '/shop/bills';", "request({ method: 'DELETE', url: `${API_URL}` })", [no_route("DELETE /shop/bills")]),
    ("const API_URL = 'https://api.github.com/user';", "fetch(`${API_URL}/repos`)", []),
    ("", "fetch('/orders')", [no_route("GET /orders")]),
    # It can hold something else, or nobody can see what it holds.
    ("let API_URL = '/shop/orders';", "fetch(`${API_URL}/${id}`)", [RUN_TIME]),
    ("const API_URL = '/shop/orders';\nexport function other() { const API_URL = '/shop/bills'; }", "fetch(`${API_URL}/${id}`)", [RUN_TIME]),
    ("import { API_URL } from './settings';", "fetch(`${API_URL}/${id}`)", [RUN_TIME]),
    ("import { SHOP } from './settings';", "fetch(`${SHOP}/orders`)", [RUN_TIME]),
    ("import { SHOP } from './settings';", "fetch(`${SHOP}/orders${query}`)", [RUN_TIME]),
    ("import { SHOP } from './settings';", "fetch(`${SHOP}/bills`)", [RUN_TIME]),              # SHOP may name another server
    ("import { SHOP } from './settings';", "fetch(`${SHOP}/orders`, { method: 'PUT' })", [RUN_TIME]),
])
def test_what_stands_in_front_of_an_address_by_a_name(model, top, asks, expected):
    assert said(model({"app.py": BACKEND.partition("@app.get")[0] + SHOP, "web.ts": f"{top}\nexport const ask = (id) => {asks};\n"})) == expected


@pytest.mark.parametrize("front", ["const http = axios.create({ baseURL: '%s' });", "const BASE = '%s';\nconst http = { get: (path) => 0 };"])
@pytest.mark.parametrize("path, asks, expected", [
    ("/backend", "/orders", []), ("/backend/", "/orders/${id}", []), ("http://localhost:8000/backend", "/orders", []), ("/api/backend", "/orders", []),
    ("/backend", "/orders/${id ? id : 'open'}", []), ("/backend", "/ord${rest}", [RUN_TIME]),
    ("/backend", "/refunds", [no_route("GET /backend/refunds")]),
    ("/api/orders", "/refunds", [no_route("GET /api/orders/refunds")]),
])
def test_a_word_in_front_that_a_server_in_between_takes_away(model, front, path, asks, expected):
    """No route shows /backend, and behind it stands an address that a route has: the development server passes it on."""
    request_ = f"http.get(`{asks}`)" if "axios" in front else f"fetch(`${{BASE}}{asks}`)"
    if "axios" not in front and path.endswith("/"):
        asks, request_ = asks[1:], f"fetch(`${{BASE}}{asks[1:]}`)"
    built = model({"web.ts": f"{front % path}\nexport const ask = (id) => {request_};\n"})
    assert said(built) == expected


@pytest.mark.parametrize("web, asked", [
    ("const API_URL = '/api/bills';\nexport const all = () => fetch(`${API_URL}`);\n", "GET /api/bills"),
    ("const http = axios.create({ baseURL: '/api/bills' });\nexport const all = () => http.get('/');\n", "GET /api/bills/")])
def test_an_address_that_is_gone_is_not_the_start_page(model, web, asked):
    assert said(model({"app.py": BACKEND + "\n\n@app.get('/')\ndef start(): ...\n", "web.ts": web})) == [no_route(asked)]


def test_a_word_in_front_that_a_route_shows_is_a_part_of_the_address(model):
    built = model({"app.py": BACKEND + "\n\n@app.get('/shop/orders')\ndef shop(): ...\n",
                   "web.ts": "const http = axios.create({ baseURL: '/shop' });\nexport const ask = (id) => http.get(`/orders/${id}`);\n"})
    assert said(built) == [no_route("GET /shop/orders/{id}")]


@pytest.mark.parametrize("made, asks", [
    ("", "fetch('https://api.github.com/user/repos', { method: 'POST', body: JSON.stringify({ name }) })"),
    ("const http = axios.create({ baseURL: 'https://api.github.com' });", "http.get('/user/repos')"),
    ("const http = axios.create({ baseURL: 'https://api.github.com/user' });", "http({ url: 'repos' })"),
    ("axios.defaults.baseURL = 'https://api.github.com';", "axios.get('/user/repos')"),
    ("const http = axios.create({ baseURL: '/api' });", "http.get('https://api.github.com/user/repos')"),
])
def test_a_request_to_another_server_is_left_out_and_counted(model, made, asks):
    built = model({"web.ts": f"{made}\nexport const ask = () => {asks};\n"})
    assert said(built) == [] and built.other_servers == 1 and [c for c in built.calls] == []
    assert "| Frontend API calls | 0, and 1 to other servers, not compared |" in app_audit.render_markdown(app_audit.audit(built))


@pytest.mark.parametrize("asks", ["http.get(path)", "http({ url: path })"])
@pytest.mark.parametrize("base, expected", [("http://localhost:8000/api", [RUN_TIME]), ("https://api.github.com", [])])
def test_an_address_nobody_can_read_matters_only_on_this_server(model, base, expected, asks):
    assert said(model({"web.ts": f"const http = axios.create({{ baseURL: '{base}' }});\nexport const ask = (path) => {asks};\n"})) == expected


@pytest.mark.parametrize("options, asks, expected", [
    ("{ baseURL: '/api' }", "http.get('/orders')", []),
    ("{ baseURL: '/api/' }", "http.get('orders')", []),
    ("{ baseURL: '/api' }", "http.get('/refunds')", [no_route("GET /api/refunds")]),
    ("{ baseURL: '/api' }", "http.post('/orders', { title })", [("wrong_now", NO_PRICE)]),
    ("{ baseURL: '/api' }", "http({ url: '/refunds' })", [no_route("GET /api/refunds")]),
    ("{ baseURL: '/api' }", "http.get(`${path}`)", [RUN_TIME]),
    # What a value puts right behind the base cannot be told: it can be a part of a word, or a whole address.
    ("{ baseURL: '/api' }", "http.get(`${prefix}orders`)", [RUN_TIME]),
    ("{ baseURL: '/api/orders' }", "http.get(`${path}/${id}`)", [RUN_TIME]),
    ("{ timeout: 1000 }", "http.get('/api/refunds')", [no_route("GET /api/refunds")]),
    ("", "http.get('/api/refunds')", [no_route("GET /api/refunds")]),
    # The base address is not written there, so it can be any server.
    ("{ baseURL: import.meta.env.VITE_API }", "http.get('/api/orders')", []),
    ("{ baseURL: import.meta.env.VITE_API }", "http.get('/api/refunds')", [RUN_TIME]),
    ("{ baseURL: import.meta.env.VITE_API }", "http.post('/api/orders', { title })", [("likely", NO_PRICE)]),
    ("{ baseURL }", "http.get('/api/refunds')", [RUN_TIME]),
    ("{ ...settings }", "http.get('/api/refunds')", [RUN_TIME]),
    ("settings", "http.get('/api/refunds')", [RUN_TIME]),
])
def test_what_a_client_puts_in_front_of_every_address(model, options, asks, expected):
    assert said(model({"web.ts": f"const http = axios.create({options});\nexport const ask = (path) => {asks};\n"})) == expected


@pytest.mark.parametrize("base, asks, expected", [
    ("'/api'", "http.get('/orders')", []),
    ("'/api'", "http.get('/refunds')", [no_route("GET /api/refunds")]),
    ("settings.api", "http.get('/api/refunds')", [RUN_TIME]),
])
def test_a_base_address_that_a_client_gets_later(model, base, asks, expected):
    web = f"const http = axios.create();\nhttp.defaults.baseURL = {base};\nexport const ask = () => {asks};\n"
    assert said(model({"web.ts": web})) == expected


@pytest.mark.parametrize("set_, asks, expected", [
    ("axios.defaults.baseURL = '/api';", "axios.get('/orders')", []),
    ("axios.defaults.baseURL = '/api';", "axios.create().get('/orders')", []),
    ("axios.defaults.baseURL = '/api';", "axios.get('/refunds')", [no_route("GET /api/refunds")]),
    ("axios.defaults.baseURL = settings.api;", "axios.get('/api/refunds')", [RUN_TIME]),
])
def test_a_base_address_set_in_one_file_counts_in_all(model, set_, asks, expected):
    assert said(model({"main.ts": f"import axios from 'axios';\n{set_}\n", "web.ts": f"import axios from 'axios';\nexport const ask = () => {asks};\n"})) == expected


def test_two_base_addresses_for_one_client_are_none_that_is_known(model):
    """One for production and one for development, or two frontends in one repository."""
    built = model({"main.ts": "if (live) axios.defaults.baseURL = 'https://shop.example/api';\nelse axios.defaults.baseURL = 'http://localhost:8000/api';\n",
                   "web.ts": "export const all = () => axios.get('/orders');\nexport const ask = () => axios.get('/refunds');\n"})
    assert said(built) == [RUN_TIME] and [c.path for c in built.calls] == ["/orders", ""] and built.other_servers == 0


@pytest.mark.parametrize("made, asks, expected", [
    ("Vue.prototype.$axios = axios;", "this.$axios.get('/api/refunds')", [no_route("GET /api/refunds")]),
    ("app.config.globalProperties.$axios = axios.create({ baseURL: '/api' });", "this.$axios.get('/refunds')", [no_route("GET /api/refunds")]),
    ("app.config.globalProperties.$axios = axios.create({ baseURL: '/api' });", "this.$axios.get('/orders')", []),
    # Nuxt sets it up by its settings.
    ("export default { modules: ['@nuxtjs/axios'] };", "this.$axios.$get('/api/orders')", []),
    ("export default { modules: ['@nuxtjs/axios'] };", "this.$axios.$get(address)", [RUN_TIME]),
    ("export default { modules: ['@nuxtjs/axios'] };", "this.$axios.get('/api/refunds')", [RUN_TIME]),
])
def test_the_client_that_every_page_of_an_application_has(model, made, asks, expected):
    built = model({"main.js": made + "\n", "Orders.vue": f"<script>\nexport default {{ mounted() {{ return {asks}; }} }};\n</script>\n"})
    assert said(built) == expected and len(built.calls) == 1


def test_two_pages_with_a_client_of_the_same_name(model):
    """A shop and its administration in one repository: which of the two a third file means cannot be told."""
    page = "app.config.globalProperties.$axios = axios.create({ baseURL: '%s' });\nexport const all = () => app.$axios.get('/orders');\n"
    built = model({"shop/main.js": page % "/api", "admin/main.js": page % "/api/admin", "both.js": "export const all = () => this.$axios.get('/refunds');\n",
                   "app.py": BACKEND + "\n\n@app.get('/api/admin/users')\ndef users(): ...\n"})
    assert sorted(said(built)) == [RUN_TIME, no_route("GET /api/admin/orders")]


def test_what_a_client_made_with_ky_sends_is_not_compared(model):
    web = ("const http = ky.create({ prefixUrl: '/api' });\nexport const add = (title) => http.post('orders', { json: { title } });\n"
           "export const cancel = (id) => http.post(`orders/${id}/cancel`);\n")
    assert said(model({"web.ts": web})) == [no_route("POST /api/orders/{id}/cancel")]


CLIENTS = {"web/http.ts": "import axios from 'axios';\nexport default axios.create({ baseURL: '/api' });\n",
           "web/lib/clients.ts": "const http = axios.create({ baseURL: '/api' });\nexport { http };\n",
           "web/lib/index.js": "const lib = axios.create({ baseURL: '/api' });\nmodule.exports = lib;\nexport default lib;\n",
           "web/http.test.ts": "export const http = axios.create({ baseURL: 'https://test.example' });\n"}


@pytest.mark.parametrize("taken, found", [
    ("import http from './http';", True), ("import http from './http.js';", True), ("import http from '@/http';", True), ("import http from '~/web/http';", True),
    ("import { http } from './lib/clients';", True), ("import { http as api } from './lib/clients';", "api"), ("const { http } = require('./lib/clients');", True),
    ("import http from './lib';", True), ("import http from './lib/index';", True),
    # Another file, or a package of that name.
    ("import http from 'http';", False), ("import http from '../http';", False), ("import http from './lib/http';", False), ("import { http } from './http.test';", False),
])
def test_a_client_is_known_by_the_file_it_is_taken_from(model, taken, found):
    name = found if isinstance(found, str) else "http"
    built = model({**CLIENTS, "web/orders.ts": f"{taken}\nexport const ask = () => {name}.get('/orders');\n"})
    assert [(c.method, c.path) for c in built.calls] == ([("GET", "/api/orders")] if found else [])


def test_a_request_whose_method_is_not_shown_may_call_every_route_of_its_address(model):
    notes = [f.title for f in app_audit.audit(model({"web.ts": "export const ask = (options) => fetch('/api/orders', options);\n"})).findings]
    assert notes == ["Nothing in the frontend calls GET /api/orders/{order_id}"]


def test_a_value_may_stand_behind_a_word_in_the_route_too(model):
    built = model({"app.py": "@app.get('/api/files/order-{number}')\ndef file(number: int): ...\n",
                   "web.ts": "export const ask = (number) => fetch(`/api/files/order-${number}`);\n"})
    assert said(built) == [] and [c.goes_on for c in built.calls] == [False]


def test_one_request_is_read_once(model):
    built = model({"web.ts": "export const ask = () => axios({ method: 'post', url: '/api/orders', data: { title } });\n"})
    assert [(c.method, c.path) for c in built.calls] == [("POST", "/api/orders")]


def test_the_report_says_when_a_request_may_go_to_another_server(model):
    web = "const http = axios.create({ baseURL: API });\nexport const add = (title) => http.post('/api/orders', { title });\n"
    finding = next(f for f in app_audit.audit(model({"web.ts": web})).findings if f.group == "likely")
    assert finding.title == NO_PRICE and "check that it is this backend" in finding.detail


def test_a_request_with_a_body_through_a_client_named_api_is_no_route(model):
    built = model({"web/client.js": "export const api = axios.create();\n",
                   "web/orders.js": "import { api } from './client';\nexport const cancel = (id, reason) => api.post(`/api/orders/${id}/cancel`, { reason });\n"})
    assert len(built.routes) == 3 and said(built) == [no_route("POST /api/orders/{id}/cancel")]


def test_the_options_of_a_request_are_not_shown(model):
    built = model({"pay.js": "axios({ headers: { Authorization: 'Bearer sk_live_51HxExampleKey' }, method: 'post', url: BASE + path });\n"
                   "axios({ ...options, headers: { Authorization: 'Bearer sk_live_51HxExampleKey' } });\n"})
    text = app_audit.render_markdown(app_audit.audit(built))
    assert "sk_live" not in text and "`BASE + path`" in text and "`axios({...})`" in text


@pytest.mark.parametrize("request_, file, expected", [
    ("fetch('/config.json')", "web/public/config.json", []),
    ("fetch('/data/shops.json?v=2')", "public/data/shops.json", []),
    ("fetch('/static/shops.json')", "static/shops.json", []),
    ("fetch('/config.json', { method: 'POST' })", "web/public/config.json", [no_route("POST /config.json")]),
    ("fetch('/config.json')", "web/src/config.json", [no_route("GET /config.json")]),
    ("fetch('/other.json')", "web/public/config.json", [no_route("GET /other.json")]),
    ("fetch('/config.json')", "node_modules/x/public/config.json", [no_route("GET /config.json")])])
def test_a_file_that_is_handed_out_as_it_is_needs_no_route(model, request_, file, expected):
    assert said(model({"web/a.ts": request_ + ";\n", file: "{}"})) == expected


@pytest.mark.parametrize("handed_on, taken", [
    ({"http.js": "export const api = axios.create({ baseURL: '/api' });", "index.js": "export { api } from './http';"}, "{ api }"),
    ({"http.js": "const api = axios.create({ baseURL: '/api' });\nexport default api;", "index.js": "export { default } from './http';"}, "api"),
    ({"http.js": "export default axios.create({ baseURL: '/api' });", "index.js": "export { default as api } from './http';"}, "{ api }"),
    ({"http.js": "export const api = axios.create({ baseURL: '/api' });", "index.js": "export * from './http';"}, "{ api }"),
    ({"http.js": "export const http = axios.create({ baseURL: '/api' });", "index.js": "import { http } from './http';\nexport { http as api };"}, "{ api }")])
def test_a_client_that_another_file_hands_on(tmp_path, handed_on, taken):
    (tmp_path / "server.js").write_text("const express = require('express');\nconst app = express();\napp.get('/api/orders', list);\n")
    for name, text in handed_on.items():
        (tmp_path / name).write_text("import axios from 'axios';\n" + text + "\n")
    (tmp_path / "page.js").write_text(f"import {taken} from './index';\napi.get('/orders'); api.get('/nothing');\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert [f.title for f in report.of("wrong_now")] == ["The frontend calls GET /api/nothing, which no backend route defines"]
