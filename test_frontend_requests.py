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
    ("fetch('/api/refunds', { cache: 'no-store' })", [no_route("GET /api/refunds")]),
    ("fetch('/api/orders', { method: 'POST' as const, body: JSON.stringify({ title }) })", [("wrong_now", NO_PRICE)]),
    ("axios({ method: 'post', url: '/api/refunds' })", [no_route("POST /api/refunds")]),
    ("axios({ method, url: '/api/refunds' })", [RUN_TIME]),
    # Another server, or perhaps another one.
    ("fetch('http://localhost:8000/api/refunds')", [no_route("GET /api/refunds")]),
    ("fetch(`https://${HOST}/api/refunds`)", [RUN_TIME]),
    ("fetch('https://shop.example/api/orders', { method: 'POST', body: JSON.stringify({ title }) })", [("likely", NO_PRICE)]),
])
def test_a_request_is_wrong_only_when_the_source_shows_it_whole(model, request_, expected):
    assert said(model({"web.ts": f"export const ask = (path) => {request_};\n"})) == expected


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


@pytest.mark.parametrize("options, asks, expected", [
    ("{ baseURL: '/api' }", "http.get('/orders')", []),
    ("{ baseURL: '/api/' }", "http.get('orders')", []),
    ("{ baseURL: '/api' }", "http.get('/refunds')", [no_route("GET /api/refunds")]),
    ("{ baseURL: '/api' }", "http.post('/orders', { title })", [("wrong_now", NO_PRICE)]),
    ("{ baseURL: '/api' }", "http({ url: '/refunds' })", [no_route("GET /api/refunds")]),
    ("{ baseURL: '/api' }", "http.get(`${path}`)", [RUN_TIME]),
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


@pytest.mark.parametrize("set_, asks, expected", [
    ("axios.defaults.baseURL = '/api';", "axios.get('/orders')", []),
    ("axios.defaults.baseURL = '/api';", "axios.create().get('/orders')", []),
    ("axios.defaults.baseURL = '/api';", "axios.get('/refunds')", [no_route("GET /api/refunds")]),
    ("axios.defaults.baseURL = settings.api;", "axios.get('/api/refunds')", [RUN_TIME]),
])
def test_a_base_address_set_in_one_file_counts_in_all(model, set_, asks, expected):
    assert said(model({"main.ts": f"import axios from 'axios';\n{set_}\n", "web.ts": f"import axios from 'axios';\nexport const ask = () => {asks};\n"})) == expected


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


def test_a_request_with_a_body_through_a_client_named_api_is_no_route(model):
    built = model({"web/client.js": "export const api = axios.create();\n",
                   "web/orders.js": "import { api } from './client';\nexport const cancel = (id, reason) => api.post(`/api/orders/${id}/cancel`, { reason });\n"})
    assert len(built.routes) == 3 and said(built) == [no_route("POST /api/orders/{id}/cancel")]


def test_the_options_of_a_request_are_not_shown(model):
    built = model({"pay.js": "axios({ headers: { Authorization: 'Bearer sk_live_51HxExampleKey' }, method: 'post', url: BASE + path });\n"
                   "axios({ ...options, headers: { Authorization: 'Bearer sk_live_51HxExampleKey' } });\n"})
    text = app_audit.render_markdown(app_audit.audit(built))
    assert "sk_live" not in text and "`BASE + path`" in text and "`axios({...})`" in text
