"""How the parts of a JavaScript or TypeScript application are connected: Express routers that another file mounts,
Next.js routes whose address is the place of their file, tables in schema.prisma, and helpers that send a request.

Most cases were found by running the audit on open-source applications (see docs/real-code-trial.md). The fixtures
are written for this test, not copied.
"""

import pytest

import app_audit
import js_access
import js_frameworks


def _write(root, files):
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)


@pytest.fixture
def audit(tmp_path):
    def run(files):
        _write(tmp_path, files)
        return app_audit.audit(app_audit.build_model(str(tmp_path)))
    return run


def _titles(report, group):
    return [f.title for f in report.of(group)]


def _addresses(report):
    return sorted(f"{r.method} {r.path}" for r in report.model.routes)


ORDERS = ("import { Router } from 'express';\nimport { requireUser } from '../auth';\nconst router = Router();\n"
          "router.get('/', requireUser, listOrders);\nrouter.get('/:id', requireUser, readOrder);\n"
          "router.post('/', requireUser, createOrder);\nexport default router;\n")
APP = "import express from 'express';\nimport orders from './routes/orders';\nconst app = express();\napp.use('/shop/orders', orders);\n"
ASKS = ("export const list = () => fetch('/shop/orders');\nexport const read = (id) => fetch(`/shop/orders/${id}`);\n"
        "export const create = (order) => fetch('/shop/orders', { method: 'POST', body: JSON.stringify(order) });\n")
AT_SHOP_ORDERS = ["GET /shop/orders", "GET /shop/orders/:id", "POST /shop/orders"]


# ── Express: a router gets the front of its address where it is mounted ───────


@pytest.mark.parametrize("files", [
    {"server/app.ts": APP, "server/routes/orders.ts": ORDERS},
    {"server/app.js": "const express = require('express');\nconst app = express();\napp.use('/shop/orders', require('./routes/orders'));\n",
     "server/routes/orders.js": ORDERS.replace("export default router", "module.exports = router").replace("import", "// import")},
    {"server/app.js": "const orders = require('./routes/orders');\nconst app = require('express')();\napp.use('/shop/orders', orders);\n",
     "server/routes/orders.js": "const router = require('express').Router();\nconst { requireUser } = require('../auth');\n\n"
                                "router.get('/', requireUser, listOrders);\nrouter.get('/:id', requireUser, readOrder);\n"
                                "router.post('/', requireUser, createOrder);\n\nmodule.exports = router;\n"},
    {"server/app.ts": APP.replace("import orders", "import { ordersRouter }").replace("', orders)", "', ordersRouter)"),
     "server/routes/orders.ts": ORDERS.replace("const router", "export const ordersRouter").replace("\nrouter.", "\nordersRouter.")
                                      .replace("export default router;\n", "")},
    {"server/app.ts": APP.replace("import orders", "import { orders }").replace("./routes/orders", "./routes"),
     "server/routes/index.ts": "export { default as orders } from './orders';\n", "server/routes/orders.ts": ORDERS},
    {"server/app.ts": APP.replace("import orders", "import * as routes").replace("./routes/orders", "./routes").replace("', orders)", "', routes.orders)"),
     "server/routes/index.ts": "import orders from './orders';\nexport { orders };\n", "server/routes/orders.ts": ORDERS},
    {"server/app.ts": APP.replace("import orders from './routes/orders'", "import shop from './routes'").replace("'/shop/orders', orders", "'/shop', shop"),
     "server/routes/index.ts": "import { Router } from 'express';\nimport orders from './orders.js';\nconst shop = Router();\n"
                               "shop.use('/orders', orders);\nexport default shop;\n",
     "server/routes/orders.ts": ORDERS},
    {"server/app.ts": APP.replace("'/shop/orders'", "`${PREFIX}/orders`").replace("const app", "const PREFIX = '/shop';\nconst app"),
     "server/routes/orders.ts": ORDERS},
    {"server/app.ts": APP.replace("'/shop/orders'", "PREFIX + '/orders'").replace("import orders", "import { PREFIX } from './config';\nimport orders"),
     "server/config.ts": "export const PREFIX = '/shop';\n", "server/routes/orders.ts": ORDERS},
    {"server/app.ts": APP.replace("', orders)", "', ordersRouter(db))").replace("import orders", "import { ordersRouter }"),
     "server/routes/orders.ts": "import { Router } from 'express';\nexport function ordersRouter(db) {\n  const router = Router();\n"
                                "  router.get('/', requireUser, listOrders);\n  router.get('/:id', requireUser, readOrder);\n"
                                "  router.post('/', requireUser, createOrder);\n  return router;\n}\n"},
    {"server/app.ts": "import { Hono } from 'hono';\nimport orders from './orders';\nconst app = new Hono();\napp.route('/shop/orders', orders);\n",
     "server/orders.ts": "const app = new Hono();\napp.get('/', requireUser, list);\napp.get('/:id', requireUser, read);\n"
                         "app.post('/', requireUser, create);\nexport default app;\n"},
    {"server/app.js": "const Koa = require('koa');\nconst app = new Koa();\napp.use(require('./orders').routes());\n",
     "server/orders.js": "const router = new Router({ prefix: '/shop/orders' });\nrouter.get('/', requireUser, list);\n"
                         "router.get('/:id', requireUser, read);\nrouter.post('/', requireUser, create);\nmodule.exports = router;\n"},
    {"server/app.ts": APP, "server/routes/orders.ts": "const router = express.Router();\nrouter.route('/').get(requireUser, list).post(requireUser, create);\n"
                                                      "router.route('/:id')\n  .all(log)\n  .get(requireUser, read);\nexport default router;\n"},
], ids=["import", "require", "require in one step", "by name", "passed on", "all of a folder", "in two steps", "constant", "constant of another file",
        "made by a function", "hono", "koa", "chained"])
def test_a_route_has_the_address_where_its_router_is_mounted(audit, files):
    report = audit({**files, "web/orders.js": ASKS})
    assert _addresses(report) == AT_SHOP_ORDERS
    assert _titles(report, "wrong_now") == [] and _titles(report, "likely") == []


def test_a_request_to_an_address_that_no_mounted_router_has_is_wrong(audit):
    report = audit({"server/app.ts": APP, "server/routes/orders.ts": ORDERS, "web/orders.js": ASKS + "fetch('/shop/invoices');\nfetch('/orders');\n"})
    assert _titles(report, "wrong_now") == ["The frontend calls GET /shop/invoices, which no backend route defines",
                                            "The frontend calls GET /orders, which no backend route defines"]


def test_a_router_may_be_mounted_twice(audit):
    report = audit({"server/app.ts": APP + "app.use(['/v1/orders', '/v2/orders'], orders);\n", "server/routes/orders.ts": ORDERS,
                    "web/orders.js": "fetch('/shop/orders/1');\nfetch('/v1/orders');\nfetch('/v2/orders');\n"})
    assert _titles(report, "wrong_now") == []
    assert {"GET /shop/orders", "GET /v1/orders", "GET /v2/orders"} <= set(_addresses(report))


@pytest.mark.parametrize("mount", ["", "app.use(config.apiPrefix + '/orders', orders);", "for (const f of files) app.use('/' + f, require('./routes/' + f));"])
def test_a_router_that_is_mounted_nowhere_to_be_seen_is_a_question_and_no_fault(audit, mount):
    report = audit({"server/app.ts": "import express from 'express';\nimport orders from './routes/orders';\nconst app = express();\n" + mount,
                    "server/routes/orders.ts": ORDERS, "web/orders.js": "fetch('/shop/orders/7');\n"})
    assert _titles(report, "wrong_now") == []
    assert "The source does not show which route answers GET /shop/orders/7" in _titles(report, "unclear")
    assert any("server/routes/orders.ts" in line and "mounted" in line for line in report.not_examined)


FORGOTTEN = "The frontend calls GET /shop/orders/7, and the router that would answer it is mounted nowhere"
BILLS = "import { Router } from 'express';\nconst router = Router();\nrouter.get('/', list);\nexport default router;\n"


@pytest.mark.parametrize("app, forgotten", [
    ("import bills from './routes/bills';\napp.use('/bills', bills);", True),
    ("import bills from './routes/bills';\nimport orders from './routes/orders';\napp.use(express.json());\napp.use(cors());\napp.use('/bills', bills);", True),
    ("import bills from './routes/bills';\nimport { mountBills } from './log';\napp.use('/bills', bills);\napp.use(mountBills());", True),
    ("import bills from './routes/bills';\nimport { log } from './log';\napp.use(log);\napp.use('/bills', bills);", True),
    ("import bills from './routes/bills';\nimport orders from './routes/orders';\napp.use('/bills', bills);\napp.use('/shop/orders', orders);", False),
    # It may be mounted in a way nobody can read here.
    ("import bills from './routes/bills';\nimport shop from '@/generated/shop';\napp.use('/bills', bills);\napp.use('/shop', shop);", False),
    ("import bills from './routes/bills';\nimport { mountAll } from './log';\napp.use('/bills', bills);\napp.use(mountAll(more));", False),
    ("import bills from './routes/bills';\napp.use('/bills', bills);\nfor (const route of more) app.use(route.path, route.router);", False),
    ("import bills from './routes/bills';\napp.use('/bills', bills);\nfor (const f of fs.readdirSync('routes')) app.use('/' + f, require('./routes/' + f));", False)])
def test_a_router_that_was_forgotten_is_told_from_one_that_cannot_be_seen(audit, app, forgotten):
    report = audit({"server/app.ts": "import express from 'express';\nimport cors from 'cors';\nconst app = express();\n" + app + "\n",
                    "server/routes/orders.ts": ORDERS, "server/routes/bills.ts": BILLS, "web/orders.js": "fetch('/shop/orders/7');\nfetch('/bills');\n",
                    "server/log.ts": "import bills from './routes/bills';\nexport function log(req, res, next) {\n  next();\n}\n"
                                     "export function mountBills() {\n  const all = Router();\n  all.use('/a', bills);\n  return all;\n}\n"
                                     + ("export function mountAll(more) {\n  const every = Router();\n  more.map((one) => every.use(one));\n  return every;\n}\n"
                                        if "mountAll" in app else "")})
    assert (FORGOTTEN in _titles(report, "likely")) == forgotten
    assert _titles(report, "wrong_now") == []


OPEN = "import { Router } from 'express';\nconst router = Router();\nrouter.post('/', createOrder);\nexport default router;\n"
UNCHECKED = "POST /shop/orders changes data and shows no access check"


@pytest.mark.parametrize("before, mount, checked", [
    ("", "app.use('/shop/orders', orders);", False),
    ("", "app.use('/shop/orders', requireUser, orders);", True),
    ("", "app.use('/shop/orders', [cors(), requireUser], orders);", True),
    ("app.use(requireUser);", "app.use('/shop/orders', orders);", True),
    ("app.use('/shop', requireUser);", "app.use('/shop/orders', orders);", True),
    ("app.use('/shopping', requireUser);", "app.use('/shop/orders', orders);", False),
    ("app.all('/shop/*', requireUser);", "app.use('/shop/orders', orders);", True),
    ("", "app.use('/shop/orders', orders);\napp.use(requireUser);", False),
    ("if (process.env.SIGN_IN) {\n  app.use(requireUser);\n}", "app.use('/shop/orders', orders);", False),
    ("app.use(session({ secret }));\napp.use(passport.initialize());\napp.use(loginLimiter);", "app.use('/shop/orders', orders);", False),
    ("app.use(async (req, res, next) => {\n  req.user = await verifyToken(req);\n  next();\n});", "app.use('/shop/orders', orders);", True),
    ("app.use((req, res, next) => {\n  console.log(req.url);\n  next();\n});", "app.use('/shop/orders', orders);", False),
    ("app.use(tenant);", "app.use('/shop/orders', orders);", True),
    ("app.use(timing);", "app.use('/shop/orders', orders);", False),
])
def test_checks_on_the_way_to_a_router_count_for_its_routes(audit, before, mount, checked):
    helpers = ("export function tenant(req, res, next) {\n  if (!readSession(req)) return res.status(401).end();\n  next();\n}\n"
               "export function timing(req, res, next) {\n  req.began = now();\n  next();\n}\n")
    report = audit({"server/app.ts": f"import orders from './routes/orders';\nimport {{ tenant, timing }} from './before';\nconst app = express();\n{before}\n{mount}\n",
                    "server/routes/orders.ts": OPEN, "server/before.ts": helpers, "web/a.js": "fetch('/shop/orders', { method: 'POST' });\n"})
    assert (UNCHECKED not in _titles(report, "likely")) == checked


def test_a_check_inside_the_router_counts_for_the_routes_behind_it(audit):
    router = ("const router = Router();\nrouter.post('/hello', sayHello);\nrouter.use(requireUser);\nrouter.post('/', createOrder);\nexport default router;\n")
    report = audit({"server/app.ts": APP, "server/routes/orders.ts": router})
    assert _titles(report, "likely") == ["POST /shop/orders/hello changes data and shows no access check"]


def test_a_middleware_from_a_file_that_also_makes_a_router_is_no_router(audit):
    auth = ("const router = Router();\nrouter.post('/login', login);\nexport function requireUser(req, res, next) {\n"
            "  if (!req.user) return res.status(401).end();\n  next();\n}\nexport default router;\n")
    report = audit({"server/app.ts": "import auth, { requireUser } from './auth';\nimport orders from './routes/orders';\nconst app = express();\n"
                                     "app.use('/auth', auth);\napp.use(requireUser);\napp.use('/shop/orders', orders);\n",
                    "server/auth.ts": auth, "server/routes/orders.ts": OPEN})
    assert _addresses(report) == ["POST /auth/login", "POST /shop/orders"]
    assert _titles(report, "likely") == []


@pytest.mark.parametrize("mount, wrong", [
    ("app.use('/graphql', graphqlHTTP({ schema }));", False),
    ("app.use('/graphql', createProxyMiddleware({ target }));", False),
    ("app.all('/graphql/*', toNodeHandler(auth));", False),
    ("app.use('/graphql', (req, res) => answer(req, res));", False),
    ("app.use('/graphql', compression());", True),
    ("app.use('/graphql', (req, res, next) => { count(req); next(); });", True),
    ("app.use('/graphql', (req, res) => res.status(404).json({ error: 'No such address' }));", True),
    ("app.use('/graphql', errorHandler);", True),
    ("app.use('/graphql', serveOrders);", True),      # of this application: its code is here, and it has no such route
])
def test_what_a_library_answers_is_no_missing_route(audit, mount, wrong):
    report = audit({"server/app.ts": APP + "import { serveOrders } from './serve';\n" + mount, "server/routes/orders.ts": ORDERS,
                    "server/serve.ts": "export function serveOrders(req, res, next) { next(); }\n",
                    "web/a.js": "fetch('/graphql/orders', { method: 'POST', body });\n"})
    assert (_titles(report, "wrong_now") != []) == wrong
    assert any("/graphql" in line for line in report.not_examined) != wrong


# ── Next.js: the address is the place of the file ─────────────────────────────


@pytest.mark.parametrize("file, address", [
    ("app/api/orders/route.ts", "/api/orders"),
    ("src/app/(shop)/api/orders/[id]/route.js", "/api/orders/{id}"),
    ("apps/web/src/app/api/files/[...path]/route.ts", "/api/files/{path...}"),
    ("web/app/api/docs/[[...slug]]/route.ts", "/api/docs/{slug...}"),
    ("app/@modal/feed/route.ts", "/feed"),
    ("pages/api/orders/index.ts", "/api/orders"),
    ("src/pages/api/orders/[id].ts", "/api/orders/{id}"),
    ("pages/api/auth/[...nextauth].ts", "/api/auth/{nextauth...}"),
    ("app/orders/page.tsx", ""), ("pages/orders/[id].tsx", ""), ("server/routes/orders.ts", ""), ("app/routes/orders.ts", ""),
])
def test_the_place_of_a_file_is_its_address(file, address):
    assert js_frameworks.next_address(file) == address


@pytest.mark.parametrize("file, source, methods", [
    ("app/api/orders/route.ts", "export async function GET(request: Request) { return list(); }\nexport async function POST(r) { return add(r); }\n", "GET POST"),
    ("app/api/orders/route.ts", "export const GET = withUser(async (request) => list());\nexport const DELETE: Handler = async () => clear();\n", "DELETE GET"),
    ("app/api/orders/route.ts", "const handler = async (r) => answer(r);\nexport { handler as GET, handler as POST };\n", "GET POST"),
    ("app/api/orders/route.ts", "export const { GET, POST } = handlers;\n", "GET POST"),
    ("app/api/orders/route.ts", "export { GET } from '@/orders/list';\nexport const revalidate = 60;\n", "GET"),
    ("pages/api/orders.ts", "export default async function handler(req, res) {\n  if (req.method === 'POST') return add(req);\n  return list(req);\n}\n", "POST"),
    ("pages/api/orders.ts", "export default async function handler(req, res) {\n  switch (req.method) {\n    case 'GET': return list();\n"
                            "    case 'PUT': return change();\n  }\n}\n", "GET PUT"),
    ("pages/api/orders.ts", "export default function handler(req, res) { res.json([]); }\n", "GET"),
    ("src/pages/api/orders.ts", "export const GET: APIRoute = async () => list();\nexport const POST: APIRoute = async () => add();\n", "GET POST"),
])
def test_the_methods_of_a_route_file(audit, file, source, methods):
    assert [r.method for r in sorted(audit({file: source}).model.routes, key=lambda r: r.method)] == methods.split()


def test_next_routes_are_compared_with_the_requests(audit):
    report = audit({"src/app/api/orders/route.ts": "export async function GET() { return list(); }\n",
                    "src/app/api/orders/[id]/route.ts": "export async function GET() { return read(); }\n",
                    "src/app/orders/page.tsx": "const a = await fetch('/api/orders');\nconst b = await fetch(`/api/orders/${id}`);\n"
                                               "await fetch(`/api/orders/${id}`, { method: 'DELETE' });\nawait fetch('/api/invoices');\n"})
    assert _titles(report, "wrong_now") == ["The frontend calls DELETE /api/orders/{id}, which no backend route defines",
                                            "The frontend calls GET /api/invoices, which no backend route defines"]


def test_a_route_for_any_number_of_parts_answers_all_behind_it(audit):
    report = audit({"app/api/auth/[...nextauth]/route.ts": "import { handlers } from '@/auth';\nexport const { GET, POST } = handlers;\n",
                    "app/page.tsx": "await fetch('/api/auth/session');\nawait fetch('/api/auth/callback/credentials', { method: 'POST' });\nawait fetch('/api/author');\n"})
    assert _titles(report, "wrong_now") == ["The frontend calls GET /api/author, which no backend route defines"]
    assert _titles(report, "likely") == []
    assert any("a library answers" in line and "/api/auth/{nextauth...}" in line for line in report.not_examined)


SESSION = "export async function currentAccount(request) {\n  const session = await getServerSession();\n  return session?.account;\n}\n"


@pytest.mark.parametrize("handler, checked", [
    ("export async function POST(request) { return Response.json(await save(await request.json())); }", False),
    ("export async function POST() { const session = await auth(); return save(session); }", True),
    ("export const POST = withAuth(async (request) => save(request));", True),
    ("export async function POST() { const { data } = await supabase.auth.getUser(); return save(data); }", True),
    ("export async function POST(request) { const account = await currentAccount(request); return save(account); }", True),
    ("export async function POST(request) { const account = await load(request); return save(account); }", True),
    ("export async function POST(request) { if (!request.ok) return Response.json({ error: 'Unauthorized' }, { status: 401 }); return save(); }", True),
    ("export async function POST(request) { if (request.headers.get('x-api-key') !== KEY) return refuse(); return save(); }", True),
    # It sends a key to another service, and it looks somebody up. Neither asks who is calling.
    ("export async function POST(r) { await fetch('https://mail.example.com', { headers: { Authorization: `Bearer ${KEY}` } }); return ok(); }", False),
    ("export async function POST(request) { const user = await getUserByEmail(request.body.email); return send(user); }", False),
    ("export async function POST() { const token = await getAccessToken(); return pay(token); }", False),
    ("export async function POST(request) { const session = await stripe.checkout.sessions.create({}); return go(session); }", False),
    ("export async function POST(request) { try { return save(); } catch (error) { return problem(error); } }", False),
])
def test_an_access_check_inside_a_handler_is_seen(audit, handler, checked):
    helpers = ("export async function load(request) {\n  return currentAccount(request);\n}\n"
               "export function problem(error) {\n  if (error.code === 'NO_USER') return Response.json({}, { status: 401 });\n  return Response.json({}, { status: 500 });\n}\n")
    report = audit({"app/api/orders/route.ts": handler, "lib/session.ts": SESSION, "lib/helpers.ts": helpers,
                    "app/page.tsx": "await fetch('/api/orders', { method: 'POST' });\n"})
    assert ("POST /api/orders changes data and shows no access check" not in _titles(report, "likely")) == checked


@pytest.mark.parametrize("matcher, group", [
    ("", "unclear"),
    ("export const config = { matcher: ['/dashboard/:path*', '/api/:path*'] };", "unclear"),
    ("export const config = { matcher: ['/dashboard/:path*'] };", "likely"),
    ("export const config = { matcher: ['/((?!api|_next/static|favicon.ico).*)'] };", "likely"),
    ("export const config = { matcher: ['/((?!_next/static|favicon.ico).*)'] };", "unclear"),
    ("export const config = { matcher: [{ source: '/dashboard', missing: [{ type: 'header', key: 'next-router-prefetch' }] }] };", "likely"),
])
def test_a_file_that_sees_requests_first_makes_it_a_question(audit, matcher, group):
    report = audit({"src/middleware.ts": "import { NextResponse } from 'next/server';\nexport async function middleware(request) {\n"
                                         "  const user = await getUser(request);\n  return user ? NextResponse.next() : away();\n}\n" + matcher,
                    "src/app/api/orders/route.ts": "export async function POST(request) { return save(request); }\n",
                    "src/app/page.tsx": "await fetch('/api/orders', { method: 'POST' });\n"})
    asked = [f for f in report.findings if "no access check" in f.title]
    assert [f.group for f in asked] == [group]
    assert ("src/middleware.ts" in asked[0].detail) == (group == "unclear")


def test_a_file_in_front_that_checks_nobody_changes_nothing(audit):
    report = audit({"middleware.ts": "import { NextResponse } from 'next/server';\nexport function middleware(request) {\n"
                                     "  const response = NextResponse.next();\n  response.headers.set('x-request-id', id());\n  return response;\n}\n",
                    "app/api/orders/route.ts": "export async function POST(request) { return save(request); }\n"})
    assert "POST /api/orders changes data and shows no access check" in _titles(report, "likely")


def test_server_actions_are_named_because_nobody_calls_them_by_an_address(audit):
    report = audit({"app/orders/actions.ts": "'use server';\nexport async function addOrder(form) { return save(form); }\nexport async function dropOrder(id) { return drop(id); }\n",
                    "app/orders/page.tsx": "export default function Page() {\n  async function rename(form) {\n    'use server';\n    return save(form);\n  }\n}\n"})
    lines = [line for line in report.not_examined if "Server actions" in line]
    assert [("2 function" in line, "1 function" in line) for line in lines] == [(True, False), (False, True)]


# ── Prisma: the tables ────────────────────────────────────────────────────────

SCHEMA = '''
generator client {
  provider = "prisma-client-js"
}
enum Status {
  OPEN
  PAID
}
model Customer {
  id     String  @id @default(cuid())
  email  String  @unique
  orders Order[]
}
model Order {
  id         Int       @id @default(autoincrement())   // one for each order
  status     Status    @default(OPEN)
  ownerId    String    @map("owner_id")
  owner      Customer  @relation(fields: [ownerId], references: [id])
  paidAt     DateTime?
  tags       String[]
  @@index([ownerId])
  @@map("orders")
}
model Seat {
  row    Int
  number Int
  @@id([row, number])
}
'''


def test_the_tables_of_a_prisma_schema(audit):
    tables = {t.name: t for t in audit({"prisma/schema.prisma": SCHEMA}).model.tables}
    assert list(tables) == ["Customer", "orders", "Seat"] and tables["orders"].model_class == "Order"
    columns = {c.name: c for c in tables["orders"].columns}
    assert list(columns) == ["id", "status", "ownerId", "owner_id", "paidAt", "tags"]
    assert columns["id"].primary_key and columns["owner_id"].foreign_key == "Customer" and columns["paidAt"].nullable
    assert tables["Seat"].keyed and not tables["Customer"].keyed and [c.name for c in tables["Customer"].columns] == ["id", "email"]


def test_a_prisma_schema_that_somebody_is_still_writing(audit):
    """A model without an end is left out, and it takes no other one with it."""
    tables = {t.name: [c.name for c in t.columns] for t in audit({"prisma/schema.prisma": SCHEMA + "\nmodel Draft {\n  id Int @id\n"}).model.tables}
    assert list(tables) == ["Customer", "orders", "Seat"] and tables["Customer"] == ["id", "email"]


def test_a_schema_in_several_files_and_for_two_databases(audit):
    customer, order = SCHEMA[SCHEMA.index("model Customer"):SCHEMA.index("model Order")], SCHEMA[SCHEMA.index("model Order"):SCHEMA.index("model Seat")]
    report = audit({"prisma/schema/customer.prisma": customer, "prisma/schema/order.prisma": order, "prisma/sqlite/schema.prisma": SCHEMA})
    assert [t.name for t in report.model.tables] == ["Customer", "orders", "Seat"]
    assert [c.name for c in report.model.tables[0].columns] == ["id", "email"]


def test_the_steps_that_led_to_a_schema_are_not_read_again(audit):
    report = audit({"prisma/schema.prisma": SCHEMA,
                    "prisma/migrations/1/migration.sql": 'CREATE TABLE "orders" ("id" INTEGER);\nCREATE TABLE "new_orders" ("id" INTEGER);\nCREATE TABLE "searches" ("word" TEXT);\n',
                    "app/api/orders/route.ts": "export async function GET() {\n  await auth();\n  await prisma.$queryRaw`SELECT word FROM searches`;\n"
                                               "  await prisma.$queryRaw`SELECT id FROM invoices`;\n  return prisma.order.findMany({});\n}\n"})
    assert [t.name for t in report.model.tables] == ["Customer", "orders", "Seat", "searches"]
    assert _titles(report, "wrong_now") == ["The code uses table `invoices`, which the database does not define"]


@pytest.mark.parametrize("statement, built", [
    ("prisma.$queryRaw`SELECT id FROM orders WHERE id = ${id}`", False),
    ("prisma.$executeRaw<number>`UPDATE orders SET status = ${status}`", False),
    ("sql`SELECT id FROM orders WHERE id = ${id}`", False),
    ("prisma.$queryRawUnsafe(`SELECT id FROM orders WHERE id = ${id}`)", True),
    ("db.query(`SELECT id FROM orders WHERE id = ${id}`)", True),
])
def test_a_tagged_statement_passes_its_values_as_parameters(audit, statement, built):
    report = audit({"prisma/schema.prisma": SCHEMA, "app/api/orders/route.ts": f"export async function POST(request) {{\n  await auth();\n  return {statement};\n}}\n"})
    assert any("SQL on `orders`" in title for title in _titles(report, "unclear") + _titles(report, "likely")) == built


# ── Functions of the application that send a request ──────────────────────────

ROUTES = ("const app = express();\napp.get('/api/orders', list);\napp.get('/api/orders/:id', read);\napp.post('/api/orders', requireUser, add);\n"
          "app.delete('/api/orders/:id', requireUser, drop);\n")


@pytest.mark.parametrize("helper", [
    "export async function request(path, init) {\n  const response = await fetch(path, init);\n  return response.json();\n}",
    "export async function request<T>(path: string, init?: RequestInit): Promise<T> {\n  const response = await fetch(`${API_URL}${path}`, { ...init, headers });\n  return response.json();\n}",
    "const API_URL = 'http://localhost:4000';\nexport const request = async (path, init = {}) => {\n  const url = API_URL + path;\n  return fetch(url, { credentials: 'include', ...init });\n};",
    "export const request = (path, init) =>\n  fetch(`${process.env.API_URL}${path}`, init).then((r) => r.json());",
    "export async function request(path, { method = 'GET', body } = {}) {\n  return fetch(new URL(path, API_URL), { method, body: JSON.stringify(body) });\n}",
    "export async function request(path, options = {}) {\n  const url = path.startsWith('http') ? path : `${API_URL}${path}`;\n"
    "  let response = await fetch(url, { ...options });\n  if (response.status === 401) {\n    await renew();\n    response = await fetch(url, { ...options });\n  }\n  return response;\n}",
    "async function send(url, options) {\n  return fetch(API_URL + url, options);\n}\nexport const request = (path, options) => send(path, options);",
    "export async function request(path, options) {\n  return fetch(`${API_URL}${path}`, { method: options?.method ?? 'GET', body: options?.body });\n}",
], ids=["plain", "typed", "constant", "arrow", "taken apart", "tries again", "in two steps", "method of the options"])
def test_a_request_through_a_helper_is_read_where_the_helper_is_called(audit, helper):
    report = audit({"server/app.js": ROUTES, "web/http.ts": helper,
                    "web/orders.ts": "import { request } from './http';\nexport const list = () => request<Order[]>('/api/orders');\n"
                                     "export const read = (id) => request(`/api/orders/${id}`);\n"
                                     "export const drop = (id) => request(`/api/orders/${id}`, { method: 'DELETE' });\n"
                                     "export const pay = (id) => request(`/api/orders/${id}/pay`, { method: 'POST' });\n"
                                     "export const add = (order) => request('/api/orders', { method: 'POST', body: order });\n"})
    assert sorted((c.method, c.path) for c in report.model.calls if "orders.ts" in c.file) == [
        ("DELETE", "/api/orders/${id}"), ("GET", "/api/orders"), ("GET", "/api/orders/${id}"), ("POST", "/api/orders"), ("POST", "/api/orders/${id}/pay")]
    assert _titles(report, "wrong_now") == ["The frontend calls POST /api/orders/{id}/pay, which no backend route defines"]
    assert not any("run time" in title for title in _titles(report, "unclear"))


@pytest.mark.parametrize("source, asked", [
    ("const call = (method, url, data) => fetch(url, { method, body: JSON.stringify(data) });\ncall('POST', '/api/orders', order);\n", [("POST", "/api/orders")]),
    ("const get = (path) => fetch('/api' + path);\nget('/orders');\n", [("GET", "/api/orders")]),
    ("const post = (path, body) => fetch(`/api${path}`, { method: 'POST', body });\npost('/orders', order);\n", [("POST", "/api/orders")]),
    ("const load = (name) => fetch(`/api/${name}`);\nload('orders');\n", [("GET", "/api/orders")]),
    ("const ask = (path, how) => fetch(path, { method: how });\nask('/api/orders', wanted);\n", [("", "/api/orders")]),
    # One row, and a filter: these send a request of their own, and it is read there.
    ("const order = (id) => fetch(`/api/orders/${id}`);\norder(chosen);\norder('latest');\norder(other);\n", [("GET", "/api/orders/${id}")]),
    ("const orders = (status) => fetch(`/api/orders?status=${status}`);\norders('open');\n", [("GET", "/api/orders?status=${status}")]),
    ("const { data } = useSWR('/api/orders', fetcher);\nconst one = useSWR<Order>(id ? `/api/orders/${id}` : null, fetcher);\n",
     [("GET", "/api/orders"), ("GET", "/api/orders/${id}")]),
])
def test_what_a_helper_asks_for(audit, source, asked):
    report = audit({"server/app.js": ROUTES, "web/orders.js": source})
    assert sorted((c.method, c.path) for c in report.model.calls) == asked


@pytest.mark.parametrize("source", [
    "export const custom = (url) => fetch(url);\n",                                       # nobody calls it
    "const request = (path) => fetch(path);\nrequest('/api/orders');\nrequest(chosen);\n",   # one call does not say
])
def test_a_helper_whose_address_nobody_can_see_is_a_question(audit, source):
    report = audit({"server/app.js": ROUTES, "web/orders.js": source})
    assert _titles(report, "unclear").count("A frontend request that is put together at run time") == 1


@pytest.mark.parametrize("made", [
    "const request = (path, init) => fetch(`${API_URL}${path}`, init);\n"
    "export const api = {\n  get: (path) => request(path),\n  post: (path, body) => request(path, { method: 'POST', body: JSON.stringify(body) }),\n};\n",
    "export const api = {\n  async get(path) {\n    return fetch(API_URL + path);\n  },\n  async post(path, body) {\n    return fetch(API_URL + path, { method: 'POST', body: JSON.stringify(body) });\n  },\n};\n",
    "class Api {\n  async request(path, init) {\n    return fetch(`${this.base}${path}`, init);\n  }\n  get(path) {\n    return this.request(path);\n  }\n"
    "  post(path, body) {\n    return this.request(path, { method: 'POST', body: JSON.stringify(body) });\n  }\n}\nexport const api = new Api();\n",
], ids=["object", "methods", "class"])
def test_an_object_with_a_get_of_its_own_sends_requests(audit, made):
    report = audit({"server/app.js": ROUTES, "web/api.ts": made,
                    "web/orders.ts": "import { api } from '@/web/api';\napi.get('/api/orders');\napi.post('/api/orders', { total: 1 });\napi.get<Order>(`/api/orders/${id}`);\napi.post('/api/refunds');\n"})
    assert _titles(report, "wrong_now") == ["The frontend calls POST /api/refunds, which no backend route defines"]
    assert not any("run time" in title for title in _titles(report, "unclear"))


def test_requests_in_the_tests_of_an_application_are_not_its_frontend(audit):
    report = audit({"server/app.js": ROUTES, "tests/e2e/helpers.ts": "await fetch('/api/nothing');\n", "cypress/support/login.ts": "await fetch('/api/nothing');\n",
                    "src/orders.cy.ts": "await fetch('/api/nothing');\n", "web/mocks/handlers.js": "fetch('/api/nothing');\n", "web/orders.js": "fetch('/api/orders');\n"})
    assert [c.path for c in report.model.calls] == ["/api/orders"] and report.ok


# ── Ways to declare and to mount routes ───────────────────────────────────────

EXPRESS = "const express = require('express');\nconst app = express();\n"
USERS = "const { Router } = require('express');\nconst users = Router();\nusers.get('/', every);\nusers.get('/:id', one);\nmodule.exports = users;\n"


@pytest.mark.parametrize("files, addresses", [
    # A router that is given away without a name.
    ({"app.js": EXPRESS + "app.use('/orders', require('./orders'));\n", "orders.js": "import { Router } from 'express';\nexport default Router()\n  .get('/', list)\n  .post('/', add);\n"},
     ["GET /orders", "POST /orders"]),
    ({"app.js": EXPRESS + "app.use('/orders', require('./orders'));\n", "orders.js": "module.exports = require('express').Router().get('/open', list);\n"}, ["GET /orders/open"]),
    # A list of routers.
    ({"app.js": EXPRESS + "const { all } = require('./routes');\napp.use('/shop', all);\n", "routes/index.js": "import users from './users';\nexport const all = [users];\n", "routes/users.js": USERS},
     ["GET /shop", "GET /shop/:id"]),
    # The application is given to another file.
    ({"app.js": EXPRESS + "require('./orders')(app);\n", "orders.js": "module.exports = (shop) => {\n  shop.get('/orders', list);\n};\n"}, ["GET /orders"]),
    # Hono: several methods, and several addresses.
    ({"app.ts": "import { Hono } from 'hono';\nconst app = new Hono();\napp.on(['GET', 'POST'], '/orders', list);\napp.on('DELETE', ['/orders/:id', '/old/:id'], drop);\n"
                "app.on('error', (error) => report(error, '/x'));\n"}, ["DELETE /old/:id", "DELETE /orders/:id", "GET /orders", "POST /orders"]),
    # Next.js with names of its own for pages.
    ({"next.config.js": "module.exports = { pageExtensions: ['page.tsx', 'api.ts'] };\n", "pages/api/orders.api.ts": "export default function handler(req, res) { res.json([]); }\n",
      "pages/api/helpers.ts": "export default function helper(req, res) { res.json([]); }\n"}, ["GET /api/orders"])])
def test_the_addresses_of_routes(audit, files, addresses):
    assert _addresses(audit({**files, "web/a.js": "fetch('/nowhere');\n"})) == addresses


@pytest.mark.parametrize("files, asked, group", [
    ({"server/api/orders.get.ts": "export default defineEventHandler(async () => []);\n"}, "/api/orders", "likely"),             # Nuxt
    ({"src/routes/api/orders/+server.ts": "export const GET = async () => new Response('[]');\n"}, "/api/orders", "likely"),     # SvelteKit
    ({"app/orders/page.tsx": "export default function Orders() { return null; }\n"}, "/orders", "likely"),                       # a page, and no data
    ({"app/orders/page.tsx": "export default function Orders() { return null; }\n"}, "/orders/7", "wrong_now"),
    ({"app/sitemap.ts": "export default function sitemap() { return []; }\n"}, "/sitemap.xml", ""),
    ({}, "/api/orders", "wrong_now")])
def test_what_else_answers_a_request(audit, files, asked, group):
    report = audit({"app.js": EXPRESS + "app.get('/health', ok);\n", **files, "web/a.js": f"fetch('{asked}');\n"})
    found = [f for f in report.findings if f.title.startswith(f"The frontend calls GET {asked}")]
    assert [f.group for f in found] == ([group] if group else [])


@pytest.mark.parametrize("client, call", [
    ("import { ofetch } from 'ofetch';\nexport const api = ofetch.create({ baseURL: '/rest' });\n", "api('/orders', { method: 'POST', body: order })"),
    ("export const api = $fetch.create({ baseURL: '/rest' });\n", "api('/orders', { method: 'POST', body: order })"),
    ("export const api = 1;\n", "$fetch('/orders', { baseURL: '/rest', method: 'POST', body: order })")])
def test_a_client_made_of_fetch_puts_its_address_in_front(audit, client, call):
    report = audit({"app.js": EXPRESS + "app.post('/rest/orders', add);\n", "web/http.ts": client, "web/a.ts": f"import {{ api }} from './http';\nexport const add = (order) => {call};\n"})
    assert [f"{c.method} {c.path}" for c in report.model.calls] == ["POST /rest/orders"] and not report.of("wrong_now")


# ── An application whose backend cannot be read ───────────────────────────────


def test_without_a_backend_route_nothing_was_compared(audit):
    report = audit({"shop/views.py": "def orders(request):\n    return render(request, 'orders.html')\n", "web/orders.js": "fetch('/orders');\n"})
    assert report.exit_code == 3 and "No backend route was found" in app_audit.render_markdown(report)


@pytest.mark.parametrize("name", "verifyToken requireAuth isAdmin hasRole canEdit getServerSession auth stripe.webhooks.constructEvent jwt.verify "
                                 "supabase.auth.getUser authorize session.get checkAccess verifyWebhookSignature validateApiKey withAuth getIdentity".split())
def test_names_that_ask_who_is_calling(name):
    assert js_access.asks_who_calls(name)


@pytest.mark.parametrize("name", "getUserById getUsers createSession validateBody validateUser requireEnv getAccessToken jwt.sign checkRateLimit ensureDir author.find "
                                 "fs.access session.save sendVerification stripe.checkout.sessions.create sessionSecret emailIdentity assertSameOrigin canonicalUrl".split())
def test_names_that_do_not_ask_who_is_calling(name):
    assert not js_access.asks_who_calls(name)


def test_a_large_file_takes_no_time():
    source = "const request = (path, init) => fetch(path, init);\n" + "".join(
        f"function f{i}(path, q) {{ const u = `/api/x{i}${{path}}`; if (q) {{ request(`/api/y{i}/${{q}}`, {{ method: 'POST' }}); }} return fetch(u); }}\n" for i in range(1500))
    import time
    began = time.perf_counter()
    modules = js_frameworks.Modules([("a.js", source), ("b.js", "import { f1 } from './a';\n" + "f1('/z');\n" * 2000)])
    js_frameworks.ways(modules)
    assert time.perf_counter() - began < 20


# ── A check that lets everybody through is no protection ─────────────────────

ASKS_ONLY = ("function authenticate(req, res, next) {\n  const token = req.headers.authorization;\n"
             "  if (token) {\n    try { req.user = jwt.verify(token, KEY); } catch (error) { log(error); }\n  }\n  next();\n}\n")


ALWAYS_ASKS = ("function authenticate(req, res, next) {\n  const token = req.headers.authorization;\n"
               "  try { req.user = jwt.verify(token, KEY); } catch (error) { log(error); }\n  next();\n}\n")


@pytest.mark.parametrize("guard, handler, open_to_all", [
    (ASKS_ONLY, "async (req, res) => { await save(req.body); res.end(); }", True),
    (ASKS_ONLY, "async (req, res) => { await save(req.body, req.user?.id); res.end(); }", True),
    (ASKS_ONLY, "createOrder", True),
    (ASKS_ONLY, "async (req, res) => { if (!req.user) return res.status(401).end(); await save(req.body); }", False),
    (ASKS_ONLY, "async (req, res) => { if (!req.user) throw new NotAllowed(); await save(req.body); }", False),
    (ASKS_ONLY, "async (req, res) => { await save(req.body, req.user.id); res.end(); }", False),        # fails for a stranger
    (ASKS_ONLY, "async (req, res) => { const { user } = req; await save(req.body, user); }", False),
    # It turns away a wrong token, and hands on a request without one.
    (ASKS_ONLY.replace("log(error);", "return res.status(401).end();"), "createOrder", True),
    (ASKS_ONLY.replace("log(error);", "return next(error);"), "createOrder", True),
    (ASKS_ONLY.replace("try { ", "").replace(" } catch (error) { log(error); }", ""), "createOrder", True),
    # It asks every request for a token.
    (ALWAYS_ASKS.replace("log(error);", "return res.status(401).end();"), "createOrder", False),
    (ALWAYS_ASKS.replace("log(error);", "return next(error);"), "createOrder", False),
    (ALWAYS_ASKS.replace("try { ", "").replace(" } catch (error) { log(error); }", ""), "createOrder", False),     # verify() throws
    (ALWAYS_ASKS, "createOrder", True)])
def test_a_middleware_that_hands_every_request_on_is_no_access_check(audit, guard, handler, open_to_all):
    report = audit({"server/app.js": "const app = require('express')();\nconst { authenticate } = require('./auth');\n"
                                     "function createOrder(req, res) {\n  save(req.body);\n  res.end();\n}\n"
                                     f"app.post('/orders', authenticate, {handler});\n",
                    "server/auth.js": guard + "module.exports = { authenticate };\n"})
    found = [f for f in report.of("likely") if f.title == "POST /orders changes data and shows no access check"]
    assert bool(found) == open_to_all
    assert not found or "`authenticate` stands in front of it, but it lets callers through" in found[0].detail


@pytest.mark.parametrize("asks, then, open_to_all", [
    ("const session = await auth();", "", True),
    ("const session = await getServerSession(authOptions);", "", True),
    ("const { data: { user } } = await supabase.auth.getUser();", "", True),
    ("const session = await auth();", "if (!session) return new Response('', { status: 401 });", False),
    ("const session = await auth();", "const mine = session.user.id;", False),
    ("const { data: { user } } = await supabase.auth.getUser();", "if (!user) redirect('/login');", False),
    ("const user = await requireUser();", "", False)])                                                  # it refuses by itself
def test_an_answer_nobody_looks_at_is_no_access_check(audit, asks, then, open_to_all):
    report = audit({"app/api/orders/route.ts": f"export async function POST(request) {{\n  {asks}\n  {then}\n"
                                               "  await db.insert(await request.json());\n  return Response.json({});\n}\n"})
    assert ("POST /api/orders changes data and shows no access check" in _titles(report, "likely")) == open_to_all
