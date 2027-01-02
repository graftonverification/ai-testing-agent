"""Who checks the caller in a JavaScript or TypeScript application (js_access.py).

Each case says what really happens to somebody who is not signed in:

- refused   the source shows that this caller is turned away
- let in    the source shows that this caller gets through
- unknown   the source does not show it, so the audit must say neither of the two
"""

import time

import pytest

import app_audit
import js_access
import js_data_access

DROP = "async (req, res) => { await db.query('DELETE FROM orders WHERE id = $1', [req.params.id]); res.end(); }"
REFUSES = "function requireUser(req, res, next) { if (!req.user) return res.status(401).end(); next(); }\n"


@pytest.fixture
def stranger(tmp_path):
    """What the audit says about a stranger at the one route of an application that changes data."""
    def run(files):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        model = app_audit.build_model(str(tmp_path))
        changing = [r for r in model.routes if r.method in ("DELETE", "POST")]
        route = next((r for r in changing if "DELETE FROM" in r.handler_source), changing[0])
        if route.auth_evidence:
            return "refused"
        return "let in" if route.idle_check or app_audit.how_sure(model, route)[0] == "wrong_now" else "unknown"
    return run


# ── What stands in front of a route of Express ────────────────────────────────


@pytest.mark.parametrize("front, before, happens", [
    ("requireUser", REFUSES, "refused"),
    ("requireUser", "const { requireUser } = require('some-auth');\n", "refused"),                       # of a library: its name is all there is
    ("passport.authenticate('jwt', { session: false })", "", "refused"),
    ("tenant", "function tenant(req, res, next) { if (!req.headers.authorization) return res.sendStatus(401); next(); }\n", "refused"),
    ("only", "const only = requireRole('staff');\nconst { requireRole } = require('some-auth');\n", "refused"),
    ("secured", "const secured = [express.json(), requireUser];\n" + REFUSES, "refused"),
    ("asyncHandler(requireUser)", "const asyncHandler = require('express-async-handler');\n" + REFUSES, "refused"),
    ("express.json()", "", "let in"),
    ("requireUser", "function requireUser(req, res, next) { next(); }\n", "let in"),
    # It only writes down that nobody is signed in.
    ("requireUser", "function requireUser(req, res, next) { if (!req.user) console.error('nobody'); next(); }\n", "let in"),
    ("requireUser", "function requireUser(req, res, next) { if (!req.user) { logger.warn('nobody'); }\n  next(); }\n", "let in"),
    # Both ways of a promise come to next(), or only one of them does.
    ("requireUser", "const verify = (token) => jwt.verify(token, KEY);\nfunction requireUser(req, res, next) {\n"
                    "  verify(req.headers.authorization).then((user) => { req.user = user; next(); }).catch(() => next());\n}\n", "let in"),
    ("requireUser", "const verify = (token) => jwt.verify(token, KEY);\nfunction requireUser(req, res, next) {\n"
                    "  verify(req.headers.authorization).then((user) => { req.user = user; next(); }).catch(() => res.status(401).end());\n}\n", "refused"),
    # What a library is told.
    ("jwt({ secret, credentialsRequired: false })", "const { expressjwt: jwt } = require('express-jwt');\n", "let in"),
    ("jwt({ secret, algorithms: ['HS256'] })", "const { expressjwt: jwt } = require('express-jwt');\n", "refused"),
    ("requireUser.unless({ path: ['/orders'] })", "const { requireUser } = require('some-auth');\n", "unknown"),
    # These names speak of a sign-in, and not of a check.
    ("loadSession", "const { loadSession } = require('some-auth');\n", "unknown"),
    ("attachUser", "const { attachUser } = require('some-auth');\n", "unknown"),
    ("authRouter", "const { authRouter } = require('some-auth');\n", "unknown"),
    ("keep(process.env.SESSION_SECRET)", "const keep = require('some-store');\n", "unknown"),
    ("tenant", "const { tenant } = require('some-tenants');\n", "unknown"),
    ("session({ secret: process.env.SESSION_SECRET })", "const session = require('express-session');\n", "let in"),
])
def test_what_stands_in_front_of_a_route(stranger, front, before, happens):
    assert stranger({"app.js": f"const express = require('express');\nconst app = express();\n{before}app.delete('/orders/:id', {front}, {DROP});\n"}) == happens


@pytest.mark.parametrize("check, happens", [
    ("const requireUser = (req, res, next) => req.user ? next() : res.sendStatus(401);", "refused"),
    ("const deny = (res) => res.redirect('/login');\nconst requireUser = (req, res, next) => { if (!req.user) { deny(res); return; } next(); };", "refused"),
    ("const hasRole = (req, role) => req.user && req.user.role === role;\n"
     "const requireRole = (role) => (req, res, next) => hasRole(req, role) ? next() : res.status(403).end();\nconst requireUser = requireRole('staff');", "refused"),
    ("function requireUser(req, res, next) { if (req.session && req.session.userId) { next(); } else { showLogin(req, res); } }", "refused"),
    ("function requireUser(req, res, next) { invariant(req.session.user, 'Please sign in'); next(); }", "refused"),
    ("const requireUser = (req, res, next) => passport.authenticate('jwt', { session: false })(req, res, next);", "refused"),
    ("function requireUser(req, res, next) {\n  passport.authenticate('jwt', (err, user) => { if (!user) return res.status(401).end(); next(); })(req, res, next);\n}", "refused"),
    ("function requireUser(req, res, next) {\n  jwt.verify(req.headers.authorization, KEY, (err, user) => { if (err) return res.sendStatus(403); next(); });\n}", "refused"),
    ("function requireUser(req, res, next) {\n  jwt.verify(req.headers.authorization, KEY, (err, user) => { req.user = user; next(); });\n}", "let in"),
    # Nothing comes back for a stranger: then s.userId fails, and s?.userId does not.
    ("async function requireUser(req, res, next) {\n  const s = await sessions.findOne(req.cookies.sid);\n  req.userId = s.userId;\n  next();\n}", "refused"),
    ("async function requireUser(req, res, next) {\n  const s = await sessions.findOne(req.cookies.sid);\n  req.userId = s?.userId;\n  next();\n}", "let in"),
    ("const { upload } = require('./upload');\nconst requireUser = (req, res, next) => upload(req, res, next);", "unknown")])
def test_ways_to_write_a_check(stranger, check, happens):
    assert stranger({"app.js": f"const app = require('express')();\n{check}\napp.delete('/orders/:id', requireUser, {DROP});\n"}) == happens


@pytest.mark.parametrize("finds, happens", [
    ("const find = (token) => SESSIONS[token];\n", "let in"), ("const find = token => SESSIONS[token];\n", "let in"),
    ("const find = async (token) => {\n  return SESSIONS[token];\n};\n", "let in"), ("const find = (token) => jwt.verify(token, KEY);\n", "refused"),
    ("const find = (token) => { try { return jwt.verify(token, KEY); } catch { return null; } };\n", "let in"),
    ("const find = (token) => SESSIONS[token] || deny();\nconst deny = () => { throw new Error('nobody'); };\n", "refused"),
    ("const find = (token) => { settings(); return SESSIONS[token]; };\nfunction settings() { if (!KEY) throw new Error('no key'); }\n", "unknown"),
    ("const { find } = require('some-sessions');\n", "unknown")])
def test_a_check_is_worth_as_much_as_what_it_asks(stranger, finds, happens):
    """It has the name of a check, refuses nobody by itself, and the handler does not look at req.user."""
    check = "async function authenticate(req, res, next) {\n  req.user = await find(req.headers.token);\n  next();\n}\n"
    assert stranger({"app.js": f"const app = require('express')();\n{finds}{check}app.delete('/orders/:id', authenticate, {DROP});\n"}) == happens


@pytest.mark.parametrize("handler, happens", [
    ("async (req, res) => { if (!req.user) return res.status(401).end(); await orders.remove(req.params.id); }", "refused"),
    ("async (req, res) => { const { user } = req; await orders.remove(req.params.id, user); }", "refused"),
    ("async (req, res) => { await orders.remove(req.params.id, req.user.id); }", "refused"),             # fails for a stranger
    ("async (req, res) => { await orders.remove(req.params.id, req.user?.id); }", "let in"),
    ("async (req, res) => { const who = req.user ? req.user.name : 'somebody'; await orders.remove(req.params.id, who); }", "let in"),
    ("async (req, res) => { console.log(req.user); await orders.remove(req.params.id); }", "let in")])
def test_a_check_that_only_fills_in_the_user_counts_when_the_handler_looks_at_it(stranger, handler, happens):
    fills = "function readUser(req, res, next) {\n  const token = req.headers.authorization;\n  if (token) { req.user = jwt.verify(token, KEY); }\n  next();\n}\n"
    assert stranger({"app.js": f"const app = require('express')();\n{fills}app.delete('/orders/:id', readUser, {handler});\n"}) == happens


CHECK = "app.delete('/orders/:id', requireUser);\n"
ROUTE = f"app.delete('/orders/:id', {DROP});\n"


@pytest.mark.parametrize("source, happens", [
    (CHECK + ROUTE, "refused"),
    (CHECK.replace("\n", " ") + ROUTE, "refused"),                                                       # on one line
    (ROUTE + CHECK, "let in"),                                                                           # it comes too late
    (CHECK.replace(":id", "*") + ROUTE, "refused"),
    (CHECK.replace("/:id", "") + ROUTE, "let in"),                                                       # of another address
    (CHECK.replace("delete", "get") + ROUTE, "let in"),                                                  # of another method
    (ROUTE + "app.param('id', requireUser);\n", "refused"),
    ("app.param('shop', requireUser);\n" + ROUTE, "let in"),
    ("app.use('/orders/:order', requireUser);\n" + ROUTE, "refused"),                                    # the same place by another name
    ("app.use(requireUser);\n" + ROUTE, "refused"),
    (ROUTE + "app.use(requireUser);\n", "let in"),
    ("app.use('/shops', requireUser);\n" + ROUTE, "let in"),
    ("app.all('/orders/*', requireUser);\n" + ROUTE, "refused")])
def test_a_check_counts_for_the_routes_that_it_stands_in_front_of(stranger, source, happens):
    assert stranger({"app.js": f"const app = require('express')();\n{REFUSES}{source}"}) == happens


@pytest.mark.parametrize("chain, happens", [("use(requireUser).delete('/orders/:id', DROP)", "refused"), ("delete('/orders/:id', DROP).use(requireUser)", "let in")])
def test_in_a_chain_the_order_counts(stranger, chain, happens):
    assert stranger({"app.js": f"const express = require('express');\n{REFUSES}const app = express().{chain.replace('DROP', DROP)};\n"}) == happens


def test_a_handler_that_checks_the_caller_itself_is_still_a_route(stranger, tmp_path):
    """Two routes of which the first fits the address of the second too: nothing but a function that calls next() stands in front."""
    own = "async (req, res) => { if (!req.user) return res.status(401).end(); await remove(req.params.id); res.end(); }"
    assert stranger({"app.js": f"const app = require('express')();\napp.delete('/orders/:id', {own});\napp.delete('/orders/all', {DROP});\n"}) == "let in"
    assert [r.path for r in app_audit.build_model(str(tmp_path)).routes] == ["/orders/:id", "/orders/all"]


# ── What a handler does by itself ─────────────────────────────────────────────

THROWS = "export async function requireUser(request) {\n  const user = await find(request);\n  if (!user) throw new Error('nobody');\n  return user;\n}\n"
GIVES_NOTHING = "export async function requireUser(request) {\n  const user = await find(request);\n  if (!user) return null;\n  return user;\n}\n"


@pytest.mark.parametrize("does, auth, happens", [
    ("await requireUser(request);", THROWS, "refused"),
    ("requireUser(request);", THROWS, "let in"),                                                         # nobody waits for its answer
    ("await requireUser(request);", GIVES_NOTHING, "let in"),                                            # nobody looks at its answer
    ("const user = await requireUser(request);\n  if (!user) return new Response('', { status: 401 });", GIVES_NOTHING, "refused"),
    ("const user = await requireUser(request);\n  if (!user) console.error('nobody');", GIVES_NOTHING, "let in"),
    ("const session = await getServerSession(options);\n  const name = session?.user?.name;", "", "let in"),
    ("const session = await getServerSession(options);\n  if (!session) redirect('/login');", "", "refused"),
    ("if (request.headers.get('authorization') !== `Bearer ${process.env.CRON_SECRET}`) return new Response('', { status: 401 });", "", "refused"),
    # Something else of this name.
    ("const session = driver.session();\n  await session.run(REMOVE);", "", "let in"),
    ("const session = await mongoose.startSession();\n  await session.commitTransaction();", "", "let in"),
    ("const body = await request.json();\n  requireUserId(body.userId);", "export function requireUserId(id) { if (!id) throw new Error('no id'); }\n", "let in"),
    # What another server or function said about somebody else.
    ("const answer = await fetch(SHOP);\n  if (answer.status === 401) return new Response('', { status: 502 });", "", "let in"),
    # It refuses some requests, and the source does not show that it has to do with the caller. So a person has to look.
    ("try { await pay(); } catch (error) { if (error.message === 'Unauthorized') return new Response('', { status: 401 }); }", "", "unknown"),
    ("try { await pay(); } catch (error) { if (error instanceof AuthError) return new Response('', { status: 403 }); }", "", "unknown"),
    ("const order = await find(id);\n  if (order.shipped) return new Response('', { status: 403 });", "", "unknown"),
])
def test_what_a_handler_does_with_a_stranger(stranger, does, auth, happens):
    assert stranger({"app/api/orders/route.ts": f"import {{ requireUser, requireUserId }} from '@/lib/guard';\nexport async function DELETE(request) {{\n  {does}\n"
                                                "  await db.order.deleteMany();\n  return new Response('');\n}\n",
                     "lib/guard.ts": auth or "export const nothing = 1;\n"}) == happens


# ── A handler that the application wraps in a function of its own ─────────────


@pytest.mark.parametrize("wrapper, handler, happens", [
    ("export const wrap = (handler) => async (request, context) => {\n  const user = await getUser(request);\n"
     "  if (!user) return new Response('', { status: 401 });\n  return handler(request, { ...context, user });\n};\n", "async (request) => {", "refused"),
    ("export function wrap(handler) {\n  return async function (request, context) {\n    const session = await auth();\n"
     "    if (!session) throw new Error('nobody');\n    return handler(request, context);\n  };\n}\n", "async (request) => {", "refused"),
    # It only hands on who is calling, if anybody. Then it is the handler that has to look.
    ("export const wrap = (handler) => async (request) => {\n  const user = await getUser(request);\n  return handler(request, { user });\n};\n",
     "async (request) => {", "let in"),
    ("export const wrap = (handler) => async (request) => {\n  const user = await getUser(request);\n  return handler(request, { user });\n};\n",
     "async (request, { user }) => {\n  if (!user) return new Response('', { status: 401 });", "refused"),
    # It catches errors, and knows nothing about callers.
    ("export const wrap = (handler) => async (request) => {\n  try {\n    return await handler(request);\n  } catch (error) {\n"
     "    return Response.json({ error: 'failed' }, { status: 500 });\n  }\n};\n", "async (request) => {", "let in"),
])
def test_a_wrapper_of_the_application_is_judged_by_its_code(stranger, wrapper, handler, happens):
    assert stranger({"app/api/orders/route.ts": f"import {{ wrap }} from '@/lib/wrap';\nexport const DELETE = wrap({handler}\n  await db.order.deleteMany();\n"
                                                "  return new Response('');\n});\n", "lib/wrap.ts": wrapper}) == happens


@pytest.mark.parametrize("made, happens", [
    ("withAuth(async (request) => {", "refused"), ("procedure.handler(async (request) => {", "unknown"), ("withSession(async (request) => {", "unknown")])
def test_a_wrapper_of_a_library_is_judged_by_its_name(stranger, made, happens):
    assert stranger({"app/api/orders/route.ts": f"import {{ withAuth, withSession, procedure }} from 'some-library';\nexport const DELETE = {made}\n"
                                                "  await db.order.deleteMany();\n  return new Response('');\n});\n"}) == happens


# ── Who is calling, and what the caller wrote ─────────────────────────────────

FIND = "const user = await User.findById(WHERE);\n  if (!user) return res.status(404).end();\n  KEEP = user;\n  next();"
FOUND = "async (req, res) => { await db.query('DELETE FROM orders WHERE id = $1', [KEEP.id]); res.end(); }"


@pytest.mark.parametrize("inside, handler, refused", [
    # The one whose id stands in the address is not the one who calls.
    (FIND.replace("WHERE", "req.params.userId").replace("KEEP", "req.targetUser"), FOUND.replace("KEEP", "req.targetUser"), False),
    (FIND.replace("WHERE", "req.body.userId").replace("KEEP", "req.user"), FOUND.replace("KEEP", "req.user"), False),
    (FIND.replace("WHERE", "req.session.userId").replace("KEEP", "req.user"), FOUND.replace("KEEP", "req.user"), True),       # nobody is found for a stranger
    (FIND.replace("WHERE", "req.session.userId").replace("KEEP", "req.user").replace("404", "401"), FOUND.replace("KEEP", "req.user"), True),
    ("const { customerId } = req.body;\n  if (!customerId) return res.status(403).end();\n  next();", DROP, False),
    ("if (!req.session.cart) return res.redirect('/shop');\n  next();", DROP, False),
    ("if (!req.get('X-Requested-With')) return res.status(400).end();\n  next();", DROP, False),
    ("if (req.get('X-API-Key') !== process.env.KEY) return res.status(401).end();\n  next();", DROP, True),
    ("if (!(await captcha.verify(req.body.captchaToken))) return res.status(400).end();\n  next();", DROP, False),
])
def test_somebody_who_is_named_in_a_request_is_not_the_caller(stranger, inside, handler, refused):
    says = stranger({"app.js": f"const app = require('express')();\nasync function first(req, res, next) {{\n  {inside}\n}}\napp.delete('/orders/:userId', first, {handler});\n"})
    assert (says == "refused") is refused


def test_a_function_that_is_named_for_a_check_has_to_know_who_calls(stranger):
    """ensureCustomerExists() looks up the customer of an order."""
    helper = "async function ensureCustomerExists(id) { const one = await Customer.findById(id); if (!one) throw new NotFound(); }\n"
    handler = "async (req, res) => { await ensureCustomerExists(req.body.customerId); await db.query('DELETE FROM orders WHERE id = $1', [req.params.id]); res.end(); }"
    assert stranger({"app.js": f"const app = require('express')();\n{helper}app.delete('/orders/:id', {handler});\n"}) == "let in"


@pytest.mark.parametrize("code, says", [
    ("req.user", True), ("req.session.userId", True), ("ctx.state.user", True), ("event.locals.user", True), ("req.headers['x-api-key']", True), ("req.get('Authorization')", True),
    ("cookies().get('sid')", True), ("(await cookies()).get('token')", True), ("req.cookies.jwt", True),
    ("req.session.cart", False), ("req.session.csrfToken", False), ("req.headers['accept-language']", False), ("req.get('User-Agent')", False), ("cookies().get('theme')", False),
    ("req.body.user", False), ("req.params.id", False), ("req.targetUser = user", False)])
def test_what_says_who_is_calling(code, says):
    assert js_access.says_who(code) is says


def test_where_a_name_comes_from():
    his, written = js_access.origins("const { userId } = getAuth(req);\nconst { orderId, token } = req.body;\nconst order = await find(orderId);\nconst mine = await find(userId);\nconst page = 3;\n")
    assert his == {"userId", "token", "mine"} and written == {"orderId", "order"}


# ── Small parts ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("code, flat", [
    ("console.log(user); next();", "next();"),
    ("if (!user) console.error('nobody', { at: f(1) });\nnext();", "next();"),
    ("if (!user) { log(1); } else { audit(who); }\nnext();", "next();"),
    ("if (!user) { log(1); return; }\nnext();", "if (!user) { 0 ; return; }next();")])
def test_what_only_writes_something_down_is_left_out(code, flat):
    clean = js_access.without_logs(code)
    assert len(clean) == len(code)                                # everything else stays at its place
    assert "".join(clean.split()).lstrip("0;") == "".join(flat.split())


@pytest.mark.parametrize("source", [
    "export async function POST() {\n" + "const a = await auth();" * 6000 + "\n}",
    "if (cookies().get(a) && " * 6000,
    "if (" * 20000 + ")" * 20000,
    "const a = <" * 14000,
    "const a = b => " * 8000,
    "const f = (x) =>" + "\\n  x +" * 20000])
def test_code_that_a_program_wrote_takes_no_time(source):
    began = time.perf_counter()
    js_access.checks_inside(source, js_data_access.index_functions([("a.js", source)]))
    assert time.perf_counter() - began < 20
