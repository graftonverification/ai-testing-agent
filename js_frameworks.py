"""
js_frameworks.py — how the parts of a JavaScript or TypeScript application are connected.

- Which file and name an import means: `Modules`.
- Express, Koa and Hono: a router gets the front of its address where it is mounted, often in another
  file: app.use('/users', requireUser, userRoutes). `Routers` follows that, with the checks on the way.
- Next.js: the address of a route is the place of its file, app/api/orders/[id]/route.ts or
  pages/api/orders/[id].ts. `next_address` and `next_handlers` read it.
- Prisma: the tables stand in schema.prisma. `prisma_models` reads them.
- Functions of the application that send a request: request('/api/orders'), and api.get('/api/orders')
  of an object with a get() of its own. `ways` finds those.

Like js_data_access.py this reads text: there is no JavaScript parser in the standard library. Where
it cannot follow the source it says so, and the audit asks a person instead of reporting a fault.
"""

from __future__ import annotations

import functools
import posixpath
import re
from typing import Callable, Dict, Iterable, List, NamedTuple, Optional, Sequence, Set, Tuple

import js_data_access
import shapes

METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
Key = Tuple[str, str]      # a file, and a name in it; "" for a default export without a name

_NAME = r"[A-Za-z_$][\w$]*"
_DOTTED = _NAME + r"(?:\??\." + _NAME + r")*"
_VALUE = re.compile(r"\$\{\s*(" + _NAME + r")\s*\}")


def _line(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


# ── Where a piece of code ends ────────────────────────────────────────────────


@functools.lru_cache(maxsize=16)
def _ends(source: str) -> Dict[int, int]:
    """Where each bracket and each text of a script begins → behind its end."""
    read = shapes.script(source)
    return {**dict(read.texts), **read.closed}


def _expression_end(source: str, at: int) -> int:
    """Where the expression ends that begins here: at a ; or a , or at the end of a line that does not go on."""
    ends, begun = _ends(source), at
    while at < len(source):
        if at in ends:
            at = ends[at]
            continue
        if source[at] in ";,)}]":
            return at
        if source[at] == "\n" and source[begun:at].strip():
            behind = re.compile(r"\s*").match(source, at).end()
            if not re.search(r"(?:=>|[=+?:&|(.])\s*\Z", source[begun:at]) and source[behind:behind + 1] not in tuple(".?:+&|"):
                return at
        at += 1
    return at


def _code_from(source: str, at: int) -> str:
    """A function or an expression from here to its end: (request) {...}, or = withUser(async (request) => {...})."""
    start = source.find("(", at)
    end = _ends(source).get(start, 0) if start >= 0 else 0
    if not end:
        return ""
    body = re.compile(r"\s*(?::[^={;]{0,400}?)?(?:=>\s*)?(?=\{)").match(source, end)
    arrow = re.compile(r"\s*(?::[^={;]{0,400}?)?=>\s*").match(source, end)
    if body:
        end = _ends(source).get(body.end(), end)
    elif arrow:                                                   # (path) => fetch(path)
        end = _expression_end(source, arrow.end())
    return source[at:end]


# ── Which file and name an import means ───────────────────────────────────────

_IMPORTED = re.compile(
    r"\bimport\s+(?P<names>[\w$\s{},*]{1,4000}?)\s+from\s*['\"](?P<file>[^'\"\n]+)['\"]"
    r"|\b(?:const|let|var)\s+(?P<taken>" + _NAME + r"|\{[^}]{1,4000}\})\s*=\s*require\(\s*['\"](?P<from>[^'\"\n]+)['\"]\s*\)"
    r"(?:\.(?P<part>" + _NAME + r"))?")
_PASSED_ON = re.compile(r"\bexport\s+(?:\*(?:\s+as\s+(?P<whole>" + _NAME + r"))?|\{(?P<names>[^}]*)\})\s*from\s*['\"](?P<file>[^'\"\n]+)['\"]")
_DEFAULT = re.compile(r"\bexport\s+default\s+(?:async\s+)?(?:(?:function\b\s*\*?|class\b)\s*)?(?!(?:function|class|async|new|await)\b)(" + _NAME + r")"
                      r"|\bmodule\.exports\s*=\s*(" + _NAME + r")\s*(?=[;\n]|\Z)")
_GIVEN = re.compile(r"\bexport\s*\{(?P<listed>[^}]*)\}(?!\s*from)|\bmodule\.exports\s*=\s*\{(?P<several>[^{}]*)\}"
                    r"|\b(?:module\.)?exports\.(?P<name>" + _NAME + r")\s*=\s*(?P<value>" + _NAME + r")")
_REQUIRED = re.compile(r"require\(\s*['\"]([^'\"\n]+)['\"]\s*\)(?:\.(" + _NAME + r"))?")
_CONSTANT = re.compile(r"(?<![\w$.])const\s+(" + _NAME + r")\s*(?::\s*string\s*)?=\s*(['\"`])((?:(?!\2)[^\\\n])*)\2(?!\s*(?:\+|\?|\|\|))")


def _pairs(names: str) -> List[Tuple[str, str]]:
    """`a, b as c, d: e` as (name there, name here): (a, a), (b, c), (d, e)."""
    return [(given, here or given) for given, here in
            re.findall(r"(" + _NAME + r")\s*(?:(?:\bas\b|:)\s*(" + _NAME + r"))?", re.sub(r"\btype\s+(?=\w)", "", names))]


def _taken(source: str) -> Dict[str, Tuple[str, str]]:
    """What a file imports: the name here → (the address of the import, the name there)."""
    taken = {}
    for m in _IMPORTED.finditer(source):
        address, names = m.group("file") or m.group("from"), m.group("names") or m.group("taken")
        if m.group("from") and address[0] != "." and re.match(r"\s*\(", source[m.end():m.end() + 9]):
            continue                                              # const router = require('express').Router() is made here
        outside, _, braces = names.partition("{")
        for given, here in _pairs(braces.partition("}")[0]):
            taken[here] = (address, given)
        whole = re.search(r"\*\s*as\s+(" + _NAME + ")", outside)
        first = re.match(r"\s*(?:type\s+)?(" + _NAME + ")", outside)
        if whole:
            taken[whole.group(1)] = (address, "*")
        elif first:
            taken[first.group(1)] = (address, m.group("part") or "default")
    return taken


def _given(source: str) -> Dict[str, str]:
    """What a file gives away: the name outside → the name here."""
    given: Dict[str, str] = {}
    for m in _GIVEN.finditer(source):
        if m.group("name"):
            given[m.group("name")] = m.group("value")
        elif m.group("listed") is not None:
            given.update({outside: inside for inside, outside in _pairs(m.group("listed"))})
        else:
            given.update({outside: inside for outside, inside in _pairs(m.group("several"))})
    for m in _DEFAULT.finditer(source):
        given.setdefault("default", m.group(1) or m.group(2))
    return given


def _passed_on(source: str) -> List[Tuple[str, str, str]]:
    """What a file gives away from another one, as (name outside, address, name there). * stands for every name."""
    passed = []
    for m in _PASSED_ON.finditer(source):
        if m.group("names") is None:
            passed.append((m.group("whole") or "*", m.group("file"), "*"))
        else:
            passed += [(outside, m.group("file"), inside) for inside, outside in _pairs(m.group("names"))]
    return passed


class Modules:
    """The JavaScript and TypeScript files of an application, and what they take from each other."""

    def __init__(self, sources: Iterable[Tuple[str, str]]):
        self.sources = dict(sources)
        self.taken = {file: _taken(source) for file, source in self.sources.items()}
        self._given = {file: _given(source) for file, source in self.sources.items()}
        self._passed = {file: _passed_on(source) for file, source in self.sources.items()}
        self._texts: Dict[str, Dict[str, str]] = {}
        self._places: Dict[str, List[Tuple[str, str]]] = {}       # last part of the name an import uses → [(that name, file)]
        for file in self.sources:
            place = re.sub(r"(/index)?\.\w+$", "", file)
            self._places.setdefault(place.rpartition("/")[2], []).append((place, file))

    def meant(self, file: str, address: str) -> List[str]:
        """The files an import may mean: './http' is http.ts or http/index.ts beside this file, '@/lib/http' any lib/http."""
        beside = address.startswith(".")
        name = posixpath.normpath(posixpath.join(posixpath.dirname(file), address)) if beside else re.sub(r"^[@~#][\w-]*/", "", address)
        name = re.sub(r"(/index)?(\.[cm]?[jt]sx?)?$", "", name)
        return [f for place, f in self._places.get(name.rpartition("/")[2], [])
                if place == name or not beside and "/" in address and place.endswith("/" + name)]

    def outside(self, file: str, name: str, depth: int = 0) -> Optional[Key]:
        """Where the thing is made that a file gives away under a name, through the files that only pass it on."""
        if depth > 5:
            return None
        here = self._given[file].get(name)
        if here:
            return self.inside(file, here, depth + 1)
        for given, address, there in self._passed[file]:
            if given in (name, "*"):
                for other in self.meant(file, address):
                    found = self.outside(other, name if given == "*" else there, depth + 1)
                    if found and (given != "*" or self.place(*found) is not None):
                        return found
        return None if name == "*" else (file, "" if name == "default" else name)

    def inside(self, file: str, name: str, depth: int = 0) -> Optional[Key]:
        """Where the thing is made that a file uses under a name. None when it comes from a library."""
        taken = self.taken[file].get(name)
        if taken is None:
            return file, name
        return next((found for other in self.meant(file, taken[0]) for found in [self.outside(other, taken[1], depth + 1)] if found), None)

    def made_of(self, file: str, expression: str) -> Optional[Key]:
        """Where the thing is made that an expression means: userRoutes, users.router, require('./users')."""
        expression = re.sub(r"\.default$", "", expression.strip())
        required = _REQUIRED.fullmatch(expression)
        dotted = re.fullmatch(r"(" + _NAME + r")\.(" + _NAME + ")", expression)
        if required:
            address, name = required.group(1), required.group(2) or "default"
        elif dotted and dotted.group(1) in self.taken[file]:
            address, name = self.taken[file][dotted.group(1)][0], dotted.group(2)
        else:
            return self.inside(file, expression) if re.fullmatch(_NAME, expression) else None
        return next((found for other in self.meant(file, address) for found in [self.outside(other, name)] if found), None)

    def place(self, file: str, name: str) -> Optional[int]:
        """Where a file makes the thing of this name: the place behind the name."""
        found = re.search(r"(?<![\w$.])(?:const|let|var|function|class)\s*\*?\s*" + re.escape(name) + r"(?![\w$])", self.sources[file]) if name else None
        return found.end() if found else None

    def code(self, key: Optional[Key]) -> str:
        """The code of a function, or "" when it is not in this application."""
        at = self.place(*key) if key else None
        return _code_from(self.sources[key[0]], at) if key and at is not None else ""

    def texts(self, file: str) -> Dict[str, str]:
        """The texts that a file knows by a name, its own and those it imports: const API_URL = '/api'."""
        if file not in self._texts:
            self._texts[file] = known = constants(self.sources[file])
            for name in self.taken[file]:
                made = self.inside(file, name)
                if made and made[0] != file and made[1]:
                    text = constants(self.sources[made[0]]).get(made[1])
                    if text is not None:
                        known[name] = text
        return self._texts[file]


@functools.lru_cache(maxsize=256)
def _constants(source: str) -> Tuple[Tuple[str, str], ...]:
    found = [(m.group(1), m.group(3)) for m in _CONSTANT.finditer(source)]
    names = [name for name, _ in found]
    return tuple((name, text) for name, text in found if names.count(name) == 1)


def constants(source: str) -> Dict[str, str]:
    """The texts that a file gives a name once."""
    return dict(_constants(source))


def _filled_in(text: str, known: Dict[str, str]) -> str:
    """A text with the constants in their place: ${API_URL}/orders is /api/orders."""
    for _ in range(3):
        text = _VALUE.sub(lambda m: known.get(m.group(1), m.group(0)), text)
    return text


def _spelled(expression: str, known: Dict[str, str]) -> Optional[str]:
    """The text an expression stands for, as in API + '/users'. None when the source does not show it."""
    whole = ""
    for part in shapes._split_top(expression, "+"):
        text = shapes._ONE_TEXT.fullmatch(part.strip())
        value = text.group(2) if text else known.get(part.strip())
        if value is None:
            return None
        whole += value
    whole = _filled_in(whole, known)
    return None if "${" in whole else whole


# ── Who checks the caller ─────────────────────────────────────────────────────

_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
# What a function does that makes or ends a session, or fills in its parts. It does not ask who is calling.
_MAKES = set("create set sign generate issue make new delete destroy clear revoke invalidate hash send save store insert add update encode "
             "encrypt log logout login register refresh request write build render use init initialize reset assign grant remove end start "
             "count list map format connect".split())
_NOT_A_CHECK = set("optional maybe anonymous public storage limit limiter provider config options error".split())
_THE_CALLER = set("auth authenticate authenticated authentication authorize authorise authorized authorised authorization authorisation session "
                  "jwt guard protect protected".split())
_WHO = set("identity principal claims bearer".split())               # getIdentity(), and not emailIdentity()
_A_SETTING = set("secret name key age ttl lifetime duration expiry expires store path prefix url".split())     # sessionSecret()
_RIGHTS = set("access permission permissions role roles admin owner ownership membership allowed authorized scope scopes".split())
_PEOPLE = set("user login signin member account tenant workspace organization organisation team customer".split())
_SECRET_WORDS = set("signature hmac webhook secret key caller".split())
_OF_A_REQUEST = re.compile(r"\b(?:req|request|headers?|cookies?|ctx|context|event|c)\b")
_CALLED = re.compile(r"(?<![\w$.])(" + _DOTTED + r")\s*(?:<[^()<>]{0,200}>)?\(")
_REFUSES = re.compile(r"\b(?:status|sendStatus|code|statusCode)\s*[(:=]\s*40[13]\b|['\"`](?:unauthori[sz]ed|unauthenticated|forbidden|not authenticated)\b",
                      re.IGNORECASE)
# The secret of a caller, as it is read. headers: { Authorization: key } sends one, and is no check.
_READS_A_SECRET = re.compile(
    r"\bheaders?\b\s*(?:\(\s*\)\s*\)?)?\s*(?:\??\.\s*get\s*\(|\[|\()\s*['\"`](?:authorization|x-api-key|stripe-signature|x-hub-signature[\w-]*|svix-signature|x-signature)['\"`]"
    r"|\bheaders\??\.authorization\b(?!\s*=[^=])|\bCRON_SECRET\b"
    r"|\bcookies\b\s*(?:\(\s*\)\s*\)?)?\s*\??\.\s*get\s*\(\s*['\"`][^'\"`]*(?:session|token|auth)", re.IGNORECASE)
_TOO_COMMON = set("get set has find json text then catch map filter send status next log error info warn push parse create update delete "
                  "remove save load run execute query handle handler".split())


def asks_who_calls(name: str, arguments: str = "") -> bool:
    """Whether the name of a function says that it looks at who is calling, or at what that caller may do."""
    parts = [[word.lower() for word in _WORDS.findall(part)] for part in re.split(r"\??\.", name)]
    last, said = parts[-1], {word for part in parts for word in part}
    if not last or last[0] in _MAKES or said & _NOT_A_CHECK:
        return False
    words, first = set(last), last[0]
    if words & _THE_CALLER and last[-1] not in _A_SETTING or any(part in (["auth"], ["jwt"], ["session"]) for part in parts[:-1]):
        return True                                               # getServerSession, supabase.auth.getUser, jwt.verify
    if last[-1] in _WHO:
        return first in {"get", "require", "verify", "resolve", "current", "load", "extract", "read"}
    if "token" in words:                                          # getToken({ req }), and not getToken() of another service
        return first in {"verify", "validate", "check", "require", "decode", "authenticate"} or bool(_OF_A_REQUEST.search(arguments))
    if "user" in words and (words & {"current", "server", "signed", "logged", "request", "cookie", "cookies", "headers"}
                            or last == ["get", "user"] and (not arguments.strip() or _OF_A_REQUEST.search(arguments))):
        return True
    return (first in {"has", "check", "verify", "ensure", "require", "assert", "validate", "enforce", "is"} and bool(words & _RIGHTS)
            or first in {"require", "ensure", "enforce", "verify", "assert"} and bool(words & _PEOPLE)
            or first in {"verify", "validate", "check"} and bool(words & _SECRET_WORDS)
            or first == "can" and len(last) > 1 or last in (["construct", "event"], ["timing", "safe", "equal"]))


# What a middleware does to answer a request itself, or to end it: res.status(401), throw, next(error).
_ENDS_A_REQUEST = re.compile(r"\b(?:status|sendStatus|code|statusCode|writeHead|redirect|reject|abort|json|send|end|render)\s*(?:\(|=(?!=))|\bthrow\b"
                             r"|\bnext\s*\(\s*[^)\s]")
_HANDS_ON = re.compile(r"\bnext\s*\(\s*\)")
_FAILS_FOR_STRANGERS = re.compile(r"(?<![\w$])(?:verify|decode|validate|authenticate|require|ensure|assert|check)[\w$]*\s*\(", re.IGNORECASE)
_FILLS_IN = re.compile(r"\b(?:req|request|ctx|context|c|res\s*\.\s*locals|state)\s*\.\s*(" + _NAME + r")\s*=(?!=)")
# These give back nothing for somebody who is not signed in. They turn nobody away.
_ONLY_ASKS = re.compile(r"\b(?:const|let|var)\s+(?P<answer>" + _NAME + r"|\{[^=;]{1,200}\})\s*=\s*await\s+"
                        r"(?P<name>getServerSession|auth|getSession|getToken|currentUser|" + _DOTTED + r"\.auth\.(?:getUser|getSession))\s*\(")


def _lets_everybody_pass(code: str) -> bool:
    """Whether a middleware hands every request on: it calls next(), and nothing in it can turn a caller away."""
    fails = _FAILS_FOR_STRANGERS.search(code) and not re.search(r"\bcatch\b", code)
    return bool(_HANDS_ON.search(code)) and not _ENDS_A_REQUEST.search(code) and not fails


def _stops_without(code: str, filled: Iterable[str]) -> bool:
    """Whether code stops a stranger because of what a middleware did not fill in: if (!req.user), or req.user.id, which fails."""
    for name in filled:
        said = r"(?<![\w$])(?:req|request|ctx|context|c|res\s*\.\s*locals|state)\s*\.\s*" + re.escape(name) + r"(?![\w$])"
        if re.search(r"!\s*" + said + "|" + said + r"\s*(?:\.|\[|[=!]==?|&&|\|\||\?(?!\.))|\bif\s*\([^{;]*" + said, code):
            return True
        if re.search(r"\{[^{}]*(?<![\w$])" + re.escape(name) + r"(?![\w$])[^{}]*\}\s*=\s*(?:req|request|ctx|context|c|res\.locals)\b", code):
            return True                                           # const { user } = req
    return False


def idle_checks(names: Iterable[str], code: str, index: js_data_access.FunctionIndex) -> List[str]:
    """Those checks of a route that let everybody pass, when its handler does not stop a stranger either."""
    idle = []
    for name in names:
        there = index.get(name.rpartition(".")[2], [])
        if len(there) == 1 and _lets_everybody_pass(there[0][1]):
            behind = [code] + [index[called][0][1] for called in {m.group(1).rpartition(".")[2] for m in _CALLED.finditer(code)}
                               if len(index.get(called, [])) == 1 and called not in _TOO_COMMON and index[called][0][1] != there[0][1]]
            if not any(_stops_without(part, _FILLS_IN.findall(there[0][1])) for part in behind):
                idle.append(name)
    return idle


def _never_looked_at(code: str) -> List[str]:
    """What asks who is calling and whose answer the code never mentions again: const session = await auth();"""
    unused = []
    for m in _ONLY_ASKS.finditer(code):
        answers = re.findall(_NAME, re.sub(_NAME + r"\s*:", "", m.group("answer")))
        if answers and not any(re.search(r"(?<![\w$.])" + re.escape(answer) + r"(?![\w$])", code[m.end():]) for answer in answers):
            unused.append(m.group("name"))
    return unused


def checks_inside(code: str, index: js_data_access.FunctionIndex, depth: int = 2, without: Iterable[str] = ()) -> List[str]:
    """What in the code of a handler looks at who is calling, also in the functions it calls."""
    without = [*without, *_never_looked_at(code)]
    found: List[str] = []
    called = []
    for m in _CALLED.finditer(code):
        name = m.group(1).replace("?", "")
        if name in without:
            continue
        called.append(name)
        # A function deeper down compares secrets for other reasons too, as one that asks whether a proxy can be trusted.
        if name not in found and not (depth < 2 and name.endswith("timingSafeEqual")) \
                and asks_who_calls(name, (shapes.arguments_of(code, m.end() - 1) or [""])[0]):
            found.append(name)
    if _READS_A_SECRET.search(code):
        found.append("reads a header or cookie of the caller")
    if depth == 2 and _REFUSES.search(code):                      # only the handler itself: a function that reports errors knows 401 too
        found.append("refuses with 401 or 403")
    if not found and depth:
        for name in dict.fromkeys(called):
            owner, _, last = name.rpartition(".")
            there = index.get(last, [])
            if len(there) == 1 and there[0][1] != code and not (owner and last in _TOO_COMMON):
                inner = checks_inside(there[0][1], index, depth - 1)
                if inner:
                    return [name]
    return found[:3]


# ── Express, Koa and Hono: where a router is mounted ──────────────────────────

_ROUTER_MADE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(?P<name>" + _NAME + r")\s*(?::[^=;\n]{0,120})?=\s*(?:await\s+)?(?:new\s+)?"
                          r"(?:(?:" + _NAME + r"|require\(\s*['\"][^'\"]+['\"]\s*\))\s*\.\s*)?(?P<kind>express|Router|PromiseRouter|Koa|Hono|OpenAPIHono)\s*(?:<[^()]{0,200}>)?(?=\()")
_PREFIXED = re.compile(r"(?<![\w$.])(" + _NAME + r")\s*\.\s*prefix\(\s*(['\"`])(/[^'\"`\n]*)\2")
_USE = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?(" + _NAME + r")\s*\.\s*(use|route|all)\s*(?=\()")
# What an application calls itself. Its routes have no address in front of them.
_WHOLE_APPLICATION = {"app", "server", "application"}
# for (const file of readdirSync('routes')) app.use(require('./routes/' + file)): no router is named.
_LOADS_BY_ITSELF = re.compile(r"\breaddir|\bglob(?:Sync)?\s*\(|import\.meta\.glob|\brequire\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*\))\S")
# express-session and passport keep track of a visitor. They turn nobody away.
_KEEPS_TRACK = re.compile(r"(?:^|\.)(?:express|cookie)?-?_?session$|^passport\.initialize$", re.IGNORECASE)
# What a library is given a whole address for. What it answers there does not stand in this source.
_LIBRARY = re.compile(r"graphql|yoga|apollo|trpc|proxy|swagger|redoc|static|handler|serve|express_?middleware|inngest|uploadthing", re.IGNORECASE)
_NO_LIBRARY = re.compile(r"error|not_?found|limit|log|catch|async|fallback|missing|valid", re.IGNORECASE)
_INLINE = re.compile(r"(?:async\s*)?(?:function\b|\(|" + _NAME + r"\s*=>)")
_FOR_ERRORS = re.compile(r"(?:async\s*)?(?:function\s*\w*\s*)?\(\s*_?(?:err|error|e)\b")


class Front(NamedTuple):
    """What stands in front of the routes of a router, and the access checks that a request passes on the way there."""
    path: str
    guards: Tuple[str, ...] = ()


class _Made(NamedTuple):
    at: int
    prefix: str = ""                # of its own: new Router({ prefix: '/users' })
    whole: bool = False             # express(): the application itself, until it is mounted somewhere


class _Use(NamedTuple):
    line: int
    paths: Optional[List[str]]      # None when the source does not show them
    guards: Tuple[str, ...]
    mounts: bool


def _routers_made(source: str, known: Dict[str, str]) -> Dict[str, _Made]:
    made = {}
    for m in _ROUTER_MADE.finditer(source):
        options = (shapes.arguments_of(source, m.end()) or [""])[0]
        prefix = _spelled(shapes.option(options, "prefix") or "''", known) if options.startswith("{") else ""
        behind = re.compile(r"\s*\.\s*basePath\(\s*(['\"`])([^'\"`\n]*)\1").match(source, _ends(source).get(m.end(), m.end()))
        made[m.group("name")] = _Made(m.start(), behind.group(2) if behind else prefix or "", m.group("kind") in ("express", "Koa"))
    for m in _PREFIXED.finditer(source) if made else ():
        if m.group(1) in made:
            made[m.group(1)] = made[m.group(1)]._replace(prefix=m.group(3))
    return made


def _sometimes(source: str, at: int) -> bool:
    """Whether this place runs only under a condition: if (process.env.AUTH0) { app.use(checkJwt) }."""
    return any(start < at < end and source[start] == "{" and re.search(r"\bif\s*\([^{}]*\)\s*\Z", source[max(0, start - 300):start])
               for start, end in shapes.script(source).closed.items())


class Routers:
    """The routers of an application: what stands in front of each, and who checks the caller on the way."""

    def __init__(self, modules: Modules, is_guard: Callable[[str], bool], index: js_data_access.FunctionIndex):
        self._modules, self._is_guard, self._index = modules, is_guard, index
        self.made = {file: _routers_made(source, modules.texts(file)) for file, source in modules.sources.items()}
        self._uses: Dict[Key, List[_Use]] = {}
        self._mounted: Dict[Key, List[Tuple[Key, _Use]]] = {}
        self._libraries: List[Tuple[Key, str, str]] = []          # (router, path, who answers there)
        self._all_traced = True                                   # it is known what every app.use() is given
        for file, source in modules.sources.items():
            for m in _USE.finditer(source):
                self._read(file, source, m)
            if any(key[0] == file and self._is_router(*key) for key in self._uses):
                self._all_traced = self._all_traced and not _LOADS_BY_ITSELF.search(source)

    def _router(self, file: str, expression: str) -> Optional[Key]:
        """The router that an argument of app.use() means, if it is one: userRoutes, users.routes(), createUserRoutes(db)."""
        expression = re.sub(r"\.routes\(\s*\)$", "", expression)
        made = self._modules.made_of(file, expression)
        factory = None if made else re.match(r"(?!require\b)(" + _NAME + r"(?:\." + _NAME + r")?)\s*\(", expression)
        made = made or (self._modules.made_of(file, factory.group(1)) if factory else None)
        if made is None:
            return None
        there = self.made[made[0]]
        if not factory and made[1] in there:
            return made
        code = self._modules.code(made) if factory and made[1] else ""
        at = self._modules.place(*made) if code else None
        inside = [name for name, router in there.items() if not made[1] or at is not None and at < router.at < at + len(code)]
        return (made[0], inside[0]) if len(inside) == 1 else None

    def _check(self, part: str) -> str:
        """The name of a middleware that turns callers away who have no right, and "" for any other."""
        if _FOR_ERRORS.match(part):
            return ""
        if _INLINE.match(part):
            return "a check in place" if checks_inside(part, self._index) else ""
        called = re.match(_DOTTED, part)
        name = called.group() if called else ""
        if not name or _KEEPS_TRACK.search(name) or _NO_LIBRARY.search(name):
            return ""
        there = self._index.get(name.rpartition(".")[2], [])
        says_401 = len(there) == 1 and re.search(r"\b401\b", there[0][1]) and checks_inside(there[0][1], self._index)
        return name if self._is_guard(name) or says_401 else ""

    def _is_router(self, file: str, name: str) -> bool:
        """Whether name.use() may mount a router: not passport.use(), and not i18n.use()."""
        return name in self.made[file] or re.search(r"app|router|server|api", name, re.IGNORECASE) is not None

    def _traced(self, file: str, part: str) -> bool:
        """Whether an argument of app.use() is known to mount nothing: a text, a function in place, something of a library,
        or a function of the application without a router in it."""
        called = re.match(_DOTTED, part)
        if part[0] in "'\"`{" or _INLINE.match(part) or not called:
            return True
        taken = self._modules.taken[file].get(called.group().partition(".")[0])
        if taken and not self._modules.meant(file, taken[0]):
            return taken[0][:1].isalpha()                         # express, cors. '@/routes' that nobody finds may be a router
        code = self._modules.code(self._modules.made_of(file, called.group()))
        return bool(code) and not re.search(r"(?:Router|express|Koa|Hono)\s*\(|\.\s*(?:use|route)\s*\(", code)

    def forgotten(self, router: Key) -> bool:
        """Whether nothing mounts this router, although the application mounts its others, each by its name."""
        others = {file for file, _ in self._mounted} - {router[0]}
        return self._all_traced and bool(others) and router not in self._mounted and self.fronts(router) is None

    def _answers_all(self, file: str, part: str) -> str:
        """Who answers every request that gets here: a library, or a function that hands nothing on. "" when they go on."""
        if _INLINE.match(part):
            head = re.match(r"(?:async\s*)?(?:function\s*\w*\s*)?\(([^()]*)\)", part)
            takes = [name for name in (head.group(1).split(",") if head else []) if name.strip()]
            return "a function in place" if len(takes) == 2 and not re.search(r"\b404\b|not\s?found", part, re.IGNORECASE) else ""
        called = re.match(_DOTTED, part)
        name = called.group() if called else ""
        own = self._modules.made_of(file, name) if name else None
        if own and own[0] != file:                                # a function of the application: its code says what it does
            return ""
        return name if name and _LIBRARY.search(name) and not _NO_LIBRARY.search(name) else ""

    def _read(self, file: str, source: str, m) -> None:
        name, how = m.groups()
        given = [argument for argument in shapes.arguments_of(source, m.end()) if argument]
        if not given or how == "route" and len(given) < 2:        # app.route('/orders').get(...) mounts nothing
            return
        paths, rest = self._paths(given, self._modules.texts(file))
        parts = [part.strip() for argument in rest for part in
                 (shapes._split_top(argument[1:-1], ",") if argument.startswith("[") else [argument]) if part.strip()]
        routers = {part: router for part in parts for router in [self._router(file, part)] if router and router != (file, name)}
        sometimes = _sometimes(source, m.start())
        guards = [] if sometimes else [check for part in parts if part not in routers for check in [self._check(part)] if check]
        use = _Use(_line(source, m.start()), paths, tuple(guards), bool(routers))
        self._uses.setdefault((file, name), []).append(use)
        for router in routers.values():
            self._mounted.setdefault(router, []).append(((file, name), use))
        if how == "use" and self._is_router(file, name):
            self._all_traced = self._all_traced and all(part in routers or self._traced(file, part) for part in parts)
        who = self._answers_all(file, parts[-1]) if parts and not routers else ""
        self._libraries += [((file, name), path, f"`{who}` in `{file}`") for path in paths or [] if who and path.strip("/")]

    @staticmethod
    def _paths(given: List[str], known: Dict[str, str]) -> Tuple[Optional[List[str]], List[str]]:
        """The addresses that app.use() is told, and what else it is given."""
        first = given[0]
        listed = [part.strip() for part in shapes._split_top(first[1:-1], ",") if part.strip()] if first.startswith("[") else [first]
        found = [_spelled(part, known) for part in listed]
        if found and None not in found:
            return [re.sub(r"/?[{(]?\.?\*.*$", "", path or "") for path in found], given[1:]      # /admin/* is all behind /admin
        unknown = first[0] in "`'\"" or len(shapes._split_top(first, "+")) > 1 or re.fullmatch(
            r"[\w$.]*(?:prefix|path|base|url|root|mount|version)\w*|[A-Z][A-Z\d_]*", first, re.IGNORECASE if "." in first else 0)
        return (None, given[1:]) if len(given) > 1 and unknown else ([""], given)

    def guards(self, router: Key, line: int, path: str) -> List[str]:
        """The checks that stand before this line on the same router: router.use(requireUser), app.use('/admin', requireAdmin)."""
        return [guard for use in self._uses.get(router, []) if use.line < line and not use.mounts
                and any((path.rstrip("/") + "/").startswith(front.rstrip("/") + "/") for front in use.paths or []) for guard in use.guards]

    def fronts(self, router: Key, seen: Sequence[Key] = ()) -> Optional[List[Front]]:
        """What stands in front of the routes of this router, for each place where it is mounted. None when nobody can tell."""
        file, name = router
        if router in seen:
            return []
        made, mounted = self.made.get(file, {}).get(name), self._mounted.get(router, [])
        own = made.prefix if made else ""
        if not mounted:
            return [Front(own)] if own or made and made.whole or name.lower() in _WHOLE_APPLICATION else None
        found: List[Front] = []
        for parent, use in mounted:
            above = self.fronts(parent, (*seen, router))
            if above is None or use.paths is None:
                return None
            for front in above:
                for path in use.paths:
                    guards = (*front.guards, *self.guards(parent, use.line, path), *use.guards)
                    here = Front(join(join(front.path, path), own), tuple(dict.fromkeys(guards)))
                    if here not in found:
                        found.append(here)
        return found

    def libraries(self) -> Dict[str, str]:
        """The addresses behind which something else answers every request, and what: {'/graphql': '`graphqlHandler` in `app.ts`'}."""
        return {join(front.path, path): who for router, path, who in self._libraries for front in self.fronts(router) or []}


def join(front: str, path: str) -> str:
    """/users and /:id as /users/:id, and /users and / as /users."""
    if not front.strip("/"):
        return path
    return (front.rstrip("/") + "/" + path.lstrip("/")).rstrip("/")


_CHAIN = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?(" + _NAME + r")\s*\.\s*route\s*\(\s*(['\"`])(/[^'\"`\n]*)\2\s*\)")
_LINK = re.compile(r"\s*\.\s*(get|post|put|patch|delete|all)\s*(?=\()")


def chained(source: str) -> List[Tuple[str, str, str, int, str]]:
    """router.route('/:id').get(readOrder).delete(requireAdmin, removeOrder), as (router, method, path, place, arguments)."""
    found = []
    for m in _CHAIN.finditer(source):
        link = _LINK.match(source, m.end())
        while link:
            call = shapes._balanced(source, link.end())
            if not call:
                break
            if link.group(1) != "all":
                found.append((m.group(1), link.group(1).upper(), m.group(3), link.end(), call))
            link = _LINK.match(source, link.end() + len(call))
    return found


# ── Next.js: the address is the place of the file ─────────────────────────────

_IN_APP = re.compile(r"(?:^|/)app/(?:(?P<path>.+)/)?route\.[cm]?[jt]sx?$")
_IN_PAGES = re.compile(r"(?:^|/)pages/(?P<path>api(?:/.+)?)\.[cm]?[jt]sx?$")
_ANY_METHOD = "|".join(METHODS)
_HANDLES = re.compile(r"\bexport\s+(?:(?:async\s+)?function\s*\*?\s*(?P<function>" + _ANY_METHOD + r")\b|(?:const|let|var)\s+(?P<value>" + _ANY_METHOD + r")\b)")
_TOGETHER = re.compile(r"\bexport\s+(?:const|let|var)\s*\{(?P<taken>[^}]*)\}\s*=|\bexport\s*\{(?P<listed>[^}]*)\}")
_NAMED_ELSEWHERE = re.compile(r"\s*(?::[^=;\n]{0,200})?=\s*(" + _NAME + r")\s*(?=[;\n]|\Z)")
_ASKS_METHOD = re.compile(r"\bmethod\b\s*(?:\)|!?={2,3})?\s*\{?\s*(?:case\s*)?['\"](" + _ANY_METHOD + r")['\"]|\bcase\s*['\"](" + _ANY_METHOD + r")['\"]")


def next_address(file: str) -> str:
    """The address that Next.js gives a file, or "" for a file that is no route.

    app/(shop)/api/orders/[id]/route.ts answers /api/orders/{id}, and a [...part] stands for any number of parts."""
    m = _IN_APP.search(file) or _IN_PAGES.search(file)
    if m is None:
        return ""
    parts = []
    for part in (m.group("path") or "").split("/"):
        if re.fullmatch(r"\(.*\)|@.*|", part):                    # a group and a slot are no part of the address
            continue
        name = re.fullmatch(r"\[{1,2}(\.\.\.)?([^\]]+)\]{1,2}", part)
        parts.append("{" + name.group(2) + ("..." if name.group(1) else "") + "}" if name else part)
    if parts and parts[-1] == "index" and _IN_PAGES.search(file):
        parts.pop()
    return "/" + "/".join(parts)


class Handler(NamedTuple):
    method: str        # "" for one that answers every method
    line: int
    code: str          # "" when it is not in this application: export const { GET, POST } = handlers


def next_handlers(file: str, modules: Modules) -> List[Handler]:
    """What a route file of Next.js answers."""
    source, found = modules.sources[file], {}
    for m in _HANDLES.finditer(source):
        method, named = m.group("function") or m.group("value"), _NAMED_ELSEWHERE.match(source, m.end()) if m.group("value") else None
        code = modules.code(modules.inside(file, named.group(1))) if named else _code_from(source, m.end())
        found[method] = Handler(method, _line(source, m.start()), code)
    for m in _TOGETHER.finditer(source):                          # export { handler as GET, handler as POST }
        for given, outside in _pairs(m.group("taken") or m.group("listed") or ""):
            method = given if m.group("taken") else outside
            if method in METHODS and method not in found:
                made = None if m.group("taken") else modules.outside(file, method)
                found[method] = Handler(method, _line(source, m.start()), modules.code(made))
    default = re.search(r"\bexport\s+default\b|\bmodule\.exports\s*=", source)
    if _IN_PAGES.search(file) and not found and default:          # one function for every method, and it looks which one it is
        asked = list(dict.fromkeys(a or b for a, b in _ASKS_METHOD.findall(source)))
        return [Handler(method, _line(source, default.start()), source) for method in asked or [""]]
    return list(found.values())


class Gate(NamedTuple):
    """The file of Next.js that sees a request before its route does, when it looks at who is calling: middleware.ts, proxy.ts."""
    file: str
    matcher: Tuple[str, ...]        # the addresses that it is asked for; none for all of them

    def sees(self, route_file: str, address: str) -> bool:
        root = re.sub(r"(?:^|/)(?:src/)?[^/]*$", "", self.file)
        if root and not route_file.startswith(root + "/"):        # of another application beside this one
            return False
        return not self.matcher or any(_fits(pattern, re.sub(r"\{[^}]*\}", "x", address)) for pattern in self.matcher)


def _fits(pattern: str, address: str) -> bool:
    """Whether a matcher of Next.js covers an address: /dashboard/:path*, or /((?!api|_next).*) for all but those. True when it can't be read."""
    pattern = re.sub(r"/:\w+\*", "(?:/.*)?", pattern)
    pattern = re.sub(r":\w+(\+|\?)?", lambda m: ".+" if m.group(1) == "+" else "[^/]+", pattern)
    try:
        return re.fullmatch(pattern, address) is not None
    except re.error:
        return True


def gate_of(file: str, source: str, index: js_data_access.FunctionIndex) -> Optional[Gate]:
    if not re.search(r"(?:^|/)(?:middleware|proxy)\.[cm]?[jt]s$", file) or not re.search(
            r"['\"](?:next/|next-auth|next-intl|@clerk/nextjs|@/auth|\./auth)|\bNextResponse\b", source):
        return None
    if not checks_inside(source, index, depth=1) and not re.search(r"\bexport\s*\{[^}]*\bauth\b[^}]*\}|\bclerkMiddleware\b|\bwithAuth\b", source):
        return None
    matcher = re.search(r"\bmatcher\s*:\s*", source)
    given = source[matcher.end():_expression_end(source, matcher.end())] if matcher else ""
    return Gate(file, tuple(text for _, text in shapes._ONE_TEXT.findall(given) if text.startswith("/")))


def server_actions(source: str) -> int:
    """How many functions of a file a page calls directly, without an address: 'use server'."""
    marks = [m.start() for m in re.finditer(r"(?:^|[{;\n])\s*(['\"])use server\1", source)]
    if marks and not source[:marks[0]].strip():                   # the first words of the file: every function that it gives away
        return max(1, len(re.findall(r"\bexport\s+(?:default\s+)?(?:async\s+function|const\s+" + _NAME + r"\s*=)", source)))
    return len(marks)


# ── Prisma: the tables ────────────────────────────────────────────────────────

_MODEL = re.compile(r"^[ \t]*(?:model|view)[ \t]+(\w+)[ \t]*\{(.*?)^[ \t]*\}", re.MULTILINE | re.DOTALL)
_FIELD = re.compile(r"^[ \t]*(\w+)[ \t]+(\w+)(?:\([^)\n]*\))?(\[\])?(\?)?(.*)$", re.MULTILINE)
_RELATION = re.compile(r"@relation\([^)]*\bfields\s*:\s*\[([^\]]*)\]")


class Field(NamedTuple):
    name: str                 # as the code calls it
    column: str               # as the database calls it
    primary_key: bool
    nullable: bool
    unique: bool
    refers_to: str            # the model that it points at


class PrismaModel(NamedTuple):
    name: str                 # as the code calls it
    table: str                # as the database calls it
    line: int
    fields: List[Field]
    keyed: bool               # by several columns together


def prisma_names(source: str) -> Set[str]:
    return {m.group(1) for m in _MODEL.finditer(source)}


def prisma_models(source: str, names: Iterable[str] = ()) -> List[PrismaModel]:
    """The models of a schema.prisma. `names` are the models of its other files."""
    source = re.sub(r"(?<!:)//[^\n]*", "", source)
    known = prisma_names(source) | set(names)
    models = []
    for m in _MODEL.finditer(source):
        fields, refers = list(_FIELD.finditer(m.group(2))), {}
        for f in fields:
            relation = _RELATION.search(f.group(5))
            if relation:
                refers.update(dict.fromkeys(re.findall(r"\w+", relation.group(1)), f.group(2)))
        columns = []
        for f in fields:
            name, more = f.group(1), f.group(5)
            if f.group(2) in known:                               # a relation: no column of its own
                continue
            mapped = re.search(r"(?<!@)@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"", more)
            columns.append(Field(name, mapped.group(1) if mapped else name, bool(re.search(r"(?<!@)@id\b", more)),
                                 bool(f.group(4)), bool(re.search(r"(?<!@)@unique\b", more)), refers.get(name, "")))
        table = re.search(r"@@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"", m.group(2))
        models.append(PrismaModel(m.group(1), table.group(1) if table else m.group(1), _line(source, m.start(1)), columns,
                                  bool(re.search(r"@@(?:id|unique)\(", m.group(2)))))
    return models


# ── Functions of the application that send a request ──────────────────────────


class Helper(NamedTuple):
    """A function that passes an address on to fetch: async function request(path, init) { return fetch(API + path, init) }."""
    url: int                  # which argument is the address
    front: str = ""           # what it puts in front of it
    options: int = -1         # which argument holds the options of fetch
    method: int = -1          # which argument is the method
    always: str = ""          # the method that it always uses


class Sent(NamedTuple):
    """One call of such a function."""
    at: int
    method: str               # "" when the source does not show it
    front: str
    given: str                # the expression that it is given as the address
    options_at: int           # where the bracket opens when it is called like fetch itself, and -1 otherwise


class Ways(NamedTuple):
    """How a file sends its requests, besides fetch and axios."""
    sent: List[Sent]
    objects: Dict[str, Tuple[str, bool]]      # api of api.get('/orders') → what it puts in front, and whether post() takes the body itself
    passing_on: List[range]                   # requests inside such functions, which are read where the function is called
    within: List[range]                       # the code of such functions


class _Function(NamedTuple):
    name: str
    at: int                                   # where its arguments begin
    arguments: List[Tuple[str, Set[str]]]     # the name of each, and the names inside one like { method, body }
    body: int
    code: str                                 # from `body` on


_FETCH = Helper(0, "", options=1)
_FUNCTION = re.compile(r"(?<![\w$.])(?:async\s+)?function\s*\*?\s*(?P<name>" + _NAME + r")\s*(?:<[^()]{0,300}?>)?\s*(?=\()"
                       r"|(?<![\w$.])(?:const|let|var)\s+(?P<value>" + _NAME + r")\s*(?::[^=;]{0,200}?)?=\s*(?:async\s*)?(?:function\s*)?(?:<[^()]{0,300}?>\s*)?(?=\()"
                       r"|^[ \t]*(?:(?:public|private|protected|static|async)\s+)*(?P<part>" + _NAME + r")\s*(?:<[^()\n]{0,300}?>)?\s*(?=\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)\s*(?::[^{;\n]+)?\{)",
                       re.MULTILINE)
_NO_FUNCTION = {"if", "for", "while", "switch", "catch", "function", "return", "constructor", "with", "fetch"}
_PART = re.compile(r"(?:^|[,{;}\n])\s*(?:(?:public|static|async)\s+)*(?P<name>get|post|put|patch|delete)\s*(?::\s*(?:async\s*)?(?:function\b\s*)?)?(?:<[^()]{0,200}?>\s*)?(?=\()")
_OBJECT = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(" + _NAME + r")\s*(?::[^=;]{0,200}?)?=\s*(?:Object\.freeze\(\s*)?(?=\{)")
_CLASS = re.compile(r"(?<![\w$.])class\s+(" + _NAME + r")[^{;()]{0,200}(?=\{)")
_MADE_OF = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(" + _NAME + r")\s*(?::[^=;]{0,120})?=\s*new\s+(" + _NAME + r")\s*\(")


def _function_at(source: str, name: str, at: int) -> Optional[_Function]:
    given = shapes._balanced(source, at)
    code = _code_from(source, at)[len(given):] if given else ""
    if not code:
        return None
    arguments = []
    for part in shapes._split_top(given[1:-1], ","):
        plain = re.match(r"\s*(?:\.\.\.)?(" + _NAME + ")", part)
        inside = set(re.findall(_NAME, part)) if part.strip().startswith("{") else set()
        arguments.append((plain.group(1) if plain else "", inside))
    return _Function(name, at, arguments, at + len(given), code)


def _behind_types(source: str, at: int) -> int:
    """Where the bracket of a call opens, behind the types it is given: request<{ user: User | null }>(. -1 for no call."""
    at = re.compile(r"\s*").match(source, at).end()
    if source[at:at + 1] == "<":
        depth, end = 0, min(len(source), at + 600)
        while at < end:
            depth += (source[at] == "<") - (source[at] == ">" and source[at - 1] != "=")
            at += 1
            if not depth:
                break
        at = re.compile(r"\s*").match(source, at).end()
    return at if source[at:at + 1] == "(" else -1


def _calls(source: str, names: Iterable[str]) -> List[Tuple[str, int, int, List[str]]]:
    """The calls of these functions, as (name, place, where the bracket opens, arguments)."""
    found = []
    for m in re.finditer(r"(?<![\w$.])(?:(?:this|window|globalThis)\.)?(" + "|".join(sorted(map(re.escape, names), key=len, reverse=True)) + r")(?![\w$])", source):
        paren = _behind_types(source, m.end())
        if paren >= 0:
            found.append((m.group(1), m.start(), paren, shapes.arguments_of(source, paren)))
    return found


def _meaning(code: str, expression: str) -> str:
    """An expression, or what a name was given in this function: const url = `${API}${path}`; fetch(url)."""
    given = list(re.finditer(r"(?<![\w$.])(?:const|let|var)\s+" + re.escape(expression) + r"\s*(?::[^=;]{0,120})?=\s*", code)) \
        if re.fullmatch(_NAME, expression) else []
    return code[given[0].end():_expression_end(code, given[0].end())].strip() if len(given) == 1 else expression


def _front_of(expression: str, names: List[str]) -> Optional[Tuple[int, str]]:
    """Which argument an address ends with, and what stands in front of it: `${API}${path}` is (path, ${API}).
    None when the address is made of something else, as `/orders/${id}/items` and `/orders?status=${status}` are."""
    expression = expression.strip()
    if expression in names:
        return names.index(expression), ""
    if re.search(r"\s\?\s", expression):                          # path.startsWith('http') ? path : `${API}${path}`
        found = [front for part in re.split(r"\s+[?:]\s+", expression)[1:] for front in [_front_of(part, names)] if front]
        return max(found, key=lambda front: len(front[1]), default=None)
    made = re.match(r"new\s+URL\(\s*(" + _NAME + r")\s*,\s*([^)]+)\)", expression)
    if made and made.group(1) in names:
        return names.index(made.group(1)), "${" + made.group(2).strip() + "}"
    text, front, name, rest = shapes._ONE_TEXT.fullmatch(expression), "", "", ""
    if text:
        value = next((m for m in _VALUE.finditer(text.group(2)) if m.group(1) in names), None)
        if value:
            front, name, rest = text.group(2)[:value.start()], value.group(1), text.group(2)[value.end():]
    else:
        parts = [part.strip() for part in shapes._split_top(expression, "+")]
        at = next((i for i, part in enumerate(parts) if part in names), 0)
        if at:
            texts = [shapes._ONE_TEXT.fullmatch(part) for part in parts[:at]]
            front, name = "".join(t.group(2) if t else "${" + part + "}" for t, part in zip(texts, parts)), parts[at]
            rest = "${}" if parts[at + 1:] else ""
    return (names.index(name), front) if name and "?" not in front and (not rest or rest[:1] in "?$") else None


def _passes_on(function: _Function, known: Dict[str, Helper]) -> Tuple[Optional[Helper], List[range]]:
    """What a function does with an address that it is given, when it passes it on to fetch, and the places where it does."""
    names, found, places = [name for name, _ in function.arguments], None, []
    for name, at, paren, given in _calls(function.code, {*known, function.name}):
        end = paren + len(shapes._balanced(function.code, paren))
        inner = known.get(name)
        front = _front_of(_meaning(function.code, given[inner.url]), names) if inner and len(given) > inner.url and name != function.name else None
        if name == function.name and any(argument in names for argument in given[:1]):
            places.append(range(at, end))                         # it tries again with the same address
        if front is None or inner is None:
            continue
        helper = _with_options(function, inner, given, front)
        places.append(range(at, end))
        if found and (found.url, found.front) != (helper.url, helper.front):
            return None, []
        found = found or helper
    return found, [range(function.body + place.start, function.body + place.stop) for place in places]


def _with_options(function: _Function, inner: Helper, given: List[str], front: Tuple[int, str]) -> Helper:
    """The helper that a function is, from the one call that it makes."""
    names, helper = [name for name, _ in function.arguments], Helper(front[0], inner.front + front[1])

    def argument(name: str) -> int:
        return names.index(name) if name in names else next((i for i, (_, inside) in enumerate(function.arguments) if name in inside), -1)

    if inner.always:
        return helper._replace(always=inner.always)
    if inner.method >= 0:
        asked = given[inner.method] if len(given) > inner.method else ""
    else:
        options = _meaning(function.code, given[inner.options]) if len(given) > inner.options else ""
        if options in names:
            return helper._replace(options=names.index(options))
        literal = options if options.startswith("{") else ""
        asked = shapes.option(literal, "method") or "" if literal else ""
        spread = next((name for name in re.findall(r"\.\.\.\s*\(?(" + _NAME + ")", options) if name in names), "")
        if not asked:
            return helper._replace(options=names.index(spread)) if spread else helper if "..." in options or options and not literal \
                else helper._replace(always="GET")
    text = shapes._ONE_TEXT.fullmatch(asked)
    if text:
        return helper._replace(always=text.group(2).upper())
    if asked in names:
        return helper._replace(method=names.index(asked))
    first = next((i for name in re.findall(_NAME, asked) for i in [argument(name)] if i >= 0), -1)      # options.method ?? 'GET'
    return helper._replace(options=first)


def _method_asked(helper: Helper, given: List[str]) -> str:
    """The method of one call of a helper, and "" when nobody can tell."""
    if helper.method >= 0:
        text = shapes._ONE_TEXT.fullmatch(given[helper.method]) if len(given) > helper.method else None
        return text.group(2).upper() if text and text.group(2).isalpha() else ""
    if helper.options >= 0:
        return shapes.method_of(given[helper.options] if len(given) > helper.options else "").upper()
    return helper.always


def written_in(expression: str) -> str:
    """The text that stands in an address first, when there is one: '/orders' of '/orders' + query, and of `/orders?${all ? `a` : ''}`."""
    address = shapes.address_of(expression)[0]
    begins = re.match(r"(['\"`])((?:[^\\]|\\.)*?)\1", expression, re.DOTALL)
    return address or (begins.group(2) if begins else "")


# /api/orders/ and a value is one row of something, read at the request itself. /api/ and a value may be anything.
_ONE_ROW = re.compile(r"(?:\$\{[^}]*\}|https?://[^/]+)?/?(?:api/?)?(?:v\d+/?)?(?P<more>.*)/", re.DOTALL)


class _Helpers:
    """The functions of an application that send a request, found in rounds: one that calls fetch, one that calls that one, ..."""

    def __init__(self, modules: Modules):
        self.modules = modules
        self.functions: Dict[str, List[_Function]] = {}
        self.made: Dict[Key, Helper] = {}
        self.places: Dict[Key, Tuple[List[range], _Function]] = {}
        self.through: Dict[Key, Set[Key]] = {}                    # the helpers that each of them calls
        self.here: Dict[str, Dict[str, Key]] = {file: {} for file in modules.sources}
        for _ in range(3):
            before = len(self.made)
            for file in modules.sources:
                self._read(file)
            for file, taken in modules.taken.items():
                for name in taken:
                    made = modules.inside(file, name)
                    if made in self.made and made[0] != file:
                        self.here[file][name] = made
            for file, name in self.made:
                self.here[file].setdefault(name, (file, name))
            if len(self.made) == before:
                break

    def known(self, file: str) -> Dict[str, Helper]:
        return {"fetch": _FETCH, **{name: self.made[key] for name, key in self.here[file].items()}}

    def _read(self, file: str) -> None:
        source, known = self.modules.sources[file], self.known(file)
        if not any(name in source for name in known):
            return
        if file not in self.functions:
            names = [(m.group("name") or m.group("value") or m.group("part"), m.end()) for m in _FUNCTION.finditer(source)]
            self.functions[file] = [f for name, at in names if name not in _NO_FUNCTION for f in [_function_at(source, name, at)] if f]
        for function in self.functions[file]:
            if (file, function.name) not in self.made and any(name in function.code for name in known):
                helper, places = _passes_on(function, known)
                if helper:
                    self.made[file, function.name] = helper._replace(front=_filled_in(helper.front, self.modules.texts(file)))
                    self.places[file, function.name] = places, function
                    self.through[file, function.name] = self.called_in(file, function.code) - {(file, function.name)}

    def called_in(self, file: str, code: str) -> Set[Key]:
        return {self.here[file][name] for name, _, _, _ in _calls(code, self.here[file])} if self.here[file] else set()

    def calls(self, file: str) -> List[Tuple[Key, int, int, List[str]]]:
        """The calls of helpers in a file, without their own definition and without what they only pass on."""
        here = self.here[file]
        if not here:
            return []
        own = [self.places[key] for key in here.values() if key[0] == file]
        defined, passing = {function.at for _, function in own}, [place for places, _ in own for place in places]
        return [(here[name], at, paren, given) for name, at, paren, given in _calls(self.modules.sources[file], here)
                if paren not in defined and len(given) > self.made[here[name]].url and not any(at in place for place in passing)]

    def keep(self, used: Set[Key]) -> None:
        """Keep the helpers that are given an address, and those that these or an object like `api` call (`used`).

        getOrder(id) sends a request of its own, which is read where it stands. request('/orders') is a helper."""
        texts: Dict[Key, int] = {}
        others: Dict[Key, int] = {}
        for file in self.modules.sources:
            for key, _, _, given in self.calls(file):
                count = texts if written_in(given[self.made[key].url]) else others
                count[key] = count.get(key, 0) + 1
        kept: Set[Key] = set()
        wanted = list(used)
        for key, helper in self.made.items():
            row = _ONE_ROW.fullmatch(helper.front)
            if texts.get(key) and not (row and row.group("more") and texts[key] < others.get(key, 0)):
                wanted.append(key)
        while wanted:
            key = wanted.pop()
            if key not in kept:
                kept.add(key)
                wanted += self.through.get(key, ())
        self.made = {key: helper for key, helper in self.made.items() if key in kept}
        self.here = {file: {name: key for name, key in names.items() if key in self.made} for file, names in self.here.items()}


def _object_sent(file: str, source: str, at: int, known: Dict[str, Helper], modules: Modules) -> Optional[Tuple[str, bool]]:
    """What an object with a get() and a post() of its own puts in front of an address. None when it sends no request."""
    literal = shapes._balanced(source, at)
    parts = {m.group("name"): _function_at(literal, m.group("name"), m.end()) for m in _PART.finditer(literal)}
    if len(parts) < 2 or not parts.get("get"):
        return None
    inner = {**known, **{f.name: helper for m in _FUNCTION.finditer(literal) if m.group("part") and m.group("part") not in _NO_FUNCTION
                         for f in [_function_at(literal, m.group("part"), m.end())] if f and f.name not in parts
                         for helper in [_passes_on(f, known)[0]] if helper}}        # get() that calls this.request()
    helper = _passes_on(parts["get"], inner)[0]
    if helper is None:
        return None
    post = parts.get("post") or parts.get("put") or parts.get("patch")
    body = post.arguments[1][0] if post and len(post.arguments) > 1 else ""
    sends = bool(body) and re.search(r"JSON\.stringify\(\s*" + re.escape(body) + r"\b|\bbody\s*:\s*" + re.escape(body) + r"\b|\{[^{}]*\b" + re.escape(body)
                                     + r"\b[^{}]*\}", post.code) is not None
    return _filled_in(helper.front, modules.texts(file)), sends


def ways(modules: Modules) -> Dict[str, Ways]:
    """How each file of an application sends its requests, besides fetch and axios."""
    helpers = _Helpers(modules)
    own: Dict[str, Dict[str, Tuple[str, bool]]] = {}
    bodies: Dict[str, List[range]] = {}
    used: Set[Key] = set()
    for file, source in modules.sources.items():
        own[file], bodies[file], known = {}, [], helpers.known(file)
        if not re.search(r"\bget\b", source) or not any(name in source for name in known):
            continue
        classes = {}
        for pattern, into in ((_OBJECT, own[file]), (_CLASS, classes)):
            for m in pattern.finditer(source):
                sent = _object_sent(file, source, m.end(), known, modules)
                if sent:
                    into[m.group(1)] = sent
                    bodies[file].append(range(m.end(), _ends(source).get(m.end(), m.end())))
                    used |= helpers.called_in(file, shapes._balanced(source, m.end()))
        own[file].update({m.group(1): classes[m.group(2)] for m in _MADE_OF.finditer(source) if m.group(2) in classes})
    helpers.keep(used)
    found = {}
    for file in modules.sources:
        sent = [Sent(at, _method_asked(helper, given), helper.front, given[helper.url], paren if (helper.url, helper.options) == (0, 1) else -1)
                for key, at, paren, given in helpers.calls(file) for helper in [helpers.made[key]]]
        objects = dict(own[file])
        for name in modules.taken[file]:
            made = modules.inside(file, name)
            if made and made[0] != file and made[1] in own[made[0]]:
                objects[name] = own[made[0]][made[1]]
        mine = [helpers.places[key] for key in helpers.made if key[0] == file]
        found[file] = Ways(sent, objects, [place for places, _ in mine for place in places],
                           [range(f.at, f.body + len(f.code)) for _, f in mine] + bodies[file])
    return found
