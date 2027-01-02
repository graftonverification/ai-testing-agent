"""
js_frameworks.py — how the parts of a JavaScript or TypeScript application are connected.

- Which file and name an import means: `Modules`.
- Express, Koa and Hono: a router gets the front of its address where it is mounted, often in another
  file: app.use('/users', requireUser, userRoutes). `Routers` follows that, with the checks on the way, which
  js_access.py judges.
- Next.js: the address of a route is the place of its file, app/api/orders/[id]/route.ts or
  pages/api/orders/[id].ts. `next_address` and `next_handlers` read it.
- Prisma: the tables stand in schema.prisma. `prisma_models` reads them.
- Functions of the application that send a request: request('/api/orders'), and api.get('/api/orders')
  of an object with a get() of its own. `ways` finds those.

Like js_data_access.py this reads text: there is no JavaScript parser in the standard library. Where
it cannot follow the source it says so, and the audit asks a person instead of reporting a fault.
"""

from __future__ import annotations

import bisect
import functools
import posixpath
import re
from typing import Dict, Iterable, Iterator, List, NamedTuple, Optional, Protocol, Set, Tuple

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


_SPACE = re.compile(r"\s*")


def _expression_end(source: str, at: int) -> int:
    """Where the expression ends that begins here: at a ; or a , or at the end of a line that does not go on."""
    ends, last = _ends(source), -1                                 # the last place that is not empty
    while at < len(source):
        if at in ends:
            at = ends[at]
            last = at - 1
            continue
        if source[at] in ";,)}]":
            return at
        if not source[at].isspace():
            last = at
        elif source[at] == "\n" and last >= 0 and source[last] not in "=+?:&|(." and source[last - 1:last + 1] != "=>":
            if source[_SPACE.match(source, at).end():][:1] not in tuple(".?:+&|"):
                return at
        at += 1
    return at


def expression_from(source: str, at: int) -> str:
    """The expression or the statement that begins here."""
    return source[at:_expression_end(source, at)]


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

IMPORTED = re.compile(
    r"\bimport\b(?P<names>[\w$\s{},*]{1,4000}?)\bfrom\s*['\"](?P<file>[^'\"\n]+)['\"]"
    r"|\b(?:const|let|var)\s+(?P<taken>" + _NAME + r"|\{[^}]{1,4000}\})\s*=\s*require\(\s*['\"](?P<from>[^'\"\n]+)['\"]\s*\)"
    r"(?:\.(?P<part>" + _NAME + r"))?")
_PASSED_ON = re.compile(r"\bexport\s+(?:\*(?:\s+as\s+(?P<whole>" + _NAME + r"))?|\{(?P<names>[^}]*)\})\s*from\s*['\"](?P<file>[^'\"\n]+)['\"]")
_DEFAULT = re.compile(r"\bexport\s+default\s+(?:async\s+)?(?:(?:function\b\s*\*?|class\b)\s*)?(?!(?:function|class|async|new|await)\b)(" + _NAME + r")"
                      r"(?![\w$]|\s*\.\s*(?:create|extend)\s*[<(])"                      # export default axios.create(...) has no name
                      r"|\bmodule\.exports\s*=\s*(" + _NAME + r")\s*(?=[;\n]|\Z)")
_GIVEN = re.compile(r"\bexport\s*\{(?P<listed>[^}]*)\}(?!\s*from)|\bmodule\.exports\s*=\s*\{(?P<several>[^{}]*)\}"
                    r"|\b(?:module\.)?exports\.(?P<name>" + _NAME + r")\s*=\s*(?P<value>(?!(?:async|function|class|new|await)\b)" + _NAME + r")\s*(?=[;,\n]|\Z)")
# Where a file makes something: const remove = ..., exports.remove = ..., and the methods of a class or an object.
_DEFINES = re.compile(
    r"(?<![\w$.])(?:const|let|var|function|class)\s*\*?\s*(?P<made>" + _NAME + r")"
    r"|(?<![\w$])exports\s*\.\s*(?P<given>" + _NAME + r")(?=\s*=(?!=))"
    r"|^[ \t]*(?:(?:public|private|protected|static|async|readonly)\s+)*(?P<part>" + _NAME + r")(?=\s*(?:\([^()]{0,500}(?:\([^()]{0,200}\)[^()]{0,200}){0,8}\)\s*(?::[^{};\n]{1,200})?\{"
    r"|[:=]\s*(?:async\b\s*)?(?:function\b|\(|" + _NAME + r"\s*(?:=>|[(.]))))"
    r"|(?:\bexport\s+default\b|\bmodule\s*\.\s*exports\s*=(?!=))(?P<alone>)\s*(?:async\s+)?(?:function\b\s*\*?\s*)?(?=\(|" + _NAME + r"\s*=>)", re.MULTILINE)
_REQUIRED = re.compile(r"require\(\s*['\"]([^'\"\n]+)['\"]\s*\)(?:\.(" + _NAME + r"))?")
_CONSTANT = re.compile(r"(?<![\w$.])const\s+(" + _NAME + r")\s*(?::\s*string\s*)?=\s*(['\"`])((?:(?!\2)[^\\\n])*)\2(?!\s*(?:\+|\?|\|\|))")


def _pairs(names: str) -> List[Tuple[str, str]]:
    """`a, b as c, d: e` as (name there, name here): (a, a), (b, c), (d, e)."""
    return [(given, here or given) for given, here in
            re.findall(r"(" + _NAME + r")\s*(?:(?:\bas\b|:)\s*(" + _NAME + r"))?", re.sub(r"\btype\s+(?=\w)", "", names))]


def _taken(source: str) -> Dict[str, Tuple[str, str]]:
    """What a file imports: the name here → (the address of the import, the name there)."""
    taken = {}
    for m in IMPORTED.finditer(source):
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
    if _ROUTER_GIVEN.search(source):
        given["default"] = "default"
    return given


def _defined(source: str) -> Dict[str, int]:
    """The name of each thing that a file makes → the place behind that name. "" is what it gives away without a name."""
    found: Dict[str, Dict[str, int]] = {"made": {}, "given": {}, "part": {}, "alone": {}}
    for m in _DEFINES.finditer(source):
        kind = next(name for name, value in m.groupdict().items() if value is not None)
        found[kind].setdefault(m.group(kind), m.end(kind))
    return {**found["part"], **found["given"], **found["made"], **found["alone"]}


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
        self._defined: Dict[str, Dict[str, int]] = {}
        self._outside: Dict[Key, Optional[Key]] = {}
        self._meant: Dict[Tuple[str, str], List[str]] = {}
        self._places: Dict[str, List[Tuple[str, str]]] = {}       # last part of the name an import uses → [(that name, file)]
        self.endings = [(posixpath.dirname(file), re.findall(r"['\"`]([\w.]+)['\"`]", told.group(1)))      # a folder, and its pageExtensions
                        for file, source in self.sources.items() if _NEXT_SETTINGS.search(file) for told in [_ENDINGS.search(source)] if told]
        for file in self.sources:
            place = re.sub(r"(/index)?\.\w+$", "", file)
            self._places.setdefault(place.rpartition("/")[2], []).append((place, file))

    def passed_on(self, file: str) -> List[Tuple[str, str, str]]:
        """What a file gives away from others, see _passed_on."""
        return self._passed[file]

    def meant(self, file: str, address: str) -> List[str]:
        """The files an import may mean: './http' is http.ts or http/index.ts beside this file, '@/lib/http' any lib/http."""
        if (file, address) not in self._meant:
            self._meant[file, address] = self._files_meant(file, address)
        return self._meant[file, address]

    def _files_meant(self, file: str, address: str) -> List[str]:
        beside = address.startswith(".")
        name = posixpath.normpath(posixpath.join(posixpath.dirname(file), address)) if beside else re.sub(r"^[@~#][\w-]*/", "", address)
        name = re.sub(r"(/index)?(\.[cm]?[jt]sx?)?$", "", name)
        found = [f for place, f in self._places.get(name.rpartition("/")[2], [])
                 if place == name or not beside and "/" in address and place.endswith("/" + name)]
        if len(found) < 2:
            return found
        own = posixpath.dirname(file).split("/")

        def shared(other: str) -> int:
            return next((i for i, (a, b) in enumerate(zip(own, other.split("/"))) if a != b), min(len(own), other.count("/")))

        most = max(map(shared, found))
        return [f for f in found if shared(f) == most]            # of its own application, before another one beside it

    def outside(self, file: str, name: str) -> Optional[Key]:
        """Where the thing is made that a file gives away under a name, through the files that only pass it on."""
        if (file, name) not in self._outside:
            self._outside[file, name] = self._search(file, name, set(), 0)
        return self._outside[file, name]

    def _search(self, file: str, name: str, seen: Set[Key], depth: int) -> Optional[Key]:
        if (file, name) in seen or depth > 30:                    # files that pass on to each other
            return None
        seen.add((file, name))
        here = self._given[file].get(name)
        if here:
            taken = self.taken[file].get(here)
            return (file, here) if taken is None else next(
                (found for other in self.meant(file, taken[0]) for found in [self._search(other, taken[1], seen, depth + 1)] if found), None)
        for given, address, there in self._passed[file]:
            if given in (name, "*"):
                for other in self.meant(file, address):
                    found = self._search(other, name if given == "*" else there, seen, depth + 1)
                    if found and (given != "*" or self.place(*found) is not None):
                        return found
        return None if name == "*" else (file, "" if name == "default" else name)

    def inside(self, file: str, name: str) -> Optional[Key]:
        """Where the thing is made that a file uses under a name. None when it comes from a library."""
        taken = self.taken[file].get(name)
        if taken is None:
            return file, name
        return next((found for other in self.meant(file, taken[0]) for found in [self.outside(other, taken[1])] if found), None)

    def made_of(self, file: str, expression: str) -> Optional[Key]:
        """Where the thing is made that an expression means: userRoutes, users.router, require('./users'), orderController.remove."""
        expression = re.sub(r"\.default$", "", expression.strip())
        required = _REQUIRED.fullmatch(expression)
        dotted = re.fullmatch(r"(" + _NAME + r")\.(" + _NAME + ")", expression)
        if required:
            address, name = required.group(1), required.group(2) or "default"
        elif dotted:
            owner, name = dotted.groups()
            address, whole = self.taken[file].get(owner, ("", ""))
            if whole not in ("default", "*"):                     # made here, or an object that a file gives away by its name
                return self._part(file, owner, name)
        else:
            return self.inside(file, expression) if re.fullmatch(_NAME, expression) else None
        found = next((found for other in self.meant(file, address) for found in [self.outside(other, name)] if found), None)
        part = self._part(file, dotted.group(1), name) if dotted and (found is None or self.place(*found) is None) else None
        return part or found

    def _part(self, file: str, owner: str, name: str) -> Optional[Key]:
        """Where a part of an object is made: remove of orders = { remove() {...} }, and of orders = new OrderController()."""
        made = (file, "") if owner == "this" else self.inside(file, owner)
        at = self.place(*made) if made and made[1] else None
        source = self.sources[made[0]] if made else ""
        instance = re.compile(r"[^=;{}\n]{0,200}=\s*new\s+(" + _NAME + ")").match(source, at) if at is not None else \
            re.search(r"(?:\bexport\s+default|\bmodule\.exports\s*=)\s*new\s+(" + _NAME + ")", source) if made and not made[1] else None
        if made and instance:
            made = self.inside(made[0], instance.group(1))
        return (made[0], name) if made and self.place(made[0], name) is not None else None

    def place(self, file: str, name: str) -> Optional[int]:
        """Where a file makes the thing of this name: the place behind the name."""
        if file not in self._defined:
            self._defined[file] = _defined(self.sources[file])
        return self._defined[file].get(name)

    def code(self, key: Optional[Key]) -> str:
        """The code of a function, or "" when it is not in this application."""
        at = self.place(*key) if key else None
        return _code_from(self.sources[key[0]], at) if key and at is not None else ""

    def line(self, key: Key) -> int:
        """The line where a thing is made, 0 when it is not in this application."""
        at = self.place(*key)
        return 0 if at is None else _line(self.sources[key[0]], at)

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


_SETTING = re.compile(r"(?<![\w$.])const\s+(" + _NAME + r")\s*(?::\s*string\s*)?=\s*((?:process\.env|import\.meta\.env|window|globalThis|config|settings|env)\b[\w$.!?\[\]'\"]*)")


@functools.lru_cache(maxsize=256)
def settings(source: str) -> Dict[str, str]:
    """What a file calls a setting, and which one it is: const API_URL = process.env.ORDERS_URL || '...' is ${process.env.ORDERS_URL}."""
    return {m.group(1): "${" + m.group(2).rstrip("!?.") + "}" for m in _SETTING.finditer(source)}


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


# ── Express, Koa and Hono: where a router is mounted ──────────────────────────

_MAKES_A_ROUTER = r"express|Router|PromiseRouter|Koa|Hono|OpenAPIHono|require\(\s*['\"]express['\"]\s*\)"
_ROUTER_MADE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(?P<name>" + _NAME + r")\s*(?::[^=;\n]{0,120})?=\s*(?:await\s+)?(?:new\s+)?"
                          r"(?:(?:" + _NAME + r"|require\(\s*['\"][^'\"]+['\"]\s*\))\s*\.\s*)?(?P<kind>" + _MAKES_A_ROUTER + r")\s*(?:<[^()]{0,200}>)?(?=\()")
_ROUTER_GIVEN = re.compile(r"(?:\bexport\s+default|\bmodule\.exports\s*=)\s*(?:new\s+)?(?:(?:" + _NAME + r"|require\(\s*['\"][^'\"]+['\"]\s*\))\s*\.\s*)?"
                           r"(?P<kind>" + _MAKES_A_ROUTER + r")\s*(?:<[^()]{0,200}>)?(?=\()")       # export default Router().get(...)
_PREFIXED = re.compile(r"(?<![\w$.])(" + _NAME + r")\s*\.\s*prefix\(\s*(['\"`])(/[^'\"`\n]*)\2")
_USE = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?(" + _NAME + r")\s*\.\s*(use|route|all)\s*(?=\()")
_APOLLO = re.compile(r"\.\s*applyMiddleware\s*\(\s*(?=\{)")
# process.env.BASE_PATH || '/shop': what it is when nobody sets another one.
_IF_NOT_SET = re.compile(r"\A(?:process\.env|import\.meta\.env|env|config|settings)\b[\w$.?!]*(?:\[['\"]\w+['\"]\])?\s*(?:\|\||\?\?)\s*(?=['\"`])")
_PLUGIN = re.compile(r"\.\s*register\s*\([^;{}]{0,300}\{[^{}]{0,300}\bprefix\b")
# What an application calls itself. Its routes have no address in front of them.
_WHOLE_APPLICATION = {"app", "server", "application"}
# for (const file of readdirSync('routes')) app.use(require('./routes/' + file)): no router is named.
_LOADS_BY_ITSELF = re.compile(r"\breaddir|\bglob(?:Sync)?\s*\(|import\.meta\.glob|\brequire\s*\(\s*(?![\"'`][^\"'`$]*[\"'`]\s*\))\S")
# What a library is given a whole address for. What it answers there does not stand in this source.
_LIBRARY = re.compile(r"graphql|yoga|apollo|trpc|proxy|swagger|redoc|static|handler|serve|express_?middleware|inngest|uploadthing", re.IGNORECASE)
_NO_LIBRARY = re.compile(r"error|not_?found|limit|log|catch|async|fallback|missing|valid", re.IGNORECASE)
_IS_FUNCTION = re.compile(r"\s*(?::[^=;]{0,200}?)?=\s*(?:async\s*)?(?:function\b|\([^()]*(?:\([^()]*\)[^()]*)*\)\s*(?::[^={;]{0,200})?=>|" + _NAME + r"\s*=>)")
# setupProxy.js of Create React App stands between the page and the backend while somebody develops. It answers nothing itself.
_WHILE_DEVELOPING = re.compile(r"(?:^|/)setupProxy\.[jt]s$")
_INLINE = re.compile(r"(?:async\s*)?(?:function\b|\(|" + _NAME + r"\s*=>)")
_FOR_ERRORS = re.compile(r"(?:async\s*)?(?:function\s*\w*\s*)?\(\s*_?(?:err|error|e)\b")
_HANDS_ON = re.compile(r"\bnext\s*\(\s*\)")
# What a middleware does to answer a request itself, or to end it: res.status(401), throw, next(error).
_ENDS_A_REQUEST = re.compile(r"\b(?:status|sendStatus|code|statusCode|writeHead|redirect|reject|abort|json|send|sendFile|end|render|text|body|html)\s*(?:\(|=(?!=))|\bthrow\b"
                             r"|\bnext\s*\(\s*[^)\s]")
# require('./orders')(app), registerOrders(app, db): a function of the application that is given the application itself.
_GIVEN_TO = re.compile(r"(?<![\w$.])(require\(\s*['\"][^'\"\n]+['\"]\s*\)(?:\." + _NAME + r")?|(?!(?:if|for|while|switch|return|function|require)\b\s*\()" + _DOTTED + r")\s*(?=\()")

# What a middleware does with somebody who is not signed in. js_access.py tells which of these it is.
GUARD, IDLE, NOTHING, PERHAPS = "guard", "idle", "nothing", "perhaps"


class Verdict(NamedTuple):
    kind: str                       # one of the four above
    name: str = ""                  # what the source calls it
    fills: Tuple[str, ...] = ()     # what an idle one writes into the request: `user` of req.user = ...
    why: str = ""                   # what an idle one does wrong, when it is more than letting strangers through


_FURTHER = re.compile(r"\s*\.\s*(" + _NAME + r")\s*(?:<[^()]{0,200}>)?\s*(?=\()")
_BEGINS_A_CHAIN = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?(" + _NAME + r")(?=\s*\.\s*\w+\s*[(<])")


@functools.lru_cache(maxsize=256)
def _links(source: str) -> Tuple[Tuple[str, str, int, int, bool], ...]:
    """The calls of every chain: app.use(cors()).get('/orders', list) as (app, use, ...) and (app, get, place, bracket, first)."""
    found, ends = [], _ends(source)
    begun = [(m.group(1), m.end(), True) for m in _BEGINS_A_CHAIN.finditer(source)]
    begun += [(m.group("name"), ends.get(m.end(), m.end()), False) for m in _ROUTER_MADE.finditer(source)]      # new Hono().get(...)
    begun += [("default", ends.get(m.end(), m.end()), False) for m in _ROUTER_GIVEN.finditer(source)]
    for name, at, first in begun:
        link = _FURTHER.match(source, at)
        while link and link.end() in ends:
            found.append((name, link.group(1), link.start(1), link.end(), first))
            link, first = _FURTHER.match(source, ends[link.end()]), False
    return tuple(found)


def addresses_of(path: str) -> List[str]:
    """The addresses that a path of Express, Koa or Hono stands for: /tags/:name? is /tags and /tags/:name, /files/* takes the rest."""
    path = re.sub(r"(:\w+)(?:\((?:[^()]|\([^()]*\))*\)|\{(?!/)[^{}]*\})", r"\1", path)       # /:id(\\d+), /:id{[0-9]+}
    path = re.sub(r"(?:/?\{/?\*\w*\}|/?\(\.\*\)|/?\*\w*)$", "/{rest...}", path)               # /files/*, /*splat, {/*rest}
    optional = re.search(r"/:\w+\?|\{(/[^{}]*)\}", path)
    if not optional or len(path) > 400:
        return [path]
    inside = optional.group(1) or optional.group().rstrip("?")
    return [found for part in ("", inside) for found in addresses_of(path[:optional.start()] + part + path[optional.end():] or "/")]


class Declared(NamedTuple):
    """A route as the source declares it: router.delete('/:id', requireAdmin, removeOrder)."""
    router: str
    method: str             # "" for all(): it answers every method, or it only stands in front of the others
    path: str
    at: int
    given: List[str]        # what stands behind the address: requireAdmin, removeOrder
    call: str               # the whole bracket


_PLAIN = re.compile(r"(?<![\w$])(" + _NAME + r")\s*\.\s*(get|post|put|patch|delete)\s*(?:<[^()]{0,200}>)?\s*(?=\(\s*['\"`]/)", re.IGNORECASE)
_ITS_ADDRESS = re.compile(r"\(\s*(['\"`])(/[^'\"`]*)\1\s*,")
_ITS_NAME_FIRST = re.compile(r"\(\s*(['\"`])[^'\"`/\n]+\1\s*,\s*(['\"`])(/[^'\"`\n]*)\2\s*,")      # Koa: router.get('boards.list', '/boards', list)
_PLAIN_NAMED = re.compile(r"(?<![\w$])(" + _NAME + r")\s*\.\s*(get|post|put|patch|delete|del|all)\s*(?=\(\s*['\"`][^'\"`/\n]+['\"`]\s*,\s*['\"`]/)", re.IGNORECASE)
_CHAIN = re.compile(r"(?<![\w$.])(?:this\s*\.\s*)?(" + _NAME + r")\s*\.\s*route\s*\(\s*(['\"`])(/[^'\"`\n]*)\2\s*\)")
_LINK = re.compile(r"\s*\.\s*(get|post|put|patch|delete|all)\s*(?=\()")


def declared(source: str) -> List[Declared]:
    """The routes of Express, Koa, Hono and Fastify in a file, also in a chain: router.get('/', list).post('/', add), and
    router.route('/:id').all(requireUser).delete(drop)."""
    found: Dict[int, Declared] = {}
    texts = shapes.script(source).texts
    begins = [begin for begin, _ in texts]

    def add(name: str, how: str, at: int, paren: int) -> None:
        named = _ITS_NAME_FIRST.match(source, paren) if of_koa else None
        address = named or _ITS_ADDRESS.match(source, paren)
        inside = bisect.bisect_right(begins, at) - 1
        if address and paren not in found and not (inside >= 0 and at < texts[inside][1]):      # "app.get('/x', list)" in a text declares nothing
            given = shapes.arguments_of(source, paren)[2 if named else 1:] or [source[address.end():].split("\n", 1)[0]]
            found[paren] = Declared(name, {"ALL": "", "DEL": "DELETE"}.get(how.upper(), how.upper()), address.group(3 if named else 2), at, given, shapes._balanced(source, paren) or given[0])

    of_koa = re.search(r"['\"`](?:koa|@koa)[-/]?router['\"`]", source) is not None
    for m in [*_PLAIN.finditer(source), *(_PLAIN_NAMED.finditer(source) if of_koa else ())]:
        add(m.group(1), m.group(2), m.start(2), m.end())
    several: List[Declared] = []
    for name, how, at, paren, _ in _links(source):
        if how in ("get", "post", "put", "patch", "delete", "all"):
            add(name, how, at, paren)
        elif how == "on":                                          # app.on(['GET', 'POST'], '/api/auth/*', handler) of Hono
            given = shapes.arguments_of(source, paren)
            addresses = re.findall(r"['\"`](/[^'\"`\n]*)['\"`]", given[1]) if len(given) > 2 and re.match(r"\[?\s*['\"`]/", given[1]) else []
            several += [Declared(name, method, address, at, given[2:], shapes._balanced(source, paren)) for method in METHODS
                        if addresses and re.search(r"['\"`]" + method + r"['\"`]", given[0]) for address in addresses if not ("*" in address and takes_next(given[-1]))]
    for m in _CHAIN.finditer(source):
        link, before = _LINK.match(source, m.end()), []           # what .all(...) puts in front of the others
        while link and link.end() in _ends(source):
            given = shapes.arguments_of(source, link.end())
            further = _LINK.match(source, _ends(source)[link.end()])
            if link.group(1) != "all" or not further:
                found[link.end()] = Declared(m.group(1), link.group(1).upper().replace("ALL", ""), m.group(3), link.start(1), before + given,
                                             shapes._balanced(source, link.end()))
            else:
                before = before + given
            link = further
    return sorted([*found.values(), *several], key=lambda route: route.at)


class Front(NamedTuple):
    """What stands in front of the routes of a router, and what a request passes on the way there that has to do with its caller."""
    path: str
    checks: Tuple[Verdict, ...] = ()


class _Made(NamedTuple):
    at: int
    prefix: str = ""                # of its own: new Router({ prefix: '/users' })
    whole: bool = False             # express(): the application itself, until it is mounted somewhere


class _Use(NamedTuple):
    at: int                         # the place in its file
    paths: Optional[List[str]]      # None when the source does not show them
    checks: Tuple[Verdict, ...]
    mounts: bool
    method: str = ""                # of a check that stands in front of one method only: app.delete('/orders/*', requireUser)
    exact: bool = False             # whether it stands in front of these addresses only, and not of all behind them
    value: str = ""                 # of app.param('id', requireOwner): it runs for each route with an :id


def _covers(front: str, path: str, exact: bool = False) -> bool:
    """Whether an address of app.use() is the beginning of a path, or all of it: /shops/:id of /shops/:shopId/orders."""
    if ":" not in front:
        return path == front if exact else path.startswith(front)
    begins, parts = front.strip("/").split("/"), path.strip("/").split("/")
    return (len(begins) == len(parts) if exact else len(begins) <= len(parts)) and all(a == b or a[:1] == ":" for a, b in zip(begins, parts))


_AFTER_ALL = 10 ** 9                # as a place: behind every other one
MOST_FRONTS = 50                    # a router that is mounted in more places than this is taken for one that nobody can follow


def _routers_made(source: str, known: Dict[str, str]) -> Dict[str, _Made]:
    made = {}
    for m in [*_ROUTER_MADE.finditer(source), *_ROUTER_GIVEN.finditer(source)]:
        options = (shapes.arguments_of(source, m.end()) or [""])[0]
        prefix = _spelled(shapes.option(options, "prefix") or "''", known) if options.startswith("{") else ""
        behind = re.compile(r"\s*\.\s*basePath\(\s*(['\"`])([^'\"`\n]*)\1").match(source, _ends(source).get(m.end(), m.end()))
        made[m.groupdict().get("name", "default")] = _Made(m.start(), behind.group(2) if behind else prefix or "", re.match(r"express|Koa|require", m.group("kind")) is not None)
    for m in _PREFIXED.finditer(source) if made else ():
        if m.group(1) in made:
            made[m.group(1)] = made[m.group(1)]._replace(prefix=m.group(3))
    return made


@functools.lru_cache(maxsize=16)
def _conditional(source: str) -> List[Tuple[int, int]]:
    """The parts of a file that run only under a condition, in order: if (process.env.AUTH0) { app.use(checkJwt) }, also without the { }."""
    ends, found = _ends(source), []
    for m in re.finditer(r"(?<![\w$.])(?:if\s*(?=\()|else\b\s*(?!if\b))", source):
        at = ends.get(m.end(), 0) if m.group().startswith("if") else m.end()
        if at:
            at = re.compile(r"\s*").match(source, at).end()                                        # type: ignore[union-attr]
            end = ends.get(at, at) if source[at:at + 1] == "{" else _expression_end(source, at)
            if found and at <= found[-1][1]:                      # one inside another
                found[-1] = (found[-1][0], max(found[-1][1], end))
            else:
                found.append((at, end))
    return found


def _sometimes(source: str, at: int) -> bool:
    """Whether this place runs only under a condition."""
    parts = _conditional(source)
    nearest = bisect.bisect_right(parts, (at, len(source) + 1)) - 1
    return nearest >= 0 and at < parts[nearest][1] or re.search(r"(?:&&|\|\||\?|:)\s*\Z", source[max(0, at - 40):at]) is not None


class Judge(Protocol):
    """Who tells what a middleware does with somebody who is not signed in: js_access.Checks."""

    def judge_all(self, file: str, parts: Iterable[str]) -> List[Verdict]:
        """Everything of these parts that has to do with who is calling, or may have."""

    def named_a_check(self, name: str) -> bool:
        """Whether a name says that it checks who is calling."""

    def hands_on(self, file: str, part: str) -> bool:
        """Whether a function calls next(). Of a check of a library this is taken for granted."""


class Routers:
    """The routers of an application: what stands in front of each, and who checks the caller on the way."""

    def __init__(self, modules: Modules, judge: Judge):
        self._modules, self._judge = modules, judge
        self.made = {file: _routers_made(source, modules.texts(file)) for file, source in modules.sources.items()}
        self._uses: Dict[Key, List[_Use]] = {}
        self._mounted: Dict[Key, List[Tuple[Key, _Use]]] = {}
        self._given: Dict[Key, List[Tuple[Key, _Use]]] = {}       # app of (app) => {...} → the application that this function is given
        self._libraries: List[Tuple[Key, str, str]] = []          # (router, path, who answers there)
        self._fronts: Dict[Key, Optional[List[Front]]] = {}
        self._before: Dict[Key, List[Tuple[_Use, Optional[Tuple[str, ...]]]]] = {}      # of `checks`, so that it is made once
        self._steps = 0
        self.in_front: Set[Tuple[str, int, str, str]] = set()     # (file, line, path, function) of what looks like a route and only stands in front of one
        self.unseen: List[str] = []                               # the files where a library answers at an address that does not stand there
        self._all_traced = True                                   # it is known what every app.use() is given
        self._plugins = any(_PLUGIN.search(source) for source in modules.sources.values())
        for file, source in modules.sources.items():
            for m in _USE.finditer(source):
                self._read(file, source, m.group(1), m.group(2), m.start(), m.end())
            for name, how, at, paren, first in _links(source):    # app.use(cors()).use('/orders', orders)
                if not first and how in ("use", "route"):
                    self._read(file, source, name, how, at, paren)
            for m in _APOLLO.finditer(source):                    # server.applyMiddleware({ app, path: '/graphql' })
                given = shapes._balanced(source, m.end())
                owner = re.match(_NAME, shapes.option(given, "app") or "")
                path = shapes._ONE_TEXT.fullmatch(shapes.option(given, "path") or "'/graphql'")
                if owner and path:
                    self._libraries.append(((file, owner.group()), path.group(2), f"Apollo in `{file}`"))
            if any(key[0] == file and self._is_router(*key) for key in self._uses):
                self._all_traced = self._all_traced and not _LOADS_BY_ITSELF.search(source)
            if _PLAIN.search(source):
                self._read_in_front(file, source)
        for file, source in modules.sources.items():
            if self.made[file] or re.search(r"\(\s*app\b", source):
                self._read_given(file, source)
        self._checked_somewhere = any(check.kind != NOTHING for (_, name), uses in self._uses.items() if name.lower() in _WHOLE_APPLICATION
                                      for use in uses if not use.mounts for check in use.checks)

    def _read_in_front(self, file: str, source: str) -> None:
        """What stands in front of some routes without app.use(): app.param('id', requireOwner), and app.delete('/orders/:id', requireUser)
        when the route itself is declared behind it."""
        for name, how, at, paren, _ in _links(source):
            given = shapes.arguments_of(source, paren) if how == "param" else []
            value = shapes._ONE_TEXT.fullmatch(given[0]) if len(given) > 1 else None
            if value:
                checks = tuple(self._judge.judge_all(file, given[1:]))
                self._uses.setdefault((file, name), []).append(_Use(0, [""], checks, False, value=value.group(2)))
        routes = [route for route in declared(source) if route.method and route.given]
        last = {(route.router, route.method): route.at for route in routes}
        for route in routes:
            if route.at == last[route.router, route.method]:
                continue
            checks = tuple(self._judge.judge_all(file, route.given))
            if not checks or not self._judge.judge_all(file, route.given[-1:]) or not self._judge.hands_on(file, route.given[-1]):
                continue                                          # the last one answers the request, as a handler does
            front = re.sub(r"/?\*.*$", "", route.path).rstrip("/") + "/"
            if any(_covers(front, other.path.rstrip("/") + "/", "*" not in route.path) for other in routes
                   if other.at > route.at and (other.router, other.method) == (route.router, route.method)):
                self.in_front |= {(file, _line(source, route.at), address, route.given[-1]) for address in addresses_of(route.path)}
                self._uses.setdefault((file, route.router), []).append(
                    _Use(route.at, [front], checks, False, route.method, "*" not in route.path))

    def _read_given(self, file: str, source: str) -> None:
        """Where the application is given to a function of another file: require('./orders')(app), loaders({ app })."""
        for m in _GIVEN_TO.finditer(source):
            given = shapes.arguments_of(source, m.end())
            plain = {i: name for i, name in enumerate(given) if name in self.made[file] or name == "app"}
            inside = {key: value or key for argument in given if argument.startswith("{") and len(argument) < 2000
                      for key, value in re.findall(r"(?<![\w$.])(" + _NAME + r")\s*(?::\s*(" + _NAME + r")\s*)?(?=[,}])", argument)
                      if (value or key) in self.made[file]}
            made = self._modules.made_of(file, m.group(1)) if plain or inside else None
            code = self._modules.code(made) if made else ""
            if made is None or "(" not in code:
                continue
            takes = [re.findall(_NAME, part)[:1] for part in shapes.arguments_of(code, code.index("("))]
            handed = {takes[i][0]: name for i, name in plain.items() if i < len(takes) and takes[i]}
            for here, name in {**handed, **inside}.items():
                if (made[0], here) != (file, name):
                    self._given.setdefault((made[0], here), []).append(((file, name), _Use(m.start(), [""], (), True)))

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

    def _listed(self, file: str, part: str) -> List[Key]:
        """The routers of a list that has a name: app.use('/shop', routers), and routers = [users, orders]."""
        made = self._modules.made_of(file, part) if re.fullmatch(_NAME, part) else None
        at = self._modules.place(*made) if made and made[1] else None
        if made is None or at is None:
            return []
        source = self._modules.sources[made[0]]
        begins = re.compile(r"\s*(?::[^=;\n]{0,120})?=\s*(?=\[)").match(source, at)
        names = shapes._split_top(shapes._balanced(source, begins.end())[1:-1], ",") if begins else []
        found = [self._router(made[0], name.strip()) for name in names if name.strip()]
        return [router for router in found if router] if None not in found else []

    def _is_router(self, file: str, name: str) -> bool:
        """Whether name.use() may mount a router: not passport.use(), and not i18n.use()."""
        return name in self.made[file] or re.search(r"app|router|server|api", name, re.IGNORECASE) is not None

    def _traced(self, file: str, part: str) -> bool:
        """Whether an argument of app.use() is known to mount nothing: a text, a function in place, something of a library,
        or a function of the application without a router in it."""
        called = re.match(_DOTTED, part)
        if part[0] in "'\"`{" or _INLINE.match(part) or not called:
            return True
        inner = shapes.arguments_of(part, called.end()) if part[called.end():called.end() + 1] == "(" else []
        if any(self._router(file, argument) for argument in inner if re.match(_NAME, argument)):
            return False                                          # asyncify(orders): it may hand on to this router
        taken = self._modules.taken[file].get(called.group().partition(".")[0])
        if taken and not self._modules.meant(file, taken[0]):
            return taken[0][:1].isalpha()                         # express, cors. '@/routes' that nobody finds may be a router
        code = self._modules.code(self._modules.made_of(file, called.group()))
        return bool(code) and not re.search(r"(?:Router|express|Koa|Hono)\s*\(|\.\s*(?:use|route)\s*\(", code)

    def routers_in(self, file: str) -> Set[str]:
        """What a file calls its routers: those it makes, and the application that a function of it is given."""
        return {*self.made[file], *(name for there, name in self._given if there == file)}

    def no_routers(self, file: str) -> Set[str]:
        """The names that a file imports and that are no router of the application: router of @inertiajs/react, and api of
        '@/lib/api' or of a package. An `app` or a `router` may come from a function that makes it, so those stay."""
        none = set()
        for name, (address, _) in self._modules.taken[file].items():
            made = self._modules.inside(file, name)
            if address.startswith("@inertiajs/") or name.lower() in ("api", "routes") and (
                    made is None or made[0] != file and made[1] not in self.made[made[0]] and (made[1] or not self.made[made[0]])):
                none.add(name)
        return none | {m.group(1) for m in BY_A_HOOK.finditer(self._modules.sources[file])}

    def forgotten(self, router: Key) -> bool:
        """Whether nothing mounts this router, although the application mounts its others, each by its name."""
        others = {file for file, _ in self._mounted} - {router[0]}
        return self._all_traced and bool(others) and router not in self._mounted and self.fronts(router) is None

    def _answers_all(self, file: str, part: str) -> str:
        """Who answers every request that gets here: a library, or a function that hands nothing on. "" when they go on."""
        if _INLINE.match(part):
            head = re.match(r"(?:async\s*)?(?:function\s*\w*\s*)?\(([^()]*)\)", part)
            takes = [name for name in (head.group(1).split(",") if head else []) if name.strip()]
            return "a function in place" if len(takes) == 2 and not re.search(r"\b404\b|not[\s_]?found", part, re.IGNORECASE) else ""
        called = re.match(_DOTTED, part)
        name = called.group() if called else ""
        own = self._modules.made_of(file, name) if name else None
        if own and (own[0] != file or _IS_FUNCTION.match(self._modules.sources[file], self._modules.place(*own) or 0)
                    or re.search(r"\bfunction\s*\*?\s*\Z", self._modules.sources[file][:max(0, (self._modules.place(*own) or 0) - len(own[1]))])):
            code = self._modules.code(own)                        # a function of the application: its code says what it does
            ends = code and not re.search(r"\bnext\b", code) and not re.search(r"\b404\b|not[\s_]?found", code, re.IGNORECASE) \
                and _ENDS_A_REQUEST.search(code) and not _FOR_ERRORS.match(code.lstrip(" =:"))
            return name if ends else ""
        return name if name and _LIBRARY.search(name) and not _NO_LIBRARY.search(name) else ""

    def _read(self, file: str, source: str, name: str, how: str, at: int, paren: int) -> None:
        given = [argument for argument in shapes.arguments_of(source, paren) if argument]
        koa = re.match(r"mount\s*(?=\()", given[0]) if len(given) == 1 else None
        if koa and self._modules.taken[file].get("mount", ("",))[0] == "koa-mount":      # app.use(mount('/shop', shop))
            given = [argument for argument in shapes.arguments_of(given[0], koa.end()) if argument]
        if not given or how == "route" and len(given) < 2:        # app.route('/orders').get(...) mounts nothing
            return
        paths, rest = self._paths(given, self._modules.texts(file))
        if len(given) > 1 and paths == [""] and self._names_an_address(file, given[0]):
            paths, rest = None, given[1:]
        parts = [part.strip() for argument in rest for part in
                 (shapes._split_top(argument[1:-1], ",") if argument.startswith("[") else [argument]) if part.strip()]
        routers = {part: router for part in parts for router in [self._router(file, part)] if router and router != (file, name)}
        for part in [part for part in parts if part not in routers]:
            several = self._listed(file, part)
            if several:
                parts.remove(part)
                parts += [f"{part}[{i}]" for i in range(len(several))]
                routers.update({f"{part}[{i}]": router for i, router in enumerate(several)})
        checks = self._judge.judge_all(file, [part for part in parts if part not in routers])
        if _sometimes(source, at):                                # where it runs is not written here
            checks = [Verdict(PERHAPS, check.name) for check in checks if check.kind != IDLE]
        use = _Use(at, paths, tuple(checks), bool(routers))
        self._uses.setdefault((file, name), []).append(use)
        for router in routers.values():
            self._mounted.setdefault(router, []).append(((file, name), use))
        if how == "use" and self._is_router(file, name):
            self._all_traced = self._all_traced and all(part in routers or self._traced(file, part) for part in parts)
        who = self._answers_all(file, parts[-1]) if parts and not routers and not _WHILE_DEVELOPING.search(file) else ""
        if who and paths is None and re.search(r"graphql|yoga|apollo", who, re.IGNORECASE):
            paths = ["/graphql"]                                  # app.use(yoga.graphqlEndpoint, yoga)
        if who and paths is None:
            self.unseen.append(file)                              # app.use(route, createProxyMiddleware({ target })): who knows where
        self._libraries += [((file, name), path, f"`{who}` in `{file}`") for path in paths or [] if who and path.strip("/")]

    def _names_an_address(self, file: str, expression: str) -> bool:
        """Whether the first argument of app.use() is an address that stands elsewhere, and no middleware: ROUTES.USERS, config.api.orders,
        or route of for (const { route, target } of services) app.use(route, ...)."""
        if not re.fullmatch(_DOTTED, expression) or self._judge.named_a_check(expression) or self._router(file, expression):
            return False
        owner = expression.partition(".")[0]
        if owner == expression:
            return owner not in self._modules.taken[file] and self._modules.place(file, owner) is None
        return self._modules.inside(file, owner) is not None and not self._modules.code(self._modules.made_of(file, expression))

    @staticmethod
    def _paths(given: List[str], known: Dict[str, str]) -> Tuple[Optional[List[str]], List[str]]:
        """The addresses that app.use() is told, and what else it is given."""
        first = given[0]
        listed = [part.strip() for part in shapes._split_top(first[1:-1], ",") if part.strip()] if first.startswith("[") else [first]
        found = [_spelled(_IF_NOT_SET.sub("", part), known) for part in listed]
        if found and None not in found:
            return [re.sub(r"/?[{(]?\.?\*.*$", "", path or "") for path in found], given[1:]      # /admin/* is all behind /admin
        unknown = first[0] in "`'\"" or len(shapes._split_top(first, "+")) > 1 or re.fullmatch(
            r"[\w$.]*(?:prefix|path|base|url|root|mount|version)\w*|[A-Z][A-Z\d_]*", first, re.IGNORECASE if "." in first else 0)
        return (None, given[1:]) if len(given) > 1 and unknown else ([""], given)

    def checks(self, router: Key, at: int, path: str, method: str = "") -> List[Verdict]:
        """What stands before this place on the same router: router.use(requireUser), app.use('/admin', requireAdmin)."""
        if router not in self._before:
            self._before[router] = [(use, None if use.paths is None else tuple(front.rstrip("/") + "/" for front in use.paths))
                                    for use in self._uses.get(router, []) if use.checks and not use.mounts]
        path = path.rstrip("/") + "/"
        return [check for use, fronts in self._before[router] if use.at < at and (not use.method or use.method == method)
                and (not use.value or re.search(":" + re.escape(use.value) + r"(?!\w)", path))
                and (fronts is None or any(_covers(front, path, use.exact) for front in fronts))
                for check in (use.checks if use.paths is not None else [Verdict(PERHAPS, check.name) for check in use.checks if check.kind != IDLE])]

    def fronts(self, router: Key) -> Optional[List[Front]]:
        """What stands in front of the routes of this router, for each place where it is mounted. None when nobody can tell."""
        if router not in self._fronts:
            self._steps = 0
            self._fronts[router] = self._search(router, ())
        return self._fronts[router]

    def _places(self, router: Key) -> List[Tuple[Key, _Use]]:
        """Where a router is mounted, and for the `app` of another file, where that one is made or given to this file."""
        file, name = router
        mounted = self._mounted.get(router, [])
        if mounted or name in self.made.get(file, {}):
            return mounted
        taken = self._modules.made_of(file, name) if name in self._modules.taken[file] else None
        if taken and taken != router and taken[1] in self.made[taken[0]]:
            return [(taken, _Use(_AFTER_ALL, [""], (), True))]
        return self._given.get(router, [])

    def _search(self, router: Key, seen: Tuple[Key, ...]) -> Optional[List[Front]]:
        if router in self._fronts:
            return self._fronts[router]
        if router in seen:
            return []
        self._steps += 1
        if len(seen) > 20 or self._steps > 500:                   # routers that are mounted on each other again and again
            return None
        file, name = router
        made, places = self.made.get(file, {}).get(name), self._places(router)
        own = made.prefix if made else ""
        if not places:
            if not (own or made and made.whole or name.lower() in _WHOLE_APPLICATION) or not made and self._plugins:
                return None                                       # app.register(users, { prefix: '/users' }) of Fastify may put more in front
            # What stands in front of the `app` that this file is given by nobody who can be seen.
            unseen = (Verdict(PERHAPS, f"what comes before it on the `{name}` of another file"),) if not made and self._checked_somewhere else ()
            return [Front(own, unseen)]
        found: List[Front] = []
        for parent, use in places:
            above = self._search(parent, (*seen, router))
            if above is None or use.paths is None or len(found) > MOST_FRONTS:
                return None
            for front in above:
                for path in use.paths:
                    checks = (*front.checks, *self.checks(parent, use.at, path), *use.checks)
                    here = Front(join(join(front.path, path), own), tuple(dict.fromkeys(checks)))
                    if here not in found:
                        found.append(here)
        return found

    def libraries(self) -> Dict[str, str]:
        """The addresses behind which something else answers every request, and what: {'/graphql': '`graphqlHandler` in `app.ts`'}."""
        return {join(front.path, path): who for router, path, who in self._libraries for front in self.fronts(router) or []}


def takes_next(part: str) -> bool:
    """Whether a function in place is given `next`, so that it may hand a request on: async (c, next) => {...}."""
    return _INLINE.match(part) is not None and re.search(r"\bnext\b", part.split("=>", 1)[0].split("{", 1)[0]) is not None


def hands_on(part: str) -> bool:
    """Whether the function of app.all() hands the request on, or a library answers it: a proxy, or a server for GraphQL."""
    return _HANDS_ON.search(part) is not None or _LIBRARY.search(part.partition("(")[0]) is not None


def join(front: str, path: str) -> str:
    """/users and /:id as /users/:id, and /users and / as /users."""
    if not front.strip("/"):
        return path
    return (front.rstrip("/") + "/" + path.lstrip("/")).rstrip("/")


# ── Next.js: the address is the place of the file ─────────────────────────────

_IN_APP = re.compile(r"(?:^|/)(?:(?:apps|packages|projects|services|sites)/app/(?=(?:src/)?app/)|app/(?=src/app/))?(?:src/)?app/(?:(?P<path>.+)/)?route\.[cm]?[jt]sx?$")
_IN_PAGES = re.compile(r"(?:^|/)pages/(?P<path>api(?:/.+)?)\.[cm]?[jt]sx?$")
_ANY_METHOD = "|".join(METHODS)
_HANDLES = re.compile(r"\bexport\s+(?:(?:async\s+)?function\s*\*?\s*(?P<function>" + _ANY_METHOD + r")\b|(?:const|let|var)\s+(?P<value>" + _ANY_METHOD + r")\b)")
_TOGETHER = re.compile(r"\bexport\s+(?:const|let|var)\s*\{(?P<taken>[^}]*)\}\s*=|\bexport\s*\{(?P<listed>[^}]*)\}")
_NAMED_ELSEWHERE = re.compile(r"\s*(?::[^=;\n]{0,200})?=\s*(" + _NAME + r")\s*(?=[;\n]|\Z)")
_ASKS_METHOD = re.compile(r"\bmethod\b\s*(?:(?:\)|!?={2,3})\s*)?(?:\{\s*)?(?:case\s*)?['\"](" + _ANY_METHOD + r")['\"]|\bcase\s*['\"](" + _ANY_METHOD + r")['\"]")


# res.status(405), res.setHeader('Allow', ...): what a handler says to a method that it does not know.
_REFUSES_OTHERS = re.compile(r"\b405\b|method[\s_-]*not[\s_-]*allowed|['\"]Allow['\"]", re.IGNORECASE)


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


_IS_A_PAGE = re.compile(r"(?:^|/)app/(?:.+/)?(?P<kind>page|sitemap|robots|manifest)(?=\.[cm]?[jt]sx?$)")
_MADE_FILES = {"sitemap": "sitemap.xml", "robots": "robots.txt", "manifest": "manifest.webmanifest"}


def pages(files: Iterable[str]) -> Dict[str, str]:
    """What Next.js answers with something else than data: /orders with app/orders/page.tsx, and /sitemap.xml with app/sitemap.ts.
    Each address with the file of the page, and with "" when a file is what one expects there."""
    found = {}
    for file in files:
        m = _IS_A_PAGE.search(file)
        address = next_address(file[:m.start("kind")] + "route.ts") if m else ""
        if m and address:
            found[join(address, _MADE_FILES.get(m.group("kind"), ""))] = "" if m.group("kind") in _MADE_FILES else file
    return found


_ENDINGS = re.compile(r"\bpageExtensions\s*:\s*\[([^\]]*)\]")


def page_of(file: str, modules: Modules) -> str:
    """A file as Next.js would call it without pageExtensions: pages/api/orders.api.ts is pages/api/orders.ts when the settings
    say ['page.tsx', 'api.ts']. "" when it is no page then."""
    endings = next((endings for folder, endings in modules.endings if not folder or file.startswith(folder + "/")), [])
    ending = next((ending for ending in sorted(endings, key=len, reverse=True) if file.endswith("." + ending)), None)
    return file if not endings else "" if ending is None else file[:-len(ending)] + ending.rpartition(".")[2]


_NEXT_SETTINGS = re.compile(r"(?:^|/)next\.config\.[cm]?[jt]s$")
_SENDS_ON = re.compile(r"\bsource\s*:\s*(['\"`])(/[^'\"`\n]*)\1\s*,\s*destination\s*:")
_BASE_PATH = re.compile(r"\bbasePath\s*:\s*(['\"`])(/[^'\"`\n]+)\1")


def sent_on(modules: Modules) -> Dict[str, str]:
    """The addresses that a next.config sends to something else when no route answers them: {'/api/v1': 'a rewrite in `next.config.js`'}."""
    return {re.split(r"[:(]", m.group(2))[0].rstrip("/") or "/": f"a rewrite in `{file}`" for file, source in modules.sources.items()
            if _NEXT_SETTINGS.search(file) for m in _SENDS_ON.finditer(source)}


def base_paths(modules: Modules) -> List[str]:
    """What Next.js puts in front of every address of an application: basePath: '/shop'."""
    return [m.group(2).rstrip("/") for file, source in modules.sources.items() if _NEXT_SETTINGS.search(file) for m in _BASE_PATH.finditer(source)]


# What a hook of React or Vue gives: const api = useApi();
BY_A_HOOK = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(" + _NAME + r")\s*(?::[^=;\n]{0,120})?=\s*(use[A-Z][\w$]*)\s*(?:<[^()]{0,200}>)?\(")
_BUILD_SETTINGS = re.compile(r"(?:^|/)(?:vite|vue|nuxt|webpack|craco|rsbuild|rspack|svelte)\.config\.[cm]?[jt]s$")
_PROXY = re.compile(r"\bproxy\s*:\s*(?=\{)")
_PROXY_MADE = re.compile(r"\b(?:createProxyMiddleware|proxy)\s*\(\s*(['\"`])(/[^'\"`\n]*)\1|\bpathFilter\s*:\s*(['\"`])(/[^'\"`\n]*)\3"
                         r"|\.\s*use\(\s*(['\"`])(/[^'\"`\n]*)\5\s*,\s*(?:createProxyMiddleware|proxy)\s*\(")


# Files of Netlify and Vercel, each of which answers at an address of its own.
_NETLIFY = re.compile(r"(?:^|/)netlify/(?:edge-)?functions/([\w-]+)(?:/(?:index|\1))?\.[cm]?[jt]sx?$")
_VERCEL = re.compile(r"^((?:[^/]+/)*?)api/((?:[^/]+/)*[^/]+)\.[cm]?[jt]s$")
_ANSWERS = re.compile(r"\bexport\s+default\s+(?:async\s+)?(?:function\b\s*\w*\s*\(|\()\s*_?(?:req|request|context|event)\b|\bmodule\s*\.\s*exports\s*=\s*(?:async\s*)?(?:function\b\s*\w*\s*)?\(\s*_?(?:req|request|event)\b"
                      r"|\bexport\s+(?:async\s+)?(?:function|const)\s+(?:GET|POST|PUT|PATCH|DELETE|handler)\b|\bexports\s*\.\s*handler\s*=|\bexport\s+default\s+handler\b|\bVercelRequest\b")
_ITS_PATH = re.compile(r"\bexport\s+const\s+config\b[^=]*=\s*\{[^{}]*?\bpath\s*:\s*(\[[^\]]*\]|['\"`][^'\"`]+['\"`])")


def functions(modules: Modules) -> Dict[str, Tuple[str, str]]:
    """The addresses that functions of Netlify and Vercel answer, with the file of each, and the folder that api/ stands in:
    /.netlify/functions/contact is netlify/functions/contact.js, and /api/contact is api/contact.ts."""
    found: Dict[str, Tuple[str, str]] = {}
    for file, source in modules.sources.items():
        netlify, vercel = _NETLIFY.search(file), _VERCEL.search(file)
        if not (netlify or vercel) or next_address(file) or not _ANSWERS.search(source):
            continue
        told = _ITS_PATH.search(source) if netlify else None
        if told:
            found.update({re.split(r"[*:]", address)[0].rstrip("/") or "/": (file, "") for _, address in re.findall(r"(['\"`])(/[^'\"`]*)\1", told.group(1))})
        if netlify:
            found["/.netlify/functions/" + netlify.group(1)] = (file, "")
        elif vercel:
            path = re.sub(r"\[(?!\.)([^\]]+)\]", r"{\1}", re.sub(r"(?:^|/)index$|/?\[\.\.\.[^\]]+\]$", "", vercel.group(2)))
            found[("/api/" + path).rstrip("/")] = (file, vercel.group(1))
    return found


# location /inventory/ { proxy_pass http://inventory:8000/; }: a path behind the server takes the place of /inventory/.
_LOCATION = re.compile(r"\blocation\s+(?:=\s*|\^~\s*)?(/[^\s{~]*)\s*\{([^{}]*)\}")
_TO_PATH = re.compile(r"\bproxy_pass\s+https?://[^\s;/]+(/[^\s;$]*)\s*;")
_REWRITTEN = re.compile(r"\brewrite\s+\^(/[\w./-]+?)/?\(\.\*\)\$?\s+(/[\w./-]*?)/?\$1\s+break\s*;")
_CADDY = re.compile(r"\bhandle_path\s+(/[\w./-]+?)/?\*\s*\{[^{}]*\breverse_proxy\b")


def taken_away(settings_of_a_server: str) -> Dict[str, str]:
    """What nginx and Caddy put in the place of the beginning of an address: {'/inventory': ''} when /inventory/items arrives as /items."""
    plain = re.sub(r"(?m)#.*$", "", settings_of_a_server)
    found = {m.group(1).rstrip("/"): behind.group(1).rstrip("/") for m in _LOCATION.finditer(plain) for behind in [_TO_PATH.search(m.group(2))] if behind}
    found.update({m.group(1).rstrip("/"): m.group(2).rstrip("/") for m in _REWRITTEN.finditer(plain)})
    found.update({m.group(1).rstrip("/"): "" for m in _CADDY.finditer(plain)})
    return {front: behind for front, behind in found.items() if front and front != behind}


def proxied(modules: Modules) -> Dict[str, str]:
    """The addresses that a server for development hands to another server: {'/backend': 'a proxy in `vite.config.ts`'}."""
    found = {}
    for file, source in modules.sources.items():
        fronts = []
        if _BUILD_SETTINGS.search(file):
            for m in _PROXY.finditer(source):
                keys = [re.match(r"\s*(['\"`])\^?(/[^'\"`\n]*)\1\s*:", part) for part in shapes._split_top(shapes._balanced(source, m.end())[1:-1], ",")]
                fronts += [key.group(2) for key in keys if key]
        elif _WHILE_DEVELOPING.search(file):
            fronts = [m.group(2) or m.group(4) or m.group(6) for m in _PROXY_MADE.finditer(source)]
        found.update({re.split(r"[*(\[.]", front)[0].rstrip("/") or "/": f"a proxy in `{file}`" for front in fronts})
    return found


class Handler(NamedTuple):
    method: str        # "" for one that answers every method
    line: int
    code: str          # "" when it is not in this application: export const { GET, POST } = handlers
    named: str = ""    # what stands for it when it is no function in place: removeOrder, withUser(async (request) => {...})
    made_in: str = ""  # the file and the line of that
    made_at: int = 0


_IS_GIVEN = re.compile(r"\s*(?::[^=;\n]{0,200})?=(?![=>])\s*")
_WRAPS = re.compile(r"(?!async\b|function\b)" + _DOTTED + r"\s*(?:<[^()<>]{0,200}>\s*)?\(")


def _wrapped(source: str, at: int) -> str:
    """The expression that a name is given at this place when something stands around the function: withUser(async (request) => {...})."""
    given = _IS_GIVEN.match(source, at)
    return expression_from(source, given.end()).strip() if given and _WRAPS.match(source, given.end()) else ""


def _made_elsewhere(method: str, line: int, made: Optional[Key], modules: Modules) -> Handler:
    """A handler that a route file only names, or hands on from another file."""
    at = modules.place(*made) if made else None
    if made is None or at is None:
        return Handler(method, line, "")
    return Handler(method, line, modules.code(made), _wrapped(modules.sources[made[0]], at) or made[1], made[0], modules.line(made))


def next_handlers(file: str, modules: Modules) -> List[Handler]:
    """What a route file of Next.js answers."""
    source, found = modules.sources[file], {}
    for m in _HANDLES.finditer(source):
        method, named = m.group("function") or m.group("value"), _NAMED_ELSEWHERE.match(source, m.end()) if m.group("value") else None
        line = _line(source, m.start())
        wrapped = _wrapped(source, m.end()) if m.group("value") else ""
        found[method] = _made_elsewhere(method, line, modules.inside(file, named.group(1)), modules) if named else Handler(
            method, line, _code_from(source, m.end()), wrapped, file if wrapped else "", line if wrapped else 0)
    for m in _TOGETHER.finditer(source):                          # export { handler as GET, handler as POST }
        for given, outside in _pairs(m.group("taken") or m.group("listed") or ""):
            method = given if m.group("taken") else outside
            if method in METHODS and method not in found:
                found[method] = _made_elsewhere(method, _line(source, m.start()), None if m.group("taken") else modules.outside(file, method), modules)
    if any(given == "*" for given, _, _ in modules.passed_on(file)):
        for method in METHODS:
            made = modules.outside(file, method) if method not in found else None
            if made and made[0] != file and modules.place(*made) is not None:
                found[method] = _made_elsewhere(method, 1, made, modules)
    default = re.search(r"\bexport\s+default\b|\bmodule\.exports\s*=", source)
    page = re.search(r"(?:\breturn|=>)\s*\(?\s*<[A-Za-z>]", source) and not re.search(r"\b(?:res|Response|NextApiRequest)\b", source)
    if _IN_PAGES.search(file) and not found and default and not page:      # one function for every method, and it looks which one it is
        asked = list(dict.fromkeys(a or b for a, b in _ASKS_METHOD.findall(source)))
        rest = [] if asked and _REFUSES_OTHERS.search(source) else [""]
        line = _line(source, default.start())
        given = expression_from(source, default.end()).strip() if _WRAPS.match(source, re.compile(r"\s*").match(source, default.end()).end()) else ""      # type: ignore[union-attr]
        return [Handler(method, line, source, given, file if given else "", line if given else 0) for method in asked + rest]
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
    if len(pattern) > 400 or len(address) > 400 or re.search(r"[*+}]\s*\)+\s*[*+{]", pattern):       # ((a+)+) may run for hours
        return True
    pattern = re.sub(r"/:\w+\*", "(?:/.*)?", pattern)
    pattern = re.sub(r":\w+(\+|\?)?", lambda m: ".+" if m.group(1) == "+" else "[^/]+", pattern)
    try:
        return re.fullmatch(pattern, address) is not None
    except re.error:
        return True


def server_actions(source: str) -> int:
    """How many functions of a file a page calls directly, without an address: 'use server'."""
    marks = [m.start() for m in re.finditer(r"(?:^|[{;\n])\s*(['\"])use server\1", source)]
    if marks and not source[:marks[0]].strip():                   # the first words of the file: every function that it gives away
        return max(1, len(re.findall(r"\bexport\s+(?:default\s+)?(?:async\s+function|const\s+" + _NAME + r"\s*=)", source)))
    return len(marks)


# ── Prisma: the tables ────────────────────────────────────────────────────────

_MODEL = re.compile(r"^[ \t]*(?:model|view)[ \t]+(\w+)[ \t]*\{", re.MULTILINE)
_MODEL_ENDS = re.compile(r"^[ \t]*\}", re.MULTILINE)
_FIELD = re.compile(r"^[ \t]*(\w+)[ \t]+(\w+)(?:\([^)\n]*\))?(\[\])?(\?)?(.*)$", re.MULTILINE)
_RELATION = re.compile(r"@relation\([^()]{0,400}\bfields\s*:\s*\[([^\]]{0,400})\]")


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


def _blocks(source: str) -> Iterator[Tuple[str, int, str]]:
    """Every model and view of a schema.prisma: its name, where that stands, and what is between its brackets."""
    ends = [m.start() for m in _MODEL_ENDS.finditer(source)]
    for m in _MODEL.finditer(source):
        end = next(iter(ends[bisect.bisect_left(ends, m.end()):][:1]), None)
        if end is not None:
            yield m.group(1), m.start(1), source[m.end():end]


def prisma_names(source: str) -> Set[str]:
    return {name for name, _, _ in _blocks(source)}


def prisma_models(source: str, names: Iterable[str] = ()) -> List[PrismaModel]:
    """The models of a schema.prisma. `names` are the models of its other files."""
    source = re.sub(r"(?<!:)//[^\n]*", "", source)
    known = prisma_names(source) | set(names)
    models = []
    for model, at, block in _blocks(source):
        fields, refers = list(_FIELD.finditer(block)), {}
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
        table = re.search(r"@@map\(\s*(?:name\s*:\s*)?\"([^\"]+)\"", block)
        models.append(PrismaModel(model, table.group(1) if table else model, _line(source, at), columns,
                                  bool(re.search(r"@@(?:id|unique)\(", block))))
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
    helpers: Dict[str, Helper] = {}           # all of them by their name, also those that are only handed on: useSWR(key, fetcher)


# options.method = 'POST': what is given at the call is not what is sent.
_SETS_METHOD = re.compile(r"\.\s*method\s*=(?!=)|(?<![\w$.])method\s*=(?!=)")


class _Function(NamedTuple):
    name: str
    at: int                                   # where its arguments begin
    arguments: List[Tuple[str, Set[str]]]     # the name of each, and the names inside one like { method, body }
    body: int
    code: str                                 # from `body` on
    head: str = ""                            # its arguments as they stand there


_FETCH = Helper(0, "", options=1)
_FUNCTION = re.compile(r"(?<![\w$.])(?:async\s+)?function\s*\*?\s*(?P<name>" + _NAME + r")\s*(?:<[^()]{0,300}?>)?\s*(?=\()"
                       r"|(?<![\w$.])(?:const|let|var)\s+(?P<value>" + _NAME + r")\s*(?::[^=;]{0,200}?)?=\s*(?:async\s*)?(?:function\s*)?(?:<[^()]{0,300}?>\s*)?(?=\()"
                       r"|^[ \t]*(?:(?:public|private|protected|static|async)\s+)*(?P<part>" + _NAME + r")\s*(?:<[^()\n]{0,300}?>)?\s*(?=\([^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)\s*(?::[^{;\n]+)?\{)",
                       re.MULTILINE)
_FETCH_MADE = re.compile(r"(?<![\w$.])(?:const|let|var)\s+(" + _NAME + r")\s*(?::[^=;]{0,120})?=\s*(?:ofetch|\$fetch)\s*\.\s*create\s*(?=\()")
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
    return _Function(name, at, arguments, at + len(given), code, given)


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


_A_NAME = re.compile(r"(?<![\w$.])(?:(?:this|window|globalThis)\.)?(" + _NAME + ")")


def _calls(source: str, names: Iterable[str]) -> List[Tuple[str, int, int, List[str]]]:
    """The calls of these functions, as (name, place, where the bracket opens, arguments)."""
    found, names = [], set(names)
    for m in _A_NAME.finditer(source):
        if m.group(1) not in names:
            continue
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
    if re.sub(r"^\.\.\.", "", expression) in names:
        return names.index(re.sub(r"^\.\.\.", "", expression)), ""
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

    if inner.always and inner.options < 0:
        return helper._replace(always=inner.always)
    if given[inner.url].startswith("..."):                        # (...args) => fetch(...args)
        return helper._replace(options=helper.url + 1)
    if inner.method >= 0:
        asked = given[inner.method] if len(given) > inner.method else ""
    else:
        said = given[inner.options] if len(given) > inner.options else ""
        options = _meaning(function.code, said)
        if _SETS_METHOD.search(function.code) or re.fullmatch(_NAME, said) and re.search(
                r"(?<![\w$.])(?<!const )(?<!let )(?<!var )" + re.escape(said) + r"\s*=(?![=>])", function.code):
            return helper                                         # if (body) options.method = 'POST': it depends on the call
        if options in names:
            return helper._replace(options=names.index(options))
        literal = options if options.startswith("{") else ""
        asked = shapes.option(literal, "method") or "" if literal else ""
        spread = next((name for name in re.findall(r"\.\.\.\s*\(?(" + _NAME + ")", options) if name in names), "")
        if not asked:
            return helper._replace(options=names.index(spread)) if spread else helper if "..." in options or options and not literal \
                else helper._replace(always="GET")
    text = shapes._ONE_TEXT.fullmatch(asked)
    if text:                                                      # { method: 'POST', ...options }: unless the call says otherwise
        spread = next((name for name in re.findall(r"\.\.\.\s*\(?(" + _NAME + ")", options[options.find(asked):]) if name in names), "") \
            if inner.method < 0 else ""
        return helper._replace(always=text.group(2).upper(), options=names.index(spread) if spread else -1)
    if asked in names:
        return helper._replace(method=names.index(asked))
    # options.method ?? 'GET', and method of { method = 'GET', body }. Of anything else nobody can tell the method.
    plain = re.fullmatch(r"(" + _NAME + r")(?:\s*\??\.\s*method)?\s*(?:(?:\?\?|\|\|)\s*(['\"`])GET\2)?", asked, re.IGNORECASE)
    first = argument(plain.group(1)) if plain else -1
    if first < 0 or plain.group(1) in names and "method" not in asked:
        return helper
    given = re.search(r"(?<![\w$.])method\s*(?::\s*" + _NAME + r"\s*)?=\s*(['\"`])(\w+)\1", function.head)
    return helper if given and given.group(2).upper() != "GET" or _SETS_METHOD.search(function.code) else helper._replace(options=first)


def _method_asked(helper: Helper, given: List[str]) -> str:
    """The method of one call of a helper, and "" when nobody can tell."""
    if helper.method >= 0:
        text = shapes._ONE_TEXT.fullmatch(given[helper.method]) if len(given) > helper.method else None
        return text.group(2).upper() if text and text.group(2).isalpha() else ""
    if helper.options >= 0:
        options = given[helper.options] if len(given) > helper.options else ""
        said = shapes.method_of(options).upper()
        return helper.always if helper.always and said == "GET" and not shapes.option(options, "method") else said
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
        for file, source in modules.sources.items():
            for m in _FETCH_MADE.finditer(source):                # const api = ofetch.create({ baseURL: '/rest' })
                base = shapes.option((shapes.arguments_of(source, m.end()) or ["{}"])[0], "baseURL")
                known = {**settings(source), **modules.texts(file)}
                front = "" if base is None else _spelled(base, known) or "${" + re.split(r"\s*(?:\|\||\?\?)", base)[0].strip("`!") + "}"
                self.made[file, m.group(1)] = Helper(0, front, options=1)
                self.places[file, m.group(1)] = [], _Function(m.group(1), m.end(), [], m.end(), "")
                self.through[file, m.group(1)] = set()
                self.here[file][m.group(1)] = (file, m.group(1))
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
                    known_here = {**settings(source), **self.modules.texts(file)}
                    self.made[file, function.name] = helper._replace(front=_filled_in(helper.front, known_here))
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
    named = re.escape(body)
    sends = bool(body) and re.search(r"JSON\.stringify\(\s*" + named + r"\s*[,)]|[{,]\s*(?:(?:body|json|data)\s*:\s*)?" + named + r"\s*[,}]", post.code) is not None \
        and not re.search(r"\.\.\.\s*\(?" + named + r"(?![\w$])", post.code)      # { ...options }, { ...body, tenant }: the call does not say it all
    return _filled_in(helper.front, {**settings(source), **modules.texts(file)}), sends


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
        for m in _MADE_OF.finditer(source):                       # new ApiClient(process.env.ORDERS_URL): each has a server of its own
            if m.group(2) in classes:
                front, sends = classes[m.group(2)]
                asked = (shapes.arguments_of(source, m.end() - 1) or [""])[0]
                text = shapes._ONE_TEXT.fullmatch(asked)
                named = text.group(2) if text else "${" + re.split(r"\s*(?:\|\||\?\?)", asked)[0].strip("!") + "}" if asked else ""
                own[file][m.group(1)] = re.sub(r"^\$\{this\.[^}]*\}", lambda _: named, front) if named else front, sends
    hooks: Dict[Key, Tuple[str, bool]] = {}                       # function useApi() { ...; return { get: (path) => call('GET', path), ... }; }
    for file, functions in helpers.functions.items():
        for function in functions:
            back = re.search(r"\breturn\s*(?=\{)", function.code) if re.match(r"use[A-Z]", function.name) else None
            sent = _object_sent(file, modules.sources[file], function.body + back.end(), helpers.known(file), modules) if back else None
            if back and sent:
                begin = function.body + back.end()
                hooks[file, function.name] = sent
                bodies[file].append(range(begin, _ends(modules.sources[file]).get(begin, begin)))
                used |= helpers.called_in(file, shapes._balanced(modules.sources[file], begin))
    handed_on = {file: helpers.known(file) for file in modules.sources if "useSWR" in modules.sources[file]}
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
        for m in BY_A_HOOK.finditer(modules.sources[file]):
            made = modules.inside(file, m.group(2)) if hooks else None
            if made in hooks:
                objects[m.group(1)] = hooks[made]
        mine = [helpers.places[key] for key in helpers.made if key[0] == file]
        found[file] = Ways(sent, objects, [place for places, _ in mine for place in places],
                           [range(f.at, f.body + len(f.code)) for _, f in mine] + bodies[file], handed_on.get(file, {}))
    return found


def fetched_by(fetcher: str, known: Dict[str, Helper]) -> Optional[str]:
    """What the fetcher of useSWR puts in front of its key, "${fetcher}" when the source does not show it, and None when
    the key is no address but a name for the cache: useSWR('/cart', () => getCart(id))."""
    unknown = "${fetcher}"
    if fetcher in known:
        return known[fetcher].front
    fetcher = re.sub(r"^((?:async\s+)?)(" + _NAME + r")(?=\s*=>)", r"\1(\2)", fetcher)
    head = re.match(r"(?:async\s*)?(?:function\s*\w*\s*)?(?=\()", fetcher)
    function = _function_at(fetcher, "fetcher", head.end()) if head else None
    if function is None:
        return unknown
    names = [name for name, inside in function.arguments for name in (name, *inside) if name]
    if not any(re.search(r"(?<![\w$.])" + re.escape(name) + r"(?![\w$])", function.code) for name in names):
        return None
    helper = _passes_on(function, known)[0]
    return helper.front if helper else unknown
