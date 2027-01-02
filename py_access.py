"""Who checks the caller of a Python route.

The code of a dependency, of a decorator and of the handler itself is followed the way it goes for a stranger: somebody who is not
signed in and who sends nothing, or a token that he made up. What turns him away is a check, whatever its name is. What lets him
through is none. The source does not always show it, and then the answer is that nobody can tell.
"""

import ast
import re
from dataclasses import dataclass, field
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Tuple, Union

import data_access

# ── What a name says ──────────────────────────────────────────────────────────

# Names that suggest a check of who is calling. They are all there is to go by when the code is that of a library.
# The books of an author, a tokenizer and the guardrails of a model have nothing to do with it.
AUTH_WORDS = re.compile(
    r"auth(?!or(?!i[sz]))|login|logged|current_user|current_active|get_user|superuser|token(?!i[sz])|jwt|permission|role|admin|"
    r"require(?!ments?)|verify|protect|guard(?!rail|ian)|api_key|apikey|oauth|bearer|principal|identity|"
    # A session may be one of the database, or one of a client for HTTP: SessionLocal, get_mongo_session, aiohttp_session.
    r"(?:current|valid|validate|validated|check|ensure|user|must_?have|needs?|has|is)_?session|session_?(?:user|check|cookie|valid|is_?valid|required)",
    re.IGNORECASE,
)
NOT_AUTH = re.compile(r"^(get_|open_|create_|make_|yield_|request_|provide_)?(async_)?(db_|database_|sql_)?"
                      r"(db|session|database|settings|config|conn|connection)$", re.IGNORECASE)
# What refuses for another reason than who is calling.
_OF_SOMEBODY_ELSE = re.compile(r"csrf|xsrf|captcha|turnstile|limit|throttl|idempoten|bucket|count_?tokens?|track_?tokens?|tokens?_?(?:count|usage|budget)", re.IGNORECASE)
_OF_A_DATABASE = re.compile(r"^(?:async_)?sessionmaker$|^(?:async_)?scoped_session$|^(?:Async)?(?:Session|Engine|MongoClient|Redis)$|^create_(?:async_)?(?:engine|session|pool)$")
# What a key of the session, a header or a field of `g` has to do with who is calling: user_id, X-API-Key. A cart has nothing to do with it.
_WHO = re.compile(r"user|account|member|admin|staff|role|auth|login|logged|signed_?in|token|jwt|principal|identity|credential|customer|employee|operator|tenant"
                  r"|owner|claims|api[-_]?key|secret|signature|hmac|e?mail|(?:^|[-_])(?:sid|uid|me|key|session)(?:$|[-_])", re.IGNORECASE)
_NOT_WHO = re.compile(r"csrf|xsrf|captcha|turnstile|idempoten|cart|basket|wish|lang|locale|theme|flash|agent|public|sort|next|step|draft|count|guest", re.IGNORECASE)
# What a function of a library does to somebody whose token is not valid: it raises, as jwt.decode() and serializer.loads() do.
_FAILS_FOR_STRANGERS = re.compile(r"^(?:decode|verify|validate|authenticate|introspect|unsign|construct_event)|^(?:loads|check_token)$")
_ABOUT_WHO = re.compile(r"user|login|logged|auth|token|session|role|permission|admin|access|api_?key|jwt|signature|credential|owner|member|staff|scope|identity|signed_in", re.IGNORECASE)
_ASKS = re.compile(r"^(?:verify|require|check|ensure|validate|enforce|assert|must)_", re.IGNORECASE)
# What an application says to somebody who has no right: abort(401), HTTPException(status_code=403), Unauthorized().
_NO_RIGHT = {401, 403}
_SAYS_NO = re.compile(r"^(?:HTTP_40[13]_\w+|UNAUTHORIZED|[Uu]nauthori[sz]ed\w*|NotAuthenticated|AuthenticationFailed|AuthenticationError|FORBIDDEN|Forbidden\w*"
                      r"|PermissionDenied|PermissionError)$")
# Decorators that have nothing to do with who is calling.
_NO_CHECK = re.compile(r"cache|limit|cors|cross_origin|swag|doc|log|time|trace|metric|retry|valid|schema|json|template|inject|expect|marshal|response|wraps|csrf|staticmethod|classmethod", re.IGNORECASE)
# Whether the application runs on the desk of a developer: if settings.DEBUG: return DEMO_USER. In use it is not so.
_SETTING = re.compile(r"\b(?:settings|config|environ|getenv|DEBUG|TESTING|DEV\w*|ENV\w*|AUTH_DISABLED|DISABLE_AUTH)\b|['\"]OPTIONS['\"]")


def name_of(node: ast.AST) -> str:
    """db.session.get for db.session.get(Order, 1): what is asked, without what it is given."""
    parts: List[str] = []
    while isinstance(node, (ast.Attribute, ast.Call)):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
        node = node.value if isinstance(node, ast.Attribute) else node.func
    return ".".join([node.id if isinstance(node, ast.Name) else "", *reversed(parts)])


def _last(name: str) -> str:
    return name.rpartition(".")[2]


def named_a_check(name: str) -> bool:
    """Whether the name of a Python function says that it checks who is calling: get_current_user, and not verify_csrf."""
    last = _last(name)
    return AUTH_WORDS.search(last) is not None and not NOT_AUTH.match(last) and not _OF_SOMEBODY_ELSE.search(last)


def says_no(node: ast.AST) -> bool:
    """401 or 403, or a name that stands for one of them."""
    return isinstance(node, ast.Constant) and type(node.value) is int and node.value in _NO_RIGHT \
        or isinstance(node, (ast.Name, ast.Attribute)) and _SAYS_NO.match(_last(name_of(node))) is not None


def knows_401(code: ast.AST) -> bool:
    """Whether code says 401 or 403 to its caller. `if answer.status_code == 401` is what another server said."""
    compared = {id(inner) for node in ast.walk(code) if isinstance(node, ast.Compare) for inner in ast.walk(node)}
    return any(says_no(node) and id(node) not in compared for node in ast.walk(code))


# ── What an application is made of ────────────────────────────────────────────


class Asked(NamedTuple):
    """Something that a function depends on: user: str = Depends(signed_in)."""
    param: str              # "" for what stands in dependencies=[...]
    name: str
    optional: bool = False  # Depends(current_user(optional=True))


def _asked_in(node: ast.AST, param: str = "") -> List[Asked]:
    found = []
    for call in ast.walk(node):
        if isinstance(call, ast.Call) and _last(name_of(call.func)) in ("Depends", "Security"):
            given = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "dependency"), None)
            if given is not None and name_of(given):
                found.append(Asked(param, name_of(given), isinstance(given, ast.Call) and _is_told(given, "optional", True)))
    return found


def _is_told(call: ast.Call, keyword: str, value: object) -> bool:
    return any(k.arg == keyword and isinstance(k.value, ast.Constant) and k.value.value is value for k in call.keywords)


def depends_names(node: ast.AST) -> List[str]:
    """Names inside Depends(...) and Security(...)."""
    return [asked.name for asked in _asked_in(node)]


def _arguments(func: ast.AST) -> List[Tuple[ast.arg, Optional[ast.AST]]]:
    """The parameters of a function, each with the value that stands for it when nothing is given."""
    args = func.args
    plain = args.posonlyargs + args.args
    given = dict(zip([a.arg for a in plain][len(plain) - len(args.defaults):], args.defaults))
    given.update({a.arg: value for a, value in zip(args.kwonlyargs, args.kw_defaults) if value is not None})
    return [(a, given.get(a.arg)) for a in plain + args.kwonlyargs]


@dataclass
class Application:
    """What is needed to follow the checks of a Python application."""
    index: data_access.FunctionIndex
    aliases: Dict[str, str]                                # CurrentUser = Annotated[User, Depends(get_current_user)]
    imported: Dict[Tuple[str, str], Tuple[str, str]] = field(default_factory=dict)      # (file, a name in it) → its module, and its name there
    optional: FrozenSet[str] = frozenset()                 # HTTPBearer(auto_error=False): it gives None for a stranger
    made: Dict[str, str] = field(default_factory=dict)     # only_staff = RoleChecker("staff"): only_staff → RoleChecker
    classes: Dict[str, Optional[ast.ClassDef]] = field(default_factory=dict)      # None for two of one name
    guests: bool = False                                   # login_manager.anonymous_user = Guest: nobody is somebody here
    proxies: FrozenSet[str] = frozenset()                  # the files with current_user = LocalProxy(...) at their top
    file_of: Dict[int, str] = field(default_factory=dict)  # the file of a function, by the id of its node

    def function(self, name: str, file: str) -> Optional[ast.AST]:
        """The one function of the application that a name means in a file."""
        last = _last(name)
        there = self.index.get(last, [])
        if len(there) > 1:
            module, original = self.imported.get((file, last), ("", last))
            here = [pair for pair in there if pair[0] == file] if not module else [
                pair for pair in self.index.get(original, []) if re.sub(r"(?:/__init__)?\.py$", "", pair[0]).endswith(module)]
            there = here
        return there[0][1] if len(there) == 1 else None

    def code_of(self, name: str, file: str) -> Optional[ast.AST]:
        """The code that runs when a dependency is asked: the function, or __call__ of the class that the object is made of."""
        last = self.made.get(_last(name), _last(name))
        func, cls = self.function(name, file) or self.function(last, file), self.classes.get(last)
        if func is not None:
            return func
        return self.method(cls, "__call__") if cls else None

    @staticmethod
    def method(cls: ast.ClassDef, name: str) -> Optional[ast.AST]:
        return next((part for part in cls.body if isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef)) and part.name == name), None)


def application(trees: List[Tuple[str, ast.AST]], aliases: Dict[str, str], index: data_access.FunctionIndex,
                imported: Dict[Tuple[str, str], Tuple[str, str]]) -> Application:
    app = Application(index, aliases, imported)
    optional = set()
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                app.classes[node.name] = None if node.name in app.classes else node
            elif isinstance(node, ast.Assign) and len(node.targets) == 1:
                target = node.targets[0]
                app.guests = app.guests or isinstance(target, ast.Attribute) and target.attr == "anonymous_user"
                if isinstance(node.value, ast.Call) and isinstance(target, ast.Name):
                    app.made.setdefault(target.id, _last(name_of(node.value.func)))
                    if _is_told(node.value, "auto_error", False) or _is_told(node.value, "optional", True):
                        optional.add(target.id)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                app.file_of[id(node)] = file
    app.optional = frozenset(optional)
    app.proxies = frozenset(file for file, tree in trees for node in getattr(tree, "body", [])
                            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "current_user" for t in node.targets))
    return app


# ── What something is worth for a stranger ────────────────────────────────────

NOTHING = "nothing"        # what a request says about its caller, and what is found with it: None, or ""
MADE_UP = "made up"        # the token that he sends
NOBODY = "nobody"          # current_user of flask-login: there is an object, and it says no
EMPTY = "empty"            # None, "" or False as it is written in the code
ASKS = "asks"              # a query with something of his in it: it finds nothing
UNKNOWN = "unknown"        # it has to do with him, and the source does not show what it is
MIXED = "mixed"            # who he is counts, and something else too: request.path != "/login" and "user" not in session
OTHER = "other"            # it has nothing to do with him
PASSED = "passed"          # the answer of the handler that a check stands in front of
_REQUEST, _SENT, _SESSION, _STATE, _HANDLER, _PLACE, _FLASK = "request", "sent", "session", "state", "handler", "place", "flask"
Value = Union[str, bool]
_HIS = {NOTHING, MADE_UP, NOBODY, ASKS}
_OF_FLASK = {"session": _SESSION, "g": _STATE, "request": _REQUEST}

_OF_A_TEXT = set("strip lstrip rstrip split rsplit lower upper partition rpartition removeprefix removesuffix replace encode decode casefold title splitlines".split())
_FINDS = set("first one_or_none scalar_one_or_none scalar fetchone fetchrow fetchval get find find_one find_first find_unique get_or_none fetchall all hget hgetall "
             "mget lookup load query_one pop exists".split())
_MUST_FIND = set("one scalar_one get_or_404 first_or_404 one_or_404 get_object_or_404 get_one".split())
_PART_OF_A_QUERY = set("select where filter filter_by query execute exec text options join outerjoin limit order_by scalars and_ or_ unique find_many distinct".split())
_COMPARES = set("compare_digest checkpw check_password_hash check_password verify_password".split())
_HARMLESS = set("print log info debug warning warn error exception critical format render_template jsonify dict str repr append add_task capture set_user bind url_for flash".split())
_SCHEMES = set("OAuth2PasswordBearer OAuth2AuthorizationCodeBearer HTTPBearer HTTPBasic HTTPDigest APIKeyHeader APIKeyCookie APIKeyQuery OpenIdConnect OAuth2".split())
_MAKES_A_CHECK = re.compile(r"^(?:current_user|authenticator|requires?_\w+|requires?|LoginManager|AuthJWT)$|Bearer$|Auth$")      # me = fastapi_users.current_user(active=True)
_CHANGES = set("add add_all commit delete insert update save create merge execute executemany bulk_save_objects remove send put post".split())
MOST_STEPS = 4_000         # nobody writes a check that is longer, with all that it calls


class Fails(Exception):
    """For a stranger some code ends here: it refuses him, or it fails with what he sends."""

    def __init__(self, kind: str, says_no: bool = False) -> None:
        super().__init__(kind)
        self.kind = kind                     # "raised"; "key" for session["user"], "nothing" for None.role, "token" for decode(token)
        self.says_no = says_no               # with 401 or 403


class _TooLong(Exception):
    pass


@dataclass
class Ends:
    """How some code ends for a stranger."""
    on: bool = True                          # a way leads on behind it
    refused: bool = False                    # a way ends because of who he is, or for everybody
    left: List[Value] = field(default_factory=list)        # what he is handed on the other ways that end
    turned: List[Value] = field(default_factory=list)      # what he is handed where the code asks who he is, and it is nobody
    unsure: bool = False                     # something that nobody knows may refuse him
    his_rows: bool = False                   # it asks for rows of his own, and he has none
    caught: bool = False                     # something failed for him, and the code went on: except InvalidToken: return None
    kind: str = "raised"

    def take(self, other: "Ends") -> None:
        """Add how the code behind this ends."""
        self.refused, self.unsure, self.his_rows = self.refused or other.refused, self.unsure or other.unsure, self.his_rows or other.his_rows
        self.caught = self.caught or other.caught
        self.left += other.left
        self.turned += other.turned
        self.kind = other.kind if other.refused else self.kind


def _truth(value: Value) -> Optional[bool]:
    """Whether a stranger's value counts as true. None when that has nothing to do with him, or nobody can tell."""
    if isinstance(value, bool):
        return value
    return False if value in (NOTHING, EMPTY) else True if value in (NOBODY, MADE_UP, ASKS, PASSED, _HANDLER) else None


def _either(one: Value, other: Value) -> Value:
    if one == other:
        return one
    return UNKNOWN if {one, other} & (_HIS | {UNKNOWN}) else OTHER


def _speaks_of_him(name: Optional[str]) -> Optional[bool]:
    """Whether a key of the session or a header says who is calling. None when its name does not show it."""
    if name is None or _NOT_WHO.search(name):
        return False if name else None
    return True if _WHO.search(name) else None


class Stranger:
    """Follows code the way it goes for somebody who is not signed in."""

    def __init__(self, app: Application, sends: bool) -> None:
        self.app, self.sends = app, sends                     # whether he sends a token that he made up
        self.steps = 0
        self.place = False                                    # something looked at the address of the request
        self.unverified = False                               # a token was read without a look at its signature
        self.reached = False                                  # the handler behind a decorator or a middleware was called
        self.met = False                                      # something asked who he is
        self.doubt = False                                    # something in the line that is followed now may turn him away
        self._asked: Dict[Tuple[str, str], "Outcome"] = {}

    # ── Expressions ──────────────────────────────────────────

    def sent(self, name: Optional[str], must: bool = False) -> Value:
        """What a header or a cookie of his is worth. `must` for request.headers["X-Key"], which fails when it is not there."""
        if not _speaks_of_him(name):
            return OTHER
        self.met = True
        if self.sends:
            return MADE_UP
        if must:
            raise Fails("key")
        return NOTHING

    def kept(self, name: Optional[str], must: bool = False) -> Value:
        """What a key of the session is worth. Nobody can make up a session: it is signed, or it is kept on the server."""
        his = _speaks_of_him(name)
        self.met = self.met or his is not False
        if his and must:
            raise Fails("key")
        return NOTHING if his else UNKNOWN if his is None else OTHER

    def value(self, node: Optional[ast.AST], env: Dict[str, Value], file: str, depth: int) -> Value:
        self.steps += 1
        if self.steps > MOST_STEPS:
            raise _TooLong()
        if node is None:
            return EMPTY
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, bool) else EMPTY if node.value is None or node.value == "" else OTHER
        if isinstance(node, ast.Name):
            return self.named(node.id, env, file)
        if isinstance(node, (ast.Await, ast.Starred)):
            value = self.value(node.value, env, file, depth)
            return self.unpacked(value) if isinstance(node, ast.Starred) else value
        if isinstance(node, ast.NamedExpr):
            env[node.target.id] = self.value(node.value, env, file, depth)
            return env[node.target.id]
        if isinstance(node, ast.Attribute):
            return self.part(self.value(node.value, env, file, depth), node.attr, env, name_of(node))
        if isinstance(node, ast.Subscript):
            return self.subscript(node, env, file, depth)
        if isinstance(node, ast.Call):
            return self.call(node, env, file, depth)
        if isinstance(node, ast.BoolOp):
            return self.either_or(node, env, file, depth)
        if isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not):
            inner = self.value(node.operand, env, file, depth)
            return not _truth(inner) if _truth(inner) is not None else inner if inner in (UNKNOWN, MIXED, _PLACE) else OTHER
        if isinstance(node, ast.Compare):
            return self.compare(node, env, file, depth)
        if isinstance(node, ast.IfExp):
            test = self.value(node.test, env, file, depth)
            if _truth(test) is not None:
                return self.value(node.body if _truth(test) else node.orelse, env, file, depth)
            ways = [value for value in (self.perhaps(part, dict(env), file, depth, test) for part in (node.body, node.orelse)) if value is not None]
            if not ways:
                raise Fails("raised", self.doubt)
            return _either(ways[0], ways[-1])
        if isinstance(node, (ast.JoinedStr, ast.BinOp, ast.Tuple, ast.List, ast.Set, ast.Dict, ast.FormattedValue)):
            values = [self.value(part, env, file, depth) for part in ast.iter_child_nodes(node) if isinstance(part, ast.expr)]
            for key, part in zip(node.keys, node.values) if isinstance(node, ast.Dict) else ():
                self.unpacked(self.value(part, env, file, depth) if key is None else OTHER)           # {**user}
            return ASKS if set(values) & _HIS else UNKNOWN if UNKNOWN in values else OTHER
        inside = {self.named(inner.id, env, file) for inner in ast.walk(node) if isinstance(inner, ast.Name)}
        return UNKNOWN if inside & (_HIS | {UNKNOWN}) else OTHER

    @staticmethod
    def unpacked(value: Value) -> Value:
        """What [*user] or {**user} is worth: nobody can unpack None."""
        if value == NOTHING:
            raise Fails("nothing")
        return value

    def perhaps(self, node: ast.AST, env: Dict[str, Value], file: str, depth: int, because: Value) -> Optional[Value]:
        """What stands at one of two ways, of which nobody can tell which one is taken: users.get(id) or abort(404). None when that way
        ends there. `because` is the value that decides."""
        try:
            return self.value(node, env, file, depth)
        except Fails as failed:
            if because == UNKNOWN and failed.says_no:
                raise                                         # user = signed_in(request) or abort(401)
            self.doubt = self.doubt or failed.says_no or failed.kind != "raised" or because in (UNKNOWN, MIXED)
            return None

    def named(self, name: str, env: Dict[str, Value], file: str) -> Value:
        if name in env:
            return env[name]
        module, original = self.app.imported.get((file, name), ("", name))
        if original == "current_user" and not self.app.index.get("current_user") and (module or file in self.app.proxies):
            self.met = True
            return NOBODY
        if module.startswith("flask") or module.startswith("quart"):
            return _OF_FLASK.get(original, OTHER)
        if original in ("flask", "quart", "flask_login") and not module:
            return _FLASK                                     # import flask
        return _REQUEST if name in ("request", "req") else OTHER

    def part(self, whole: Value, name: str, env: Dict[str, Value], dotted: str) -> Value:
        """What request.headers, g.user, current_user.role or user.id is worth."""
        if dotted in env:
            return env[dotted]
        if whole == _FLASK:
            self.met = self.met or name == "current_user"
            return NOBODY if name == "current_user" else _OF_FLASK.get(name, OTHER)
        if whole == _REQUEST:
            if name in ("path", "url", "endpoint", "method", "blueprint", "url_rule", "full_path", "base_url", "scope"):
                self.place = self.place or name != "method"
                return _PLACE
            return {"headers": _SENT, "cookies": _SENT, "META": _SENT, "COOKIES": _SENT, "session": _SESSION, "state": _STATE, "user": NOBODY,
                    "authorization": MADE_UP if self.sends else NOTHING}.get(name, OTHER)
        if whole == _PLACE:
            return _PLACE
        if whole == _STATE:
            self.met = self.met or bool(_speaks_of_him(name))
            return NOTHING if _speaks_of_him(name) else OTHER
        if whole == NOBODY:
            if re.match(r"(?:is|has|can)_", name):
                return name == "is_anonymous"
            if self.app.guests or not dotted.startswith("current_user"):
                return NOTHING                                # AnonymousUser of Django has an id, and it is None
            raise Fails("nothing")
        if whole == NOTHING:
            raise Fails("nothing")
        return whole if whole in (MADE_UP, ASKS, UNKNOWN) else OTHER

    def subscript(self, node: ast.Subscript, env: Dict[str, Value], file: str, depth: int) -> Value:
        whole = self.value(node.value, env, file, depth)
        key = node.slice.value if isinstance(node.slice, ast.Constant) else None
        if whole == _SENT:
            return self.sent(key if isinstance(key, str) else None, must=True)
        if whole == _SESSION:
            return self.kept(key if isinstance(key, str) else None, must=True)
        if whole == NOTHING:
            raise Fails("nothing")
        asked = self.value(node.slice, env, file, depth) if not isinstance(node.slice, (ast.Slice, ast.Constant)) else OTHER
        if asked in (NOTHING, MADE_UP) and whole == OTHER:
            raise Fails("key")                                # SESSIONS[token]
        return whole if whole in (MADE_UP, ASKS, UNKNOWN) else OTHER

    def either_or(self, node: ast.BoolOp, env: Dict[str, Value], file: str, depth: int) -> Value:
        """a and b, a or b: what is behind is only asked when it still counts."""
        ends_it, his = isinstance(node.op, ast.Or), False
        unknown: Value = ""
        value: Value = OTHER
        for part in node.values:
            found = self.value(part, env, file, depth) if unknown == "" else self.perhaps(part, env, file, depth, unknown)
            if found is None:
                return OTHER
            value = found
            truth = _truth(value)
            if truth is ends_it:
                return value
            if truth is None:
                unknown = value if unknown in ("", value) else MIXED if {unknown, value} & {UNKNOWN, MIXED} else OTHER
            his = his or truth is not None
        return value if not unknown else MIXED if his and unknown != UNKNOWN else unknown

    def compare(self, node: ast.Compare, env: Dict[str, Value], file: str, depth: int) -> Value:
        if len(node.ops) != 1:
            values = [self.value(part, env, file, depth) for part in [node.left, *node.comparators]]
            return UNKNOWN if set(values) & (_HIS | {UNKNOWN}) else OTHER
        op, right_node = node.ops[0], node.comparators[0]
        left, right = self.value(node.left, env, file, depth), self.value(right_node, env, file, depth)
        turns = isinstance(op, (ast.NotEq, ast.IsNot, ast.NotIn))
        found: Value = OTHER
        if isinstance(op, (ast.In, ast.NotIn)):
            key = node.left.value if isinstance(node.left, ast.Constant) and isinstance(node.left.value, str) else None
            if right in (_SENT, _SESSION):
                his = self.sent(key) if right == _SENT else self.kept(key)
                found = {NOTHING: False, MADE_UP: True}.get(his, his)          # type: ignore[arg-type]
            elif right == NOTHING:
                raise Fails("nothing")
            elif left in (NOTHING, MADE_UP):
                found = False                                 # token in TOKENS
        elif isinstance(op, (ast.Eq, ast.NotEq, ast.Is, ast.IsNot)):
            if EMPTY in (left, right) or isinstance(right, bool) or isinstance(left, bool):
                other, written = (left, right) if right == EMPTY or isinstance(right, bool) else (right, left)
                truth = _truth(other)
                found = (truth == bool(_truth(written))) if truth is not None else UNKNOWN if other == UNKNOWN else OTHER
            elif MADE_UP in (left, right) and NOTHING not in (left, right):
                text = next((part.value for part in (node.left, right_node) if isinstance(part, ast.Constant)), "")
                found = str(text).strip().lower() in ("bearer", "basic", "token", "jwt", "apikey")      # he writes that too
            elif (left == NOTHING) != (right == NOTHING):
                found = False                                 # x_api_key == settings.API_KEY
        elif NOTHING in (left, right):
            raise Fails("nothing")                            # None > 3
        if found == OTHER and {left, right} & {UNKNOWN, _PLACE, ASKS}:
            found = _PLACE if _PLACE in (left, right) else UNKNOWN
        return not found if turns and isinstance(found, bool) else found

    # ── Calls ────────────────────────────────────────────────

    def call(self, node: ast.Call, env: Dict[str, Value], file: str, depth: int) -> Value:
        name = _last(name_of(node.func)) if isinstance(node.func, (ast.Name, ast.Attribute)) else ""
        whole = self.value(node.func.value, env, file, depth) if isinstance(node.func, ast.Attribute) else OTHER
        key = node.args[0].value if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str) else None
        if whole == _SENT and name in ("get", "getlist"):
            return self.sent(key)
        if whole == _SESSION and name in ("get", "pop", "setdefault"):
            return self.kept(key) if key is not None or not node.args else self.kept(_last(name_of(node.args[0]))) if _last(name_of(node.args[0])).isupper() else OTHER
        if whole == _STATE and name in ("get", "pop"):
            return self.part(whole, key or "", env, f"g.{key}")
        if isinstance(node.func, ast.Name) and env.get(name) == _HANDLER or name == "call_next":
            self.reached = True
            return PASSED
        given = [self.in_query(part, env, file, depth) if name in ("where", "filter", "and_", "or_", "having", "join", "on") else self.value(part, env, file, depth)
                 for part in [*node.args, *(k.value for k in node.keywords)]]
        if name == "abort":
            raise Fails("raised", knows_401(node))
        if whole == NOBODY:
            if re.match(r"(?:is|has|can)(?:_|$)", name):
                return False
            if name == "get_id" or self.app.guests:
                return NOTHING
            raise Fails("nothing")
        if whole in (NOTHING, EMPTY, MADE_UP) and name in ("startswith", "endswith"):
            return whole == MADE_UP
        if whole in (NOTHING, EMPTY, MADE_UP) and name in _OF_A_TEXT:
            return whole
        if whole == NOTHING:
            raise Fails("nothing")
        known = self.of_python(name, node, given, env) if isinstance(node.func, ast.Name) else None
        if known is not None:
            return known
        func = self.app.function(name, file) if name and whole not in (ASKS, MADE_UP) else None
        if func is not None and depth < 6 and not _says_nothing(func):
            return self.follow(func, node, given, depth)
        his = [value for value in [*given, whole] if value in _HIS]
        if name in _COMPARES and his:
            return False
        if _FAILS_FOR_STRANGERS.match(name) and his and not (isinstance(node.func, ast.Name) and name in self.app.classes):
            if MADE_UP in his and NOTHING not in his and "'verify_signature'" in ast.dump(node) and "value=False" in ast.dump(node):
                self.unverified = True
                return OTHER
            raise Fails("token")
        if his and name in _MUST_FIND:
            raise Fails("raised")
        if his and (name in _FINDS or re.match(r"(?:get|find|load|fetch|lookup|read|query|select)_", name) and whole != NOBODY):
            return NOTHING
        if his and name in _PART_OF_A_QUERY:
            return ASKS
        if _ASKS.match(name) and _ABOUT_WHO.search(name) and not _OF_SOMEBODY_ELSE.search(name) and not _is_told(node, "optional", True):
            raise Fails("raised")                             # require_login() of a library
        return UNKNOWN if (his or UNKNOWN in given) and name not in _HARMLESS and not name[:1].isupper() else OTHER

    def in_query(self, node: ast.AST, env: Dict[str, Value], file: str, depth: int) -> Value:
        """A condition that the database is asked: User.token == token."""
        if not isinstance(node, (ast.Compare, ast.BinOp, ast.BoolOp, ast.UnaryOp)):
            return self.value(node, env, file, depth)
        parts = [self.in_query(part, env, file, depth) for part in ast.iter_child_nodes(node) if isinstance(part, ast.expr)]
        return ASKS if set(parts) & _HIS else UNKNOWN if UNKNOWN in parts else OTHER

    def of_python(self, name: str, node: ast.Call, given: List[Value], env: Dict[str, Value]) -> Optional[Value]:
        """What a function of Python itself gives: len(None) fails, and str(None) is a text."""
        first = given[0] if given else OTHER
        if name in ("len", "int", "iter", "next", "float", "dict", "list", "sorted", "UUID") and first == NOTHING:
            raise Fails("nothing")
        if name == "bool" and _truth(first) is not None:
            return bool(_truth(first))
        if name == "isinstance" and first in (NOTHING, EMPTY):
            return False
        if name in ("getattr", "hasattr") and len(node.args) > 1 and isinstance(node.args[1], ast.Constant):
            part = str(node.args[1].value)
            try:
                found = self.part(first, part, env, f"{name_of(node.args[0])}.{part}")
            except Fails:
                found = NOTHING
            return found if name == "getattr" else False if found == NOTHING else OTHER
        if name == "str" and first == NOTHING:
            return MADE_UP
        return None

    def follow(self, func: ast.AST, node: ast.Call, given: List[Value], depth: int) -> Value:
        """What a function of the application gives back to somebody who calls it with this."""
        names = [a.arg for a, _ in _arguments(func)]
        if names[:1] in (["self"], ["cls"]):
            names = names[1:]
        told = {**dict(zip(names, given[:len(node.args)])), **{k.arg: value for k, value in zip(node.keywords, given[len(node.args):]) if k.arg}}
        env = {a.arg: told.get(a.arg, self.default(a, written)) for a, written in _arguments(func)}
        ends = self.run(func.body, env, self.app.file_of.get(id(func), ""), depth + 1)
        if ends.refused and not ends.on and not ends.left and not ends.turned:
            raise Fails(ends.kind)
        if ends.refused or ends.unsure:
            return UNKNOWN
        values = ends.left + ends.turned + ([EMPTY] if ends.on else [])
        found = values[0] if values else OTHER
        for value in values[1:]:
            found = _either(found, value)
        return NOTHING if found == EMPTY and set(given) & _HIS else found

    def default(self, arg: ast.arg, written: Optional[ast.AST]) -> Value:
        return _REQUEST if arg.arg in ("request", "req") or arg.annotation is not None and _last(name_of(arg.annotation)) in ("Request", "HTTPConnection", "WebSocket") else OTHER

    # ── Statements ───────────────────────────────────────────

    def run(self, steps: Iterable[ast.stmt], env: Dict[str, Value], file: str, depth: int, because: str = "everybody") -> Ends:
        """`because` says why the way leads here: for everybody, because of who he is, or for another reason."""
        ends = Ends()
        for step in steps:
            try:
                one = self.step(step, env, file, depth, because)
            except Fails as failed:
                sure = failed.kind != "raised" or because in ("everybody", "who he is") or because == "perhaps who he is" and failed.says_no
                one = Ends(on=False, refused=sure, unsure=not sure and (failed.says_no or because == "perhaps who he is"), kind=failed.kind)
            one.unsure, self.doubt = one.unsure or self.doubt and one.on, False
            ends.take(one)
            if not one.on:
                ends.on = False
                break
        return ends

    def step(self, node: ast.stmt, env: Dict[str, Value], file: str, depth: int, because: str) -> Ends:
        if isinstance(node, ast.Return):
            value = self.value(node.value, env, file, depth)
            return Ends(on=False, his_rows=node.value is not None and self.asks_for_his(node.value, env, file),
                        **{"turned" if because == "who he is" else "left": [value]})          # type: ignore[arg-type]
        if isinstance(node, ast.Raise):
            raise Fails("raised", knows_401(node))
        if isinstance(node, ast.If):
            return self.if_(node, env, file, depth, because)
        if isinstance(node, ast.Try):
            return self.try_(node, env, file, depth, because)
        if isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                value = self.value(item.context_expr, env, file, depth)
                if isinstance(item.optional_vars, ast.Name):
                    env[item.optional_vars.id] = value if value in _HIS else OTHER
            return self.run(node.body, env, file, depth, because)
        if isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            inner = dict(env)
            looked = self.value(node.test if isinstance(node, ast.While) else node.iter, env, file, depth)
            if looked in (NOTHING, False):
                return self.run(node.orelse, env, file, depth, because)
            if not isinstance(node, ast.While):
                self.bind(node.target, looked if looked in (ASKS, UNKNOWN) else OTHER, inner)
            ends = self.run(node.body, inner, file, depth, "another reason")
            ends.on = True
            self.merge(env, [env, inner])
            return ends
        if isinstance(node, (ast.Assign, ast.AnnAssign)):
            if node.value is not None:
                value = self.value(node.value, env, file, depth)
                his_rows = self.asks_for_his(node.value, env, file)
                for target in node.targets if isinstance(node, ast.Assign) else [node.target]:
                    self.bind(target, value, env)
                return Ends(his_rows=his_rows)
            return Ends()
        if isinstance(node, ast.Assert):
            truth = _truth(self.value(node.test, env, file, depth))
            return Ends(on=False, refused=True) if truth is False else Ends()
        if isinstance(node, ast.Expr):
            if isinstance(node.value, (ast.Yield, ast.YieldFrom)):
                value = self.value(node.value.value, env, file, depth)
                return Ends(on=False, **{"turned" if because == "who he is" else "left": [value]})      # type: ignore[arg-type]
            value = self.value(node.value, env, file, depth)
            return Ends(unsure=value == UNKNOWN, his_rows=self.asks_for_his(node.value, env, file))
        if hasattr(ast, "Match") and isinstance(node, ast.Match):
            return self.match_(node, env, file, depth, because)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            env[node.name] = OTHER
        return Ends()

    def bind(self, target: ast.AST, value: Value, env: Dict[str, Value]) -> None:
        if isinstance(target, ast.Name):
            env[target.id] = value
        elif isinstance(target, ast.Attribute):
            env[name_of(target)] = value                      # g.user = None
        elif isinstance(target, (ast.Tuple, ast.List)):
            for part in target.elts:
                self.bind(part.value if isinstance(part, ast.Starred) else part, value, env)

    @staticmethod
    def merge(env: Dict[str, Value], ways: List[Dict[str, Value]]) -> None:
        """What the names stand for behind some ways of which nobody knows which one is taken."""
        for name in {name for way in ways for name in way}:
            found = [way.get(name, OTHER) for way in ways]
            env[name] = found[0]
            for value in found[1:]:
                env[name] = _either(env[name], value)

    @staticmethod
    def one_of(ways: List[Ends]) -> Ends:
        ends = Ends(on=any(way.on for way in ways))
        for way in ways:
            ends.take(way)
        return ends

    def if_(self, node: ast.If, env: Dict[str, Value], file: str, depth: int, because: str) -> Ends:
        value = self.value(node.test, env, file, depth)
        truth = _truth(value)
        if truth is not None:
            taken = node.body if truth else node.orelse
            ends = self.run(taken, env, file, depth, "who he is")
            if ends.turned and any(isinstance(call, ast.Call) and _last(name_of(call.func)) in _CHANGES for part in taken for call in ast.walk(part)):
                ends.left, ends.turned = ends.left + ends.turned, []      # if not user: save_for_guest(order); return "ok"
            return ends
        envs = [dict(env), dict(env)]
        why = "who he is" if because == "who he is" else "perhaps who he is" if value in (UNKNOWN, MIXED) else "another reason"
        ways = [self.run(part, inner, file, depth, why) for part, inner in zip((node.body, node.orelse), envs)]
        if value == UNKNOWN and ways[0].refused and not ways[0].on and not (ways[0].left or ways[0].turned or ways[1].refused):
            return ways[0]                                    # if user.role != "staff": raise HTTPException(403)
        if value != UNKNOWN and not ways[0].on and ways[1].on and not ways[0].refused and _SETTING.search(ast.unparse(node.test)):
            ways, envs = ways[1:], envs[1:]                   # if settings.DEBUG: return DEMO_USER
        self.merge(env, [inner for way, inner in zip(ways, envs) if way.on] or envs)
        return self.one_of(ways)

    def match_(self, node: ast.AST, env: Dict[str, Value], file: str, depth: int, because: str) -> Ends:
        """match user: case None: raise HTTPException(401)"""
        value = self.value(node.subject, env, file, depth)
        why = "perhaps who he is" if value in (UNKNOWN, MIXED) else "another reason"
        ways: List[Ends] = []
        for case in node.cases:
            kind = type(case.pattern).__name__
            takes_all = kind == "MatchAs" and case.pattern.pattern is None
            fits = True if takes_all else None if _truth(value) is None else value in (NOTHING, EMPTY) if kind == "MatchSingleton" and case.pattern.value is None \
                else False if value in (NOTHING, EMPTY) and kind != "MatchOr" else None
            if fits is False:
                continue
            if fits and case.guard is None and not ways:
                return self.run(case.body, env, file, depth, "who he is" if value in _HIS else because)
            ways.append(self.run(case.body, dict(env), file, depth, why))
            if fits and case.guard is None:
                return self.one_of(ways)
        return self.one_of(ways + [Ends()])

    # Which failures an `except` takes. A token that is not valid fails in many ways, and a name of its own says little about that.
    _TAKES = {"key": re.compile(r"KeyError|LookupError"), "nothing": re.compile(r"AttributeError|TypeError"),
              "token": re.compile(r"^(?!.*(?:KeyError|IndexError|AttributeError|TypeError|ImportError|OSError|TimeoutError|ConnectionError|HTTPException|IntegrityError|SQLAlchemyError)$)"),
              "raised": re.compile(r"HTTPException")}

    def try_(self, node: ast.Try, env: Dict[str, Value], file: str, depth: int, because: str) -> Ends:
        before = dict(env)
        ends = self.run(node.body, env, file, depth, because)
        fails = ends.refused and not ends.on and not ends.left and not ends.turned
        if fails or ends.unsure:
            for handler in node.handlers:
                types = handler.type.elts if isinstance(handler.type, ast.Tuple) else [handler.type]
                names = [_last(name_of(kind)) if kind is not None else "Exception" for kind in types]
                kind = ends.kind if fails else "token"
                if any(name in ("Exception", "BaseException") or self._TAKES[kind].search(name) for name in names):
                    inner = before if fails else dict(before)
                    caught = self.run(handler.body, inner, file, depth, "who he is" if fails else "perhaps who he is")
                    caught.left, caught.turned = caught.left + caught.turned, []      # except: return None
                    if fails:
                        env.clear()
                        env.update(inner)
                        ends = _copy(caught, caught=caught.on or bool(caught.left))
                    else:
                        self.merge(env, [dict(env), inner] if ends.on and caught.on else [inner] if caught.on else [env])
                        caught.unsure = False
                        ends = self.one_of([_copy(ends, unsure=not (caught.on or caught.left)), caught])
                    break
        if ends.on:
            behind = self.run(node.orelse, env, file, depth, because)
            ends.take(behind)
            ends.on = behind.on
        last = self.run(node.finalbody, env, file, depth, because)
        ends.take(last)
        ends.on = ends.on and last.on
        return ends

    def asks_for_his(self, node: ast.AST, env: Dict[str, Value], file: str) -> bool:
        """filter_by(user_id=user), execute("... WHERE user_id = ?", (user,)): a stranger gets no row, and changes none."""
        for call in ast.walk(node):
            if isinstance(call, ast.Call):
                name = _last(name_of(call.func))
                in_text = any(isinstance(text, ast.Constant) and isinstance(text.value, str) and re.search(r"\bwhere\b", text.value, re.IGNORECASE) for text in ast.walk(call))
                if (name in ("filter_by", "filter", "where", "get_by", "find_by") or in_text) and any(
                        isinstance(inner, ast.Name) and env.get(inner.id) in (NOTHING, NOBODY) for part in [*call.args, *call.keywords] for inner in ast.walk(part)):
                    return True
        return False

    # ── A dependency, a decorator, a handler ─────────────────

    def parameter(self, arg: ast.arg, written: Optional[ast.AST]) -> Value:
        """What he sends for a parameter of a dependency or a handler: x_api_key: str = Header(None)."""
        call = next((c for node in (written, arg.annotation) if node is not None for c in ast.walk(node)
                     if isinstance(c, ast.Call) and _last(name_of(c.func)) in ("Header", "Cookie", "Query")), None)
        if call is None:
            return MADE_UP if re.fullmatch(r"(?:x_)?(?:api_?key|(?:access_|auth_)?token|secret)", arg.arg) and written is None else self.default(arg, written)
        alias = next((k.value.value for k in call.keywords if k.arg == "alias" and isinstance(k.value, ast.Constant)), arg.arg)
        if not _speaks_of_him(str(alias)) or _last(name_of(call.func)) == "Query" and not re.search(r"api_?key|token|secret|signature", str(alias), re.IGNORECASE):
            return OTHER
        value = written if call is not written else call.args[0] if call.args else next((k.value for k in call.keywords if k.arg == "default"), None)
        must = value is None or isinstance(value, ast.Constant) and value.value is Ellipsis
        self.met = True
        return MADE_UP if must or self.sends else NOTHING     # without a header that must be there he gets 422, and then he writes one

    def enter(self, func: ast.AST, file: str) -> Tuple[Dict[str, Value], List[Tuple[Asked, "Outcome"]]]:
        """What the parameters of a dependency or a handler are worth, and what each of its dependencies does with him."""
        env: Dict[str, Value] = {}
        asked: List[Tuple[Asked, Outcome]] = []
        for arg, written in _arguments(func):
            needs = [one for node in (written, arg.annotation) if node is not None for one in _asked_in(node, arg.arg)]
            alias = self.app.aliases.get(_last(name_of(arg.annotation))) if arg.annotation is not None else None
            needs = needs or ([Asked(arg.arg, alias)] if alias else [])
            env[arg.arg] = self.parameter(arg, written) if not needs else OTHER
            for one in needs:
                outcome = self.asked(one, file)
                asked.append((one, outcome))
                env[arg.arg] = UNKNOWN if outcome.does == PERHAPS else NOTHING if outcome.hands == EMPTY else outcome.hands
        return env, asked

    def asked(self, one: Asked, file: str) -> "Outcome":
        """What a dependency does with him."""
        last, key = _last(one.name), (one.name, file)
        if one.optional:
            return Outcome(PASSES, NOTHING, True)
        if key in self._asked:
            return self._asked[key]
        self._asked[key] = Outcome(PERHAPS)                   # one that depends on itself ends here
        kind, code = self.app.made.get(last, last), self.app.code_of(one.name, file)
        if code is not None and not _says_nothing(code):
            met, self.met = self.met, False
            found = self.dependency(code, self.app.file_of.get(id(code), file))
            self.met, found = met or self.met, found._replace(looked=self.met)
        elif kind in _SCHEMES:
            found = Outcome(PASSES, MADE_UP if self.sends else NOTHING, True) if self.sends or last in self.app.optional else Outcome(STOPS, OTHER, True)
        elif _OF_A_DATABASE.search(kind):
            found = Outcome(PASSES)                           # SessionLocal = sessionmaker(engine)
        elif last in self.app.optional:
            found = Outcome(PASSES, NOTHING, True)            # viewer = fastapi_users.current_user(optional=True)
        elif (named_a_check(last) or kind != last and _MAKES_A_CHECK.search(kind) and kind not in self.app.index) and last not in self.app.classes and kind not in self.app.classes:
            found = Outcome(STOPS, OTHER, True)               # of a library: its name is all there is
        else:
            in_reach = last in self.app.classes or last in self.app.made or NOT_AUTH.match(last) or _NO_CHECK.search(last)
            found = Outcome(PASSES) if in_reach else Outcome(PERHAPS)
        self._asked[key] = found
        return found

    def dependency(self, func: ast.AST, file: str) -> "Outcome":
        env, asked = self.enter(func, file)
        if any(outcome.does == STOPS for _, outcome in asked):
            return Outcome(STOPS)
        ends = self.run(func.body, env, file, 0)
        passes = ends.left + ends.turned + ([EMPTY] if ends.on else [])
        if not passes:
            return Outcome(STOPS if ends.refused or not ends.unsure else PERHAPS)
        if ends.refused or ends.unsure:
            return Outcome(PERHAPS, UNKNOWN)
        hands = passes[0]
        for value in passes[1:]:
            hands = _either(hands, value)
        ignored = ends.caught or EMPTY in ends.turned or bool({NOTHING, False} & set(ends.left + ends.turned))
        return Outcome(PERHAPS if hands != NOTHING and any(outcome.does == PERHAPS for _, outcome in asked) else PASSES, hands, False, ignored)

    def before(self, func: ast.AST, file: str) -> "Outcome":
        """What sees every request first. In Flask anything that it returns is the answer, and the handler is not asked any more."""
        self.reached = self.met = False
        ends = self.run(func.body, {a.arg: self.default(a, written) for a, written in _arguments(func)}, file, 0)
        answers = [value for value in ends.turned if value not in (EMPTY, NOTHING, PASSED, False)]
        passes = self.reached or ends.on or any(value in (EMPTY, NOTHING, PASSED, False) for value in ends.left + ends.turned)
        if not passes:
            return Outcome(STOPS, OTHER, self.met)
        return Outcome(PERHAPS if ends.refused or answers or ends.unsure else PASSES, OTHER, self.met)

    def around(self, name: str, file: str) -> Optional["Outcome"]:
        """What a decorator of the application does with him. None when its code is not there, or does not show a function that it wraps."""
        func = self.app.function(name, file)
        found = _wrapper(func) if func is not None else None
        if func is None or found is None:
            return None
        inner, handler, env = found
        self.reached = self.met = False
        ends = self.run(inner.body, {**env, **{a.arg: self.default(a, written) for a, written in _arguments(inner)}, handler: _HANDLER},
                        self.app.file_of.get(id(func), file), 0)
        if not self.reached:
            return Outcome(STOPS, OTHER, self.met)
        return Outcome(PERHAPS if ends.refused or ends.unsure or any(value != PASSED for value in ends.turned) else PASSES, OTHER, self.met)


STOPS, PASSES, PERHAPS = "stops", "passes", "perhaps"


class Outcome(NamedTuple):
    """What a check does with somebody who is not signed in."""
    does: str                   # STOPS, PASSES, or PERHAPS when the source does not show it
    hands: Value = OTHER        # what it hands to the code behind it
    looked: bool = False        # whether it asks who he is at all
    ignored: bool = False       # it found out that he is nobody, and goes on


def _copy(ends: Ends, **changes: object) -> Ends:
    return Ends(**{**ends.__dict__, **changes})               # type: ignore[arg-type]


def _says_nothing(func: ast.AST) -> bool:
    """def current_user(): ... says nothing."""
    return all(isinstance(part, ast.Pass) or isinstance(part, ast.Expr) and isinstance(part.value, ast.Constant) for part in func.body)


def _wrapper(func: ast.AST) -> Optional[Tuple[ast.AST, str, Dict[str, Value]]]:
    """The function that a decorator puts around a handler, and the name of the handler in it: def requires(role): def around(view): def inner(...)."""
    def look(node: ast.AST, outside: List[str]) -> Optional[Tuple[ast.AST, str, Dict[str, Value]]]:
        for part in ast.walk(node):
            if part is not node and isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                called = {n.func.id for n in ast.walk(part) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)} & set(outside)
                deeper = look(part, outside + [a.arg for a, _ in _arguments(part)]) if not isinstance(part, ast.Lambda) else None
                if deeper:
                    return deeper
                if called and not isinstance(part, ast.Lambda):
                    return part, sorted(called)[0], {name: OTHER for name in outside}
        return None
    return look(func, [a.arg for a, _ in _arguments(func)])


# ── A route ───────────────────────────────────────────────────────────────────


class Judgement(NamedTuple):
    evidence: List[str]         # what turns a stranger away: Depends(signed_in), @login_required
    idle: str = ""              # a check that lets him through
    why: str = ""               # what is wrong with it, when it is something else
    perhaps: str = ""           # what may be a check, although nobody can tell from the source


def _for(stranger: Stranger, func: ast.AST, file: str, decorators: List[ast.AST], depends: Iterable[str]) -> Tuple[List[str], List[Tuple[str, Outcome]], str]:
    """For one stranger: what turns him away, what else stands in front of the handler, and what may turn him away."""
    env, asked = stranger.enter(func, file)
    asked += [(one, stranger.asked(one, file)) for one in [Asked("", name) for name in depends] + [a for d in decorators for a in _asked_in(d)]]
    seen = [(f"Depends({one.name})", outcome) for one, outcome in asked]
    for node in decorators:
        name = name_of(node)
        if _last(name) in ROUTE_WORDS and isinstance(node, ast.Call):
            continue
        outcome = stranger.around(name, file)
        if outcome is None:
            known = named_a_check(name) and not (isinstance(node, ast.Call) and _is_told(node, "optional", True))
            outcome = Outcome(STOPS, OTHER, True) if known else Outcome(PASSES if _NO_CHECK.search(name) or named_a_check(name) else PERHAPS, NOTHING if named_a_check(name) else OTHER)
        seen.append((f"@{name}", outcome))
    stops = list(dict.fromkeys(label for label, outcome in seen if outcome.does == STOPS))
    if stops:
        return stops, seen, ""
    ends = stranger.run(func.body, env, file, 0)
    if ends.refused or ends.turned or ends.his_rows:
        return ["refuses in its own code"], seen, ""
    return [], seen, f"the code of `{func.name}`" if ends.unsure else ""


def _unread(stranger: Stranger, func: ast.AST, file: str, label: str, seen: List[Tuple[str, Outcome]]) -> str:
    """The dependency that hands a made-up token on to a handler which never looks at it: dependencies=[Depends(HTTPBearer())]."""
    if not any(name == label and outcome.does == PASSES and outcome.hands == MADE_UP for name, outcome in seen):
        return ""
    params = {one.param for one, _ in stranger.enter(func, file)[1] if f"Depends({one.name})" == label}
    read = {node.id for part in func.body for node in ast.walk(part) if isinstance(node, ast.Name)}
    takes_request = any(isinstance(node, ast.Name) and node.id in ("request", "req") for part in func.body for node in ast.walk(part))
    return label if not params & read and not takes_request else ""


ROUTE_WORDS = ("get", "post", "put", "patch", "delete", "head", "options", "trace", "route", "api_route", "websocket", "on_event", "exception_handler", "errorhandler")


def judge(app: Application, func: ast.AST, file: str, decorators: List[ast.AST], depends: Iterable[str] = ()) -> Judgement:
    """Who checks the caller of a handler. `decorators` are those that stand under the line which declares the route, and `depends` is
    what the routers on the way depend on."""
    depends = list(depends)
    try:
        nothing, sends = Stranger(app, False), Stranger(app, True)
        evidence, seen, perhaps = _for(nothing, func, file, decorators, depends)
        if evidence:
            # One who sends a token that is not valid: a check may hand on `None` for him, where it refuses somebody without one.
            others, seen_too, _ = _for(sends, func, file, decorators, depends)
            gone = next((label for label, outcome in seen_too if label in evidence and outcome.does == PASSES and outcome.ignored), "")
            unread = "" if gone or sends.unverified or len(evidence) > 1 else _unread(sends, func, file, evidence[0], seen_too)
            if others or not (gone or unread or sends.unverified):
                return Judgement(evidence)
            return Judgement([], _bare(gone or evidence[0]), "it reads a token without checking its signature, so that anybody can write one" if sends.unverified
                             else "it only wants to have a token, and nothing on this route looks whether it is a valid one" if unread else "")
    except (_TooLong, RecursionError):
        return Judgement([], perhaps=f"the code of `{func.name}`")
    idle = next((_bare(label) for label, outcome in seen if outcome.does == PASSES and outcome.hands not in (OTHER, MADE_UP) and (outcome.looked or named_a_check(_bare(label)))), "")
    perhaps = next((f"`{_bare(label)}`" for label, outcome in seen if outcome.does == PERHAPS and not _OF_SOMEBODY_ELSE.search(label)), "") or perhaps
    if not perhaps:
        called = {_last(name_of(call.func)) for call in ast.walk(func) if isinstance(call, ast.Call)}
        codes = [func] + [code for code in (app.function(name, file) for name in called) if code is not None]
        perhaps = f"the code of `{func.name}`" if any(knows_401(code) for code in codes) else ""
    return Judgement([], idle, "", perhaps)


def before_every_request(app: Application, func: ast.AST, file: str) -> Outcome:
    """What a function that sees every request first does with somebody who is not signed in."""
    found = []
    for sends in (False, True):
        try:
            found.append(Stranger(app, sends).before(func, file))
        except (_TooLong, RecursionError):
            found.append(Outcome(PERHAPS))
    return found[1] if found[0].does == STOPS and found[1].does == PERHAPS else found[0]


def _bare(label: str) -> str:
    return label[len("Depends("):-1] if label.startswith("Depends(") else label
