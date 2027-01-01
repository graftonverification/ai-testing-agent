"""
app_audit.py — read an application's source and check that its layers agree.

Stage 4 of docs/ROADMAP.md, first version. No AI involved. Given a repository it builds a
model from four kinds of source:

- backend routes      FastAPI and Flask (Python), Express, Koa, Hono and Next.js (JavaScript / TypeScript)
- frontend API calls  fetch(...), axios and what is made of them in JavaScript / TypeScript
- the OpenAPI spec    openapi / swagger files (YAML or JSON)
- the database        CREATE TABLE in .sql files, SQLAlchemy and SQLModel models in Python, schema.prisma

and reports where they disagree, in four groups:

- wrong now            one layer relies on something another layer does not provide
- likely to go wrong   nothing is broken yet, but nothing would stop a mistake
- unclear              the tool could not tell; a person should look
- not examined         what this audit did not look at, stated plainly

It reads source text. It does not run the application, follow what a handler does, or
know the requirements. A clean report means these layers agree with each other, not that
the product is right.

Public API:

    model  = build_model("path/to/repo")
    report = audit(model)
    print(render_markdown(report))
"""

from __future__ import annotations

import ast
import codecs
import dataclasses
import functools
import json
import mmap
import os
import posixpath
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

import data_access
import js_data_access
import js_frameworks
import shapes

JS_ENDINGS = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts", ".vue", ".svelte")
SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "env", "__pycache__", "dist", "build", ".next",
    "out", "coverage", ".pytest_cache", ".mypy_cache", "site-packages", "vendor", "target",
}
HTTP_METHODS = ("get", "post", "put", "patch", "delete")
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
_ALL_METHODS = [method.upper() for method in HTTP_METHODS]
MAX_FILE_BYTES = 1_000_000
TOO_LARGE = "larger than 1 MB"
NOTHING_TO_READ = "no file in it that this audit can read (Python, JavaScript, TypeScript, SQL or an API spec)"
# JSON and YAML files with a purpose of their own. None of them is an API spec.
NOT_A_SPEC = {"package.json", "package-lock.json", "npm-shrinkwrap.json", "composer.json", "composer.lock",
              "tsconfig.json", "pnpm-lock.yaml"}
# Names that suggest a route checks who is calling. Evidence, not proof.
AUTH_WORDS = re.compile(
    r"auth|login|logged|current_user|current_active|get_user|superuser|token|jwt|session|permission|role|admin|"
    r"require|verify|protect|guard|api_key|apikey|oauth|bearer|principal|identity",
    re.IGNORECASE,
)
# A session of the database is not the session of a caller: get_session, get_async_session, get_db_session.
NOT_AUTH = re.compile(r"^(get_|open_|create_|make_|yield_|request_|provide_)?(async_)?(db_|database_|sql_)?"
                      r"(db|session|database|settings|config|conn|connection)$", re.IGNORECASE)


@dataclass
class Route:
    method: str
    path: str
    file: str
    line: int
    handler: str = ""
    auth_evidence: List[str] = field(default_factory=list)
    # What the handler reads and writes. None when the handler's code was not followed.
    data: Optional[data_access.HandlerData] = None
    # The request and response this route declares. None when the source does not state it.
    shape: Optional[shapes.Shape] = None
    router: str = ""  # the variable the route is declared on (app, router), to apply its prefix
    handler_source: str = field(default="", repr=False)  # JavaScript routes: the text of the route call
    # Its router is mounted nowhere that this audit can see, so `path` is only how the address ends.
    front_unknown: bool = False
    in_library: bool = False     # a library answers it: export const { GET, POST } = handlers
    not_mounted: bool = False    # nothing mounts its router, although the application mounts its others
    idle_check: str = ""         # a check in front of it that lets everybody through, and whose answer nobody looks at
    numbers: FrozenSet[str] = frozenset()    # the values in its address that are numbers: order_id of (order_id: int)

    @property
    def key(self) -> Tuple[str, str]:
        return self.method, normalize_path(self.path)

    @property
    def takes_the_rest(self) -> bool:
        """Whether it answers every address that begins like its own: app/api/auth/[...nextauth]/route.ts."""
        return self.path.endswith("...}")


@dataclass
class ApiCall:
    method: str  # "" when the source does not show it
    path: str  # "" when the URL could not be read from the source
    file: str
    line: int
    raw: str = ""
    shape: Optional[shapes.Shape] = None
    base: str = ""  # what stands in front of each address: of the client, see _base_of, or a constant of the file
    written: List[str] = field(default_factory=list)  # the texts in the source that make the address
    goes_on: bool = False  # `path` is only how it begins: /api/orders of /api/orders${query}

    @property
    def key(self) -> Tuple[str, str]:
        return self.method, normalize_path(self.path)

    @property
    def elsewhere(self) -> bool:
        """Whether it may go to another server than this application: one with a name, or one that a setting names."""
        return self.base.startswith("${") or not _HERE.match(self.raw)


@dataclass
class Column:
    name: str
    primary_key: bool = False
    nullable: bool = True
    unique: bool = False
    foreign_key: str = ""


@dataclass
class Table:
    name: str
    file: str
    line: int
    columns: List[Column] = field(default_factory=list)
    model_class: str = ""  # the SQLAlchemy class, when the table came from one
    keyed: bool = False    # rows are told apart by a unique index over several columns


@dataclass
class AppModel:
    root: str
    routes: List[Route] = field(default_factory=list)
    calls: List[ApiCall] = field(default_factory=list)
    spec_operations: List[Route] = field(default_factory=list)
    spec_files: List[str] = field(default_factory=list)
    tables: List[Table] = field(default_factory=list)
    names_read: List[str] = field(default_factory=list)          # every file that was read
    public_files: FrozenSet[str] = frozenset()                   # addresses of files that are handed out as they are
    files_skipped: Dict[str, str] = field(default_factory=dict)  # path → why it could not be read
    # Kind → the places (files) where the source does not show what is asked: "requests" (the frontend builds
    # the address when it runs), "statements" (the database is asked something kept elsewhere) and "routes"
    # (the address a route answers is not written where the route is declared).
    unreadable: Dict[str, List[str]] = field(default_factory=dict)
    # What is written in the source while this audit does not see what becomes of it: SQL statements, by
    # data_access.mark → (the text, the files), and addresses, by their last fixed part → [(the text, the file)].
    loose_statements: Dict[str, Tuple[str, List[str]]] = field(default_factory=dict, repr=False)
    loose_addresses: Dict[str, List[Tuple[str, str]]] = field(default_factory=dict, repr=False)
    other_servers: int = 0  # frontend requests that go to another server, so there is nothing to compare them with
    libraries: Dict[str, str] = field(default_factory=dict)    # address → what answers every request behind it, no route here
    gates: List[js_frameworks.Gate] = field(default_factory=list)  # files that see a request first and may turn it away
    server_actions: Dict[str, int] = field(default_factory=dict)   # file → functions of Next.js that a page calls directly

    @property
    def files_read(self) -> int:
        return len(self.names_read)

    def layers(self) -> Dict[str, int]:
        """How much was found of each layer. Checks that need a layer are skipped when it is empty."""
        return {"backend routes": len(self.routes), "frontend API calls": len([c for c in self.calls if c.path]),
                "API spec operations": len(self.spec_operations), "database tables": len(self.tables),
                "routes with readable data access": len([r for r in self.routes if r.data and r.data.accesses])}

    @staticmethod
    def matters(name: str, why: str) -> bool:
        """Whether a file that could not be read holds part of the application.

        A script or a database dump that is only too large does not count: most of those are
        built or exported, and nearly every application has one."""
        return why != TOO_LARGE or name.lower().endswith((".py", ".json", ".yaml", ".yml"))

    def unread(self) -> List[str]:
        """What of the application could not be read, each with the reason. All of it, if there was
        no file this audit can read: a wrong path, an empty checkout, or another language."""
        files = [f"`{name}`: {why}" for name, why in self.files_skipped.items() if self.matters(name, why)]
        return files if files or self.names_read else [f"`{Path(self.root).name}`: {NOTHING_TO_READ}"]


@dataclass
class Finding:
    group: str  # wrong_now | likely | unclear
    title: str
    detail: str
    where: str
    # What a test on a running system would have to show for this finding to be real. Empty
    # when no test can be written from the finding alone.
    #   exists            the route answers at all (not 404 or 405)
    #   refuses_anonymous a caller who is not signed in is refused
    #   owner_only        a signed-in user who does not own the row is refused
    check: str = ""
    method: str = ""
    path: str = ""
    requirement: str = ""
    # The question of a requirement or of the permissions table that this finding answers, one of
    # AuditReport.asked. Take the question away and the finding goes too, while the fault stays.
    asked_by: str = ""
    # What this was seen by: the route, request, statement or table it is about, by the names that
    # audit_diff.sights knows. They tell a finding that is gone from one that moved or is only hidden.
    relies_on: List[str] = field(default_factory=list)


@dataclass
class AuditReport:
    model: AppModel
    findings: List[Finding] = field(default_factory=list)
    not_examined: List[str] = field(default_factory=list)
    inputs: List[str] = field(default_factory=list)   # which of "requirements", "links", "permissions" were given
    asked: List[str] = field(default_factory=list)    # what they asked, whatever the answer was
    requirements: Optional[object] = None  # requirements_audit.RequirementsResult, when requirements were given
    policy: Optional[object] = None        # permissions.Policy, when a permissions table was given

    def of(self, group: str) -> List[Finding]:
        return [f for f in self.findings if f.group == group]

    @property
    def ok(self) -> bool:
        return not self.of("wrong_now")

    @property
    def exit_code(self) -> int:
        """0 ok, 1 something is wrong now, 3 nothing wrong was found but part of the source could not be read, or it
        has no backend route that this audit knows how to read."""
        return 1 if not self.ok else 3 if self.model.unread() or not self.model.routes else 0


# ── Paths ─────────────────────────────────────────────────────────────────────


@functools.lru_cache(maxsize=20_000)
def normalize_path(path: str) -> str:
    """One form for a path whatever the framework: parameters become {}."""
    path = path.split("?", 1)[0].split("#", 1)[0].strip()
    path = re.sub(r"\$\{[^}]*\}", "{}", path)          # JS template: ${id}
    path = re.sub(r"\{[^}/]*\}", "{}", path)           # OpenAPI / FastAPI: {id}
    path = re.sub(r"<[^>/]*>", "{}", path)             # Flask: <int:id>
    path = re.sub(r"(?<=/):[A-Za-z_][A-Za-z0-9_]*", "{}", path)  # Express: :id
    if not path.startswith("/"):
        path = "/" + path
    path = re.sub(r"/{2,}", "/", path)
    return path.rstrip("/") or "/"


# A part that one layer may write in front of every address, and another may not.
_PREFIX = re.compile(r"^/(api/v\d+|api|v\d+)(?=/)")


@functools.lru_cache(maxsize=20_000)
def _parts(address: str) -> Tuple[str, ...]:
    """An address as its parts, without what stands in front of it: `${API}/orders/${id}?page=1` → orders, {}."""
    address = re.sub(r"\$\{[^{}]*\}", "{}", address)
    address = re.sub(r"^(\{\}|[A-Za-z][\w+.-]*://[^/]*)", "", address)
    return tuple(part for part in normalize_path(address).split("/") if part)


def _last_fixed(parts: Sequence[str]) -> str:
    return next((part for part in reversed(parts) if part != "{}"), "")


@functools.lru_cache(maxsize=20_000)
def _bare(parts: Tuple[str, ...]) -> Tuple[str, ...]:
    """The parts of an address without /api or /api/v1 in front."""
    return _parts(_PREFIX.sub("", "/" + "/".join(parts)))


def _may_become(begun: str, path: str) -> bool:
    """Whether an address that begins like this can go on to that one: /api/order to /api/orders/{id}, and /api to any."""
    parts = _parts(begun)
    return any(len(start) <= len(whole) and all(a == b or "{}" in (a, b) for a, b in zip(start[:-1], whole)) and
               (not start or "{}" in (start[-1], whole[len(start) - 1]) or whole[len(start) - 1].startswith(start[-1]))
               for start in (parts, _parts(_PREFIX.sub("", "/" + "/".join(parts) + "/")))
               for whole in (_parts(path), _bare(_parts(path))))


def written_for(model: AppModel, method: str, path: str) -> Tuple[List[str], List[str]]:
    """Where something is written that this address could be made of, while nobody can see what it is used for: the
    files with the address itself, "/api/orders/" or "/orders/" for /api/orders/{id}, and those with its last words
    only, such as "orders". Those may be anything."""
    address, whole, words = _parts(path), [], []
    last = max((i for i, part in enumerate(address) if part != "{}"), default=-1)
    begins = {0, len(address) - len(_bare(address))} | {i + 1 for i, part in enumerate(address) if part == "{}"}
    for text, file in model.loose_addresses.get(_last_fixed(address), []):
        ends = last + 1 == len(address) or text.split("?", 1)[0].endswith("/")
        found = [(start in begins and (ends or start + len(parts) > last + 1)) for parts in {_parts(text), _bare(_parts(text))}
                 for start in range(max(0, last + 1 - len(parts)), last + 1) if address[start:start + len(parts)] == parts]
        if found:
            (whole if "/" in text and any(found) else words).append(file)
    return whole + [c.file for c in model.calls if c.goes_on and c.method in ("", method) and _may_become(c.path, path)], words


def _note_addresses(model: AppModel, file: str, texts: Iterable[str], seen: Iterable[str] = ()) -> None:
    """Write down which addresses stand in a file, without those that were seen in a request or a route."""
    used = Counter(_parts(text) for text in seen)
    for text in texts:
        if not 0 < len(text) <= 200 or re.search(r"\s", text):
            continue
        parts = _parts(text)
        if used[parts]:
            used[parts] -= 1
        elif _last_fixed(parts):
            model.loose_addresses.setdefault(_last_fixed(parts), []).append((text, file))


def named(lines: List[str], most: int = 10) -> List[str]:
    """The first of a list, and how many more there are."""
    return lines[:most] + ([f"and {len(lines) - most} more"] if len(lines) > most else [])


def read_source(path: Path) -> Optional[str]:
    """A file as text, or None when it holds no text this audit can read.

    UTF-8, with or without the mark some Windows programs put in front of it, or UTF-16, which is
    what `>` writes in Windows PowerShell. Python itself refuses UTF-16, so Python files are not
    read that way. Raises OSError when the file cannot be opened."""
    data = path.read_bytes()
    utf16 = data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE) and path.suffix.lower() != ".py"
    text = data.decode("utf-16" if utf16 else "utf-8-sig", errors="replace")
    if text.count("\0") * 10 > len(text):          # UTF-16 without its mark, or no text at all
        return None
    return text.replace("\r\n", "\n").replace("\r", "\n")


def read_given(path: str) -> str:
    """A file a person named, such as a list of requirements. Raises OSError or ValueError when it cannot be read.

    Unlike the source, it is not read with gaps: a word that is lost here is something asked for and not checked."""
    data = Path(path).read_bytes()
    utf16 = data[:2] in (codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)
    try:
        text = data.decode("utf-16" if utf16 else "utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{path} is not saved as UTF-8 text (see byte {exc.start + 1})") from exc
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _public_files(root: Path) -> FrozenSet[str]:
    """Addresses of files that are handed out as they are: public/config.json → /config.json, static/a.css → /static/a.css."""
    found: Set[str] = set()
    for folder, below, files in os.walk(root):
        below[:] = [name for name in below if name not in SKIP_DIRS]
        parts = Path(folder).relative_to(root).parts
        for at in [i for i, name in enumerate(parts) if name in ("public", "static")]:
            for name in files:
                found.update({"/".join(("", *parts[at + 1:], name)), "/".join(("", *parts[at:], name))})
    return frozenset(found)


def _files(root: Path, suffixes: Sequence[str], model: AppModel, counts: Callable[[Path], bool] = lambda rel: True,
           large_counts: Callable[[Path], bool] = lambda path: True) -> Iterator[Tuple[Path, str, str]]:
    """Path, name and text of each file of one kind.

    A file that belongs to the application (`counts`) and cannot be read is written down in the
    model. `large_counts` decides about a file that is too large, by looking into it."""
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root)
        # .#app.py is what Emacs leaves while app.py is open in it, ._app.py what macOS leaves on other disks.
        if any(part in SKIP_DIRS for part in rel.parts[:-1]) or rel.name.startswith((".#", "._")):
            continue
        name, why, text = rel.as_posix(), "", None
        try:
            if path.is_dir():
                if rel.name not in SKIP_DIRS and not os.access(path, os.R_OK | os.X_OK):
                    model.files_skipped[name] = "a folder that could not be opened"
                continue
            if path.suffix.lower() not in suffixes or not (path.is_file() or path.is_symlink()):
                continue
            if path.stat().st_size > MAX_FILE_BYTES:
                why = TOO_LARGE if counts(rel) and large_counts(path) else ""
            else:
                text = read_source(path)
                why = "not text this audit can read" if text is None else ""
        except OSError:
            why = "could not be read" if path.suffix.lower() in suffixes else ""
        if text is not None:
            yield path, name, text
        elif why and counts(rel):
            model.files_skipped[name] = why


def _left_out(rel: Path) -> bool:
    """Python that is not part of the running application: its tests and its migrations."""
    return (rel.name.startswith("test_") or rel.name.endswith("_test.py") or rel.name == "conftest.py"
            or any(part in ("tests", "test", "migrations", "alembic") for part in rel.parts))


def _js_test(rel: Path) -> bool:
    """JavaScript that is not part of the running application: its tests, and what they use."""
    return bool(re.search(r"\.(test|spec|cy|stories)\.[cm]?[jt]sx?$", rel.name)) or any(
        part in ("tests", "test", "__tests__", "__mocks__", "e2e", "cypress", "playwright") for part in rel.parts[:-1])


def _may_be_a_spec(rel: Path) -> bool:
    """By its name and place alone. A test may keep a broken spec on purpose."""
    return rel.name not in NOT_A_SPEC and not any(part in ("tests", "test", "__tests__") for part in rel.parts[:-1])


# ── Backend: Python ───────────────────────────────────────────────────────────


def parse_python(source: str) -> ast.AST:
    """Parse Python source, including syntax newer than the Python running this audit.

    Python 3.14 allows `except A, B:` without brackets. An older interpreter refuses the
    whole file for it, and a file that is not read means its access checks are not seen.
    """
    try:
        return ast.parse(source)
    except SyntaxError:
        patched = re.sub(r"^(\s*except\s+)([\w.]+(?:\s*,\s*[\w.]+)+)(\s*(?:as\s+\w+\s*)?:)",
                         r"\1(\2)\3", source, flags=re.MULTILINE)
        if patched == source:
            raise
        return ast.parse(patched)


def _const(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _name(node: ast.AST) -> str:
    """db.session.get for db.session.get(Order, 1): what is asked, without what it is given."""
    parts: List[str] = []
    while isinstance(node, (ast.Attribute, ast.Call)):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
        node = node.value if isinstance(node, ast.Attribute) else node.func
    return ".".join([node.id if isinstance(node, ast.Name) else "", *reversed(parts)])


def _depends_names(func: ast.AST) -> List[str]:
    """Names inside Depends(...) / Security(...) in a handler's parameters and decorators."""
    names = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call) and _name(node.func).split(".")[-1] in ("Depends", "Security"):
            for arg in node.args:
                names.append(_name(arg))
    return [n for n in names if n]


def annotated_aliases(trees) -> Dict[str, str]:
    """Type aliases that carry a dependency: CurrentUser = Annotated[User, Depends(get_current_user)]."""
    aliases: Dict[str, str] = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            target = value = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign):
                target, value = node.target, node.value
            if isinstance(target, ast.Name) and isinstance(value, ast.Subscript) and _name(value.value).split(".")[-1] == "Annotated":
                for name in _depends_names(value):
                    aliases[target.id] = name
    return aliases


def alias_types(trees) -> Dict[str, str]:
    """What an Annotated alias stands for: CurrentUser = Annotated[User, Depends(...)] → User."""
    types: Dict[str, str] = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            if (isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name)
                    and isinstance(node.value, ast.Subscript) and _name(node.value.value).split(".")[-1] == "Annotated"):
                inner = node.value.slice
                first = inner.elts[0] if isinstance(inner, ast.Tuple) and inner.elts else inner
                if _name(first):
                    types[node.targets[0].id] = _name(first).split(".")[-1]
    return types


def _auth_evidence(func: ast.AST, decorators: List[ast.AST], aliases: Optional[Dict[str, str]] = None) -> List[str]:
    evidence = []
    # A parameter typed with an alias such as CurrentUser depends on whatever the alias names.
    args = getattr(func, "args", None)
    for arg in (args.posonlyargs + args.args + args.kwonlyargs) if args and aliases else []:
        alias = _name(arg.annotation) if arg.annotation is not None else ""
        dep = aliases.get(alias.split(".")[-1])
        if dep:
            last = dep.split(".")[-1]
            if AUTH_WORDS.search(last) and not NOT_AUTH.match(last):
                evidence.append(f"Depends({dep})")
    for name in _depends_names(func):
        last = name.split(".")[-1]
        if AUTH_WORDS.search(last) and not NOT_AUTH.match(last):
            evidence.append(f"Depends({name})")
    for decorator in decorators:
        name = _name(decorator)
        last = name.split(".")[-1]
        if last.lower() in HTTP_METHODS or last in ("route", "api_route"):
            continue
        if AUTH_WORDS.search(last):
            evidence.append(f"@{name}")
    return evidence


_ANSWERS_ITSELF = {"abort", "HTTPException", "redirect", "RedirectResponse", "JSONResponse", "make_response"}
_FAILS_FOR_STRANGERS = re.compile(r"^(decode|verify|validate|authenticate|check|introspect)")


def _dependencies(func: ast.AST, aliases: Dict[str, str]) -> List[Tuple[str, str]]:
    """What a function depends on, as (the name of its parameter, what is asked): user: str = Depends(signed_in)."""
    args = func.args
    given = dict(zip([a.arg for a in args.posonlyargs + args.args][-len(args.defaults):] if args.defaults else [], args.defaults))
    given.update({a.arg: value for a, value in zip(args.kwonlyargs, args.kw_defaults) if value is not None})
    found = []
    for a in args.posonlyargs + args.args + args.kwonlyargs:
        written = [node for node in (given.get(a.arg), a.annotation) if node is not None]
        names = [name for node in written for name in _depends_names(node)]
        alias = aliases.get(_name(a.annotation).split(".")[-1]) if a.annotation is not None else None
        found += [(a.arg, name) for name in names + ([alias] if alias else [])]
    return found


def _may_refuse(func: ast.AST, index: data_access.FunctionIndex, aliases: Dict[str, str], depth: int = 3) -> bool:
    """Whether a function can turn a caller away: it raises or answers itself, or something that it asks does."""
    nodes = list(ast.walk(func))
    if not depth or any(isinstance(node, ast.Raise) or isinstance(node, ast.Call) and _name(node.func).split(".")[-1] in _ANSWERS_ITSELF
                        for node in nodes):
        return True
    asked = {name.split(".")[-1]: True for _, name in _dependencies(func, aliases)}      # what is not of this application may refuse
    tried = {id(inner) for node in nodes if isinstance(node, ast.Try) for part in node.body for inner in ast.walk(part)}
    for node in nodes:
        name = _name(node.func).split(".")[-1] if isinstance(node, ast.Call) else ""
        if name in index and AUTH_WORDS.search(name) or _FAILS_FOR_STRANGERS.match(name) and id(node) not in tried:
            asked.setdefault(name, True)
    return any(len(index.get(name, [])) != 1 or _may_refuse(index[name][0][1], index, aliases, depth - 1)
               for name in asked if not NOT_AUTH.match(name))


def _lets_strangers_pass(name: str, index: data_access.FunctionIndex, aliases: Dict[str, str]) -> bool:
    """Whether a check of the application hands back nothing for a stranger, as in `return ""`, instead of refusing."""
    there = index.get(name.split(".")[-1], [])
    return len(there) == 1 and not _may_refuse(there[0][1], index, aliases) and any(
        isinstance(node, ast.Return) and (node.value is None or isinstance(node.value, ast.Constant) and not node.value.value)
        for node in data_access._walk_own(there[0][1]))


def _looks_at(func: ast.AST, names: Set[str], index: data_access.FunctionIndex) -> bool:
    """Whether a handler does anything with an answer that stops a stranger: it tests it, reads a part of it, gives it
    another name, or hands it to a function of the application, which may test it."""
    def has(*nodes: Optional[ast.AST]) -> bool:
        return any(isinstance(inner, ast.Name) and inner.id in names for node in nodes if node is not None for inner in ast.walk(node))

    for node in ast.walk(func):
        if (isinstance(node, (ast.If, ast.IfExp, ast.While, ast.Assert)) and has(node.test) or isinstance(node, (ast.Compare, ast.BoolOp)) and has(node)
                or isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.value, ast.Name) and node.value.id in names
                or isinstance(node, ast.Assign) and isinstance(node.value, ast.Name) and has(node.value)
                or isinstance(node, ast.Call) and _name(node.func).split(".")[-1] in index and has(*node.args, *(k.value for k in node.keywords))):
            return True
    return False


def _without_idle_checks(route: Route, func: ast.AST, index: data_access.FunctionIndex, aliases: Dict[str, str]) -> None:
    """Take away the evidence of a check that lets strangers through, when the handler does not look at its answer."""
    answers = _dependencies(func, aliases)
    for evidence in list(route.auth_evidence):
        name = evidence[len("Depends("):-1] if evidence.startswith("Depends(") else ""
        if name and _lets_strangers_pass(name, index, aliases) and not _looks_at(func, {param for param, asked in answers if asked == name}, index):
            route.auth_evidence.remove(evidence)
            route.idle_check = name


def _route_decorators(tree: ast.AST) -> Iterator[Tuple[ast.AST, ast.Call, ast.AST]]:
    """Every decorator that declares a route: the function under it, the decorator, and what stands for the path."""
    for node in ast.walk(tree):
        for call in getattr(node, "decorator_list", []) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else []:
            if (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr in HTTP_METHODS + ("route", "api_route")):
                path = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("path", "rule")), None)
                if path is not None:
                    yield node, call, path


def python_routes(source: str, filename: str, aliases: Optional[Dict[str, str]] = None) -> List[Route]:
    try:
        tree = parse_python(source)
    except SyntaxError:
        return []
    routes = []
    for node, decorator, written in _route_decorators(tree):
        path = _const(written)
        if path is None:
            continue
        methods = [decorator.func.attr.upper()]
        if decorator.func.attr not in HTTP_METHODS:
            methods = ["GET"]
            for kw in decorator.keywords:
                if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                    methods = [m.upper() for m in (_const(e) for e in kw.value.elts) if m] or methods
        evidence = _auth_evidence(node, node.decorator_list, aliases)
        numbers = frozenset([a.arg for a in node.args.args + node.args.kwonlyargs if a.annotation is not None and _name(a.annotation) == "int"]
                            + re.findall(r"<int:(\w+)>", path) + re.findall(r"\{(\w+):int\}", path))
        for method in methods:
            routes.append(Route(method, path, filename, node.lineno, node.name, list(evidence),
                                router=_name(decorator.func.value), numbers=numbers))
    return routes


def _string_constants(trees) -> Dict[str, str]:
    """Names given one string value in the project: API_V1_STR: str = "/api/v1"."""
    found: Dict[str, Optional[str]] = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            target = value = None
            if isinstance(node, ast.Assign) and len(node.targets) == 1:
                target, value = node.targets[0], node.value
            elif isinstance(node, ast.AnnAssign):
                target, value = node.target, node.value
            text = _const(value) if value is not None else None
            if isinstance(target, ast.Name) and text is not None:
                found[target.id] = text if target.id not in found or found[target.id] == text else None
    return {k: v for k, v in found.items() if v is not None}


def _imports(trees) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """(file, a name in it) → the module it is taken from, as a path, and its name there."""
    found: Dict[Tuple[str, str], Tuple[str, str]] = {}
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = (node.module or "").replace(".", "/")
                if node.level:                         # from ..routers import orders
                    module = posixpath.normpath(posixpath.join(posixpath.dirname(file), "../" * (node.level - 1), module))
                found.update({(file, a.asname or a.name): (module, a.name) for a in node.names})
            elif isinstance(node, ast.Import):
                found.update({(file, a.asname): (a.name.rpartition(".")[0].replace(".", "/"), a.name.rpartition(".")[2])
                              for a in node.names if a.asname})
    return found


def _module(file: str) -> str:
    """A Python file by the name an import uses: app/orders.py and app/orders/__init__.py are app/orders."""
    return re.sub(r"(^|/)__init__$", "", re.sub(r"\.py$", "", file))


def apply_router_prefixes(routes: List[Route], trees) -> List[ast.AST]:
    """Give each route its full path: APIRouter(prefix=...) and include_router(..., prefix=...).

    Dependencies declared on a router or an include apply to every route under it, so they
    are added to the route's evidence of an access check. Returns where the prefixes stand that were used.
    """
    constants, imported = _string_constants(trees), _imports(trees)

    def text_of(node: Optional[ast.AST]) -> Optional[str]:
        """The text of a prefix, also of f"{API}/orders" and API + "/orders". None when the source does not show it."""
        if node is None or _const(node) is not None:
            return _const(node) or ""
        if isinstance(node, ast.JoinedStr):
            parts = [part.value if isinstance(part, ast.FormattedValue) else part for part in node.values]
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            parts = [node.left, node.right]
        else:
            return constants.get(_name(node).split(".")[-1])
        texts = [text_of(part) for part in parts]
        return None if None in texts else "".join(filter(None, texts))

    def evidence_of(call: ast.Call) -> List[str]:
        out = []
        for kw in call.keywords:
            if kw.arg == "dependencies":
                for name in _depends_names(kw.value):
                    last = name.split(".")[-1]
                    if AUTH_WORDS.search(last) and not NOT_AUTH.match(last):
                        out.append(f"Depends({name})")
        return out

    own: Dict[Tuple[str, str], Tuple[Optional[ast.AST], List[str]]] = {}     # (file, variable) → prefix, evidence
    blueprints: Set[Tuple[str, str]] = set()
    applications: Set[Tuple[str, str]] = set()
    includes: List[Tuple[str, str, ast.AST, Optional[ast.AST], List[str]]] = []  # file, parent, child node, prefix, evidence
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                kind = _name(node.value.func).split(".")[-1]
                if kind in ("APIRouter", "FastAPI", "Blueprint") and len(targets) == 1 and isinstance(targets[0], ast.Name):
                    keyword = "url_prefix" if kind == "Blueprint" else "prefix"
                    prefix = next((k.value for k in node.value.keywords if k.arg == keyword), None)
                    own[(file, targets[0].id)] = (prefix, evidence_of(node.value))
                    if kind == "Blueprint":
                        blueprints.add((file, targets[0].id))
                    if kind == "FastAPI":
                        applications.add((file, targets[0].id))
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("include_router", "register_blueprint") and node.args):
                keyword = "url_prefix" if node.func.attr == "register_blueprint" else "prefix"
                prefix = next((k.value for k in node.keywords if k.arg == keyword), None)
                includes.append((file, _name(node.func.value), node.args[0], prefix, evidence_of(node)))
    modules: Dict[str, List[str]] = {}
    for file, _ in trees:
        modules.setdefault(_module(file).rpartition("/")[2], []).append(file)

    def routers_in(module: str, name: str, depth: int = 0) -> List[Tuple[str, str]]:
        """The routers that go by a name in a module, also when it only hands them on from another one."""
        same = modules.get(module.rpartition("/")[2], [])
        files = [f for f in same if _module(f) == module] or [f for f in same if _module(f).endswith("/" + module)]
        return [(f, name) for f in files if (f, name) in own] or [
            key for f in files if depth < 4 and (f, name) in imported for key in routers_in(*imported[(f, name)], depth + 1)]

    def child_key(file: str, node: ast.AST) -> Optional[Tuple[str, str]]:
        matches: List[Tuple[str, str]] = []
        if isinstance(node, ast.Name):
            if (file, node.id) in own:
                return file, node.id
            matches = routers_in(*imported[(file, node.id)]) if (file, node.id) in imported else []
            matches = matches or [k for k in own if k[1] == node.id]
        elif isinstance(node, ast.Attribute):          # items.router → the router in items.py
            module = _name(node.value)
            if (file, module) in imported:
                matches = routers_in("/".join(filter(None, imported[(file, module)])), node.attr)
            matches = matches or [k for k in own if k[1] == node.attr and
                                  _module(k[0]).rpartition("/")[2] == module.split(".")[-1]]
        return matches[0] if len(matches) == 1 else None

    parents: Dict[Tuple[str, str], Tuple[Optional[Tuple[str, str]], Optional[ast.AST], List[str]]] = {}
    for file, parent, child, prefix, evidence in includes:
        key = child_key(file, child)
        parent_key = (file, parent) if (file, parent) in own else None
        if key is not None and key not in parents:
            parents[key] = (parent_key, prefix, evidence)
    every_one_named = all(child_key(file, child) for file, _, child, _, _ in includes)      # and not: for r in routers: app.include_router(r)
    used: List[ast.AST] = []

    def resolve(key, depth: int = 0) -> Tuple[Optional[str], List[str]]:
        prefix, evidence = own.get(key, (None, []))
        used.extend([prefix] if prefix is not None else [])
        if key in parents and depth < 8:
            parent_key, include_prefix, include_evidence = parents[key]
            used.extend([include_prefix] if include_prefix is not None else [])
            above, above_evidence = resolve(parent_key, depth + 1) if parent_key else ("", [])
            if key in blueprints and include_prefix is not None:       # Flask takes this one in place of the blueprint's own
                prefix = None
            texts = [above, text_of(include_prefix), text_of(prefix)]
            return None if None in texts else "".join(filter(None, texts)), above_evidence + include_evidence + evidence
        return text_of(prefix), list(evidence)

    for route in routes:
        if not route.router or not route.file.endswith(".py"):
            continue
        key = (route.file, route.router.split(".")[-1])
        prefix, evidence = resolve(key)
        route.front_unknown = prefix is None
        route.not_mounted = bool(parents) and every_one_named and key in own and key not in parents and key not in applications
        if prefix:
            route.path = (prefix.rstrip("/") + "/" + route.path.lstrip("/")) if route.path not in ("", "/") \
                else prefix.rstrip("/") + route.path
        for item in evidence:
            if item not in route.auth_evidence:
                route.auth_evidence.append(item)
    return used


# ── Backend and frontend: JavaScript / TypeScript ─────────────────────────────

_EXPRESS = re.compile(
    r"\b(\w+)\.(get|post|put|patch|delete)\(\s*(['\"`])(/[^'\"`]*)\3\s*,([^\n]*)", re.IGNORECASE
)
_METHODS = "get|post|put|patch|delete"
_TYPED = r"\s*(?:<[^;()'\"`]{0,200}>)?\s*"                # axios.get<Order[]>(...)
_QUOTED = r"(?P<quote>['\"`])(?P<url>(?:[^\\]|\\.)*?)(?P=quote)"
_FETCH = re.compile(r"\bfetch" + _TYPED + r"\(\s*" + _QUOTED, re.DOTALL)
_CLIENT_CALL = re.compile(r"\.(" + _METHODS + ")" + _TYPED + r"\(\s*\{", re.IGNORECASE)
_METHOD_URL = re.compile(
    r"\bmethod\s*:\s*['\"`](" + _METHODS + r")['\"`]\s*,\s*url\s*:\s*" + _QUOTED, re.IGNORECASE | re.DOTALL)
_URL_OPTION = re.compile(r"\burl\s*:\s*" + _QUOTED, re.DOTALL)
_SWR = re.compile(r"(?<![\w$.])useSWR(?:Immutable)?\s*(?:<[^()]{0,200}>)?\s*(?=\()")
# router.post(PATHS.purge, handler), in a file that uses Express
_EXPRESS_DYNAMIC = re.compile(r"\b(\w+)\.(?:get|post|put|patch|delete)\(\s*[A-Za-z_$][^,()\n]*,")
_METHOD_OPTION = re.compile(r"\bmethod\s*:\s*['\"`](\w+)['\"`]", re.IGNORECASE)
# What calls the backend besides fetch: axios, and what is made of it. const http = axios.create({...})
_MAKES_A_CLIENT = r"(?P<library>axios|ky)\s*\.\s*(?:create|extend)\s*\("
_NAMED_CLIENT = re.compile(r"(?<![\w$])([A-Za-z_$][\w$]*)\s*(?::[^=;]{0,100})?=\s*" + _MAKES_A_CLIENT)
_TEXT = r"(?P<quote>['\"`])(?P<url>(?:(?!(?P=quote))[^\\\n])*)(?P=quote)"
_BASE = re.compile(r"\b(?:baseURL|prefixUrl)\s*:\s*" + _TEXT + r"\s*[,})]")
_BASE_LATER = re.compile(r"(?<![\w$.])([A-Za-z_$][\w$]*)\.defaults\.baseURL\s*=(?!=)\s*(?:" + _TEXT + r"\s*(?:[;,)}]|\n|\Z))?")
_NO_BASE_SHOWN = "${baseURL}"
_AXIOS_FOR_ALL = re.compile(r"(?<![\w$])\$axios\s*=\s*axios\b(?!\s*[.(])")       # Vue.prototype.$axios = axios
# const API_URL = '/api/orders'
_CONSTANT = re.compile(r"(?<![\w$.])const\s+(?P<name>[A-Za-z_$][\w$]*)\s*(?::\s*string\s*)?=\s*" + _TEXT + r"\s*(?:as\s+const\s*)?(?=[;,\n]|\Z)")
# An address that names no server, or this machine.
_HERE = re.compile(r"(?!\w+:)|https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?![\w.-])")
# A server with a name of its own, such as api.github.com. One word (http://backend:8000) or a number (http://192.168.1.20)
# may be this application, on another machine or in another container.
_NAMED_SERVER = re.compile(r"https?://(?![\d.]+(?![\w.-]))(?:[\w-]+\.)+(?!(?:local|internal|localhost|lan|test)(?![\w.-]))[\w-]+(?![\w.$-])")
_DEFAULT_EXPORT = re.compile(r"(?:\bexport\s+default|\bmodule\.exports\s*=)\s*(?:(?P<made>" + _MAKES_A_CLIENT + r")|(?P<name>[A-Za-z_$][\w$]*))")
_IMPORTED = re.compile(r"\bimport\s+(?P<names>[\w$\s{},*]{1,400}?)\s+from\s*['\"](?P<file>[^'\"\n]+)['\"]"
                       r"|\b(?:const|let|var)\s+(?P<taken>[\w$]+|\{[^}]{1,400}\})\s*=\s*require\(\s*['\"](?P<from>[^'\"\n]+)['\"]")
_EXPRESS_OBJECTS = {"app", "router", "api", "server", "routes"}


def _line(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _url_path(url: str) -> str:
    """The path part of a URL written in source, or "" if it cannot be told."""
    url = url.strip()
    url = re.sub(r"^\$\{[^}]*\}", "", url)                 # ${API_BASE}/orders -> /orders
    url = re.sub(r"^https?://[^/]+", "", url)              # http://host/orders -> /orders
    if not url.startswith("/"):
        return ""
    return url


def _in_one_name(url: str) -> str:
    """An address in which a value with a ? in it goes by its last name: ${order?.id} is ${id}. That ? begins no query."""
    def name(value) -> str:
        names = re.findall(r"[\w$]+", re.sub(r"\.\w+\(\)\s*$", "", value.group(1).split("??")[0]))
        chosen = not re.fullmatch(r"[\s\w$.!?()\[\]]*", value.group(1))         # ${a ? 'b' : 'c'} is one of two texts
        return value.group(0) if chosen or not names or "?" not in value.group(1) else "${" + names[-1] + "}"
    return re.sub(r"\$\{([^{}]*)\}", name, url)


def _is_guard(name: str) -> bool:
    """Whether the name of a middleware says that it checks who is calling. auth.optional lets a caller through without
    signing in, and loginLimiter only counts, so they are no access checks."""
    return bool(AUTH_WORDS.search(name)) and not re.search(r"optional|maybe|public|anonymous|limit|https", name, re.IGNORECASE)


def js_routes(source: str, filename: str, clients: Iterable[str] = (), routers: Iterable[str] = ()) -> List[Route]:
    """The Express routes in a file. `routers` are the names it gives to express.Router()."""
    routes, found = [], []
    for m in _EXPRESS.finditer(source):
        obj, method, _, path, _rest = m.groups()
        # The whole call, which a formatter may have spread over several lines.
        found.append((obj, method.upper(), path, m.start(), shapes._balanced(source, source.index("(", m.start())) or m.group(0)))
    # router.route('/:id').get(readOrder).delete(requireAdmin, removeOrder)
    found += [(obj, method, path, at, "('', " + call[1:]) for obj, method, path, at, call in js_frameworks.chained(source)]
    for obj, method, path, at, call in found:
        if obj not in routers and (obj in clients or obj.lower() not in _EXPRESS_OBJECTS and not obj.lower().endswith("router")):
            continue  # axios.get("/x", ...) and similar are calls, not routes
        # The middleware is whatever stands between the path and the handler function.
        before_handler = re.split(r"=>|\bfunction\b|\basync\b", call.split(",", 1)[1] if "," in call else "")[0]
        names = [name for name in re.findall(r"[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)*", before_handler)
                 if name not in ("req", "res", "next")]
        # A handler that is only named here, orders.create, is read as if it were called: its code stands elsewhere.
        named_here = "".join(f"; {name}()" for name in names if "=>" not in call and "function" not in call)
        routes.append(Route(method, path, filename, _line(source, at), "", [name for name in names if _is_guard(name)][:3],
                            router=obj, handler_source=call + named_here))
    return routes


def _place_js_routes(model: AppModel, routers: js_frameworks.Routers) -> None:
    """Put what stands in front of an Express route on its address, with the checks that a request passes on the way."""
    placed: List[Route] = []
    for route in model.routes:
        if not route.router or route.file.endswith(".py"):
            placed.append(route)
            continue
        router = (route.file, route.router)
        fronts = routers.fronts(router)
        route.front_unknown = not fronts
        route.not_mounted = not fronts and routers.forgotten(router)
        own = routers.guards(router, route.line, route.path) + route.auth_evidence
        for front in fronts or [js_frameworks.Front("")]:
            placed.append(dataclasses.replace(route, path=js_frameworks.join(front.path, route.path),
                                              auth_evidence=list(dict.fromkeys(own + list(front.guards)))[:3]))
    model.routes = placed


def next_routes(filename: str, modules: js_frameworks.Modules) -> List[Route]:
    """The routes of a Next.js file, whose address is its place. The method is "" for one that answers every method."""
    address = js_frameworks.next_address(filename) if filename in modules.sources else ""
    return [Route(handler.method, address, filename, handler.line, handler_source=handler.code, in_library=not handler.code)
            for handler in js_frameworks.next_handlers(filename, modules)] if address else []


def _for_every_method(model: AppModel) -> None:
    """A handler that answers every method counts for those that the frontend uses, and for GET when it uses none."""
    asked: Dict[str, Set[str]] = {}
    for call in model.calls:
        if call.path and call.method in _ALL_METHODS:
            asked.setdefault(normalize_path(call.path), set()).add(call.method)
    model.routes = [dataclasses.replace(route, method=method) for route in model.routes
                    for method in ([route.method] if route.method else sorted(asked.get(route.key[1], ())) or ["GET"])]


def _js_hidden_routes(source: str) -> int:
    """How many Express routes a file declares without writing the path there."""
    if not re.search(r"['\"`]express['\"`]", source):
        return 0
    return len([m for m in _EXPRESS_DYNAMIC.finditer(source)
                if m.group(1).lower() in _EXPRESS_OBJECTS or m.group(1).lower().endswith("router")])


def _base_of(options: str) -> str:
    """What a client puts in front of every address, by the brackets of axios.create({ baseURL: '/api' }): /api here,
    "" for nothing, and ${baseURL} when it does not stand there."""
    given = _BASE.search(options)
    if given:
        return given.group("url")
    nothing = re.match(r"\(\s*[){]", options) and not re.search(r"\bbaseURL\b|\bprefixUrl\b|\.\.\.", options)
    named = re.search(r"\b(?:baseURL|prefixUrl)\s*:\s*([\w$.]+)\s*[,}]", options)
    return "" if nothing else "${" + named.group(1) + "}" if named else _NO_BASE_SHOWN


class Client(NamedTuple):
    """What a request is sent with, besides fetch."""
    base: str = ""     # what it puts in front of each address, see _base_of
    ky: bool = False   # made with ky, which takes { json: order } where axios takes the order


def js_clients(sources: Union[js_frameworks.Modules, Iterable[Tuple[str, str]]]) -> Dict[str, Dict[str, Client]]:
    """What each file calls the backend by, besides fetch: axios, and what was made of it here or in the file it is
    imported from."""
    modules = sources if isinstance(sources, js_frameworks.Modules) else js_frameworks.Modules(sources)
    sources = list(modules.sources.items())
    later = [(file, m.group(1), m.group("url") if m.group("quote") else _NO_BASE_SHOWN)
             for file, source in sources for m in _BASE_LATER.finditer(source)]
    for_axios = {base for _, name, base in later if name == "axios"}     # one for development, and another for production
    everywhere = Client(_NO_BASE_SHOWN if len(for_axios) > 1 else "".join(for_axios))
    own: Dict[str, Dict[str, Client]] = {}
    exported: Dict[str, Client] = {}                 # file → its default export

    def made(library: str, options: str) -> Client:
        base = _base_of(options)
        return Client(base, True) if library == "ky" else Client(base) if base else everywhere

    for file, source in sources:
        own[file] = {m.group(1): made(m.group("library"), shapes._balanced(source, m.end() - 1))
                     for m in _NAMED_CLIENT.finditer(source)}
        own[file].update({name: Client(base) for f, name, base in later if f == file and name in own[file]}, axios=everywhere)
        if _AXIOS_FOR_ALL.search(source):
            own[file]["$axios"] = everywhere
        for m in _DEFAULT_EXPORT.finditer(source):
            if m.group("made"):
                exported[file] = made(m.group("library"), shapes._balanced(source, m.end("made") - 1))
            elif m.group("name") in own[file]:
                exported[file] = own[file][m.group("name")]
    # this.$axios of Vue and Nuxt is made in one place, often in the settings, and used in every file.
    for_all = {found["$axios"] for found in own.values() if "$axios" in found}
    for found in own.values():
        found.setdefault("$axios", next(iter(for_all)) if len(for_all) == 1 else Client(_NO_BASE_SHOWN))

    names = {file: dict(found) for file, found in own.items()}
    for file, source in sources:
        for m in _IMPORTED.finditer(source):
            address = m.group("file") or m.group("from")
            taken = m.group("names") or m.group("taken")
            whole = re.match(r"\s*([\w$]+)", taken)
            if whole and address == "axios":
                names[file][whole.group(1)] = everywhere
                continue
            for there in modules.meant(file, address):
                if whole and there in exported:
                    names[file][whole.group(1)] = exported[there]       # import http from './http'
                for given, _, here in re.findall(r"([\w$]+)\s*((?:\bas\b|:)\s*([\w$]+))?", re.sub(r"^[^{]*", "", taken)):
                    if given in own[there] and given != "axios":
                        names[file][here or given] = own[there][given]  # import { http as api } from './clients'
    return names


def js_calls(source: str, filename: str, clients: Optional[Dict[str, Client]] = None,
             ways: Optional[js_frameworks.Ways] = None) -> List[ApiCall]:
    """The requests in a file. `ways` are those that it sends through functions of the application: what such a function
    passes on is read where the function is called."""
    clients, calls = clients or {"axios": Client()}, []
    ways = ways or js_frameworks.Ways([], {}, [], [])

    def not_told(at: int, given: str) -> None:
        if not any(at in code for code in ways.within):
            calls.append(ApiCall("?", "", filename, _line(source, at), given))

    declared = Counter(re.findall(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)", source))
    constants = {m.group("name"): m.group("url") for m in _CONSTANT.finditer(source) if declared[m.group("name")] == 1}

    def spelled_out(url: str) -> str:
        """The address with the text of a constant in its place: `${API_URL}/${id}` is /api/orders/${id}."""
        for _ in range(3):
            url = re.sub(r"^\$\{\s*([\w$]+)\s*\}", lambda m: constants.get(m.group(1), m.group(0)), url)
        return _in_one_name(url)

    def add(method: str, address: Tuple[str, List[str]], at: int, shape: Optional[shapes.Shape] = None, base: str = "") -> None:
        url, written = spelled_out(address[0]), address[1]
        named = re.match(r"\$\{\s*[\w$]+\s*\}", address[0])
        front = re.sub(r"^\$\{[^}]*\}", "", spelled_out(named.group())) if named else ""      # the text of API_URL
        if re.match(r"\w+:", url):
            base = ""                                      # a whole address is asked as it stands
        elif base and url.startswith("${"):
            base = _NO_BASE_SHOWN                          # what stands behind the base cannot be told
        url = f"{base.rstrip('/')}/{url.lstrip('/')}" if base else url
        shape = shape or shapes.Shape(source="the frontend", hidden={"body", "query"})
        calls.append(ApiCall(method.upper(), _url_path(url), filename, _line(source, at), url, shape, base or front, written))

    for m in _FETCH.finditer(source):
        if any(m.start() in place for place in ways.passing_on):
            continue
        asked = shapes.arguments_of(source, m.start())
        address = shapes.address_of(asked[0] if asked else "")
        address = address if address[0] else (m.group("url"), [m.group("url")])
        add(shapes.method_of(asked[1] if len(asked) > 1 else "") if asked else "", address, m.start(),
            shapes.call_shape(source, m.start(), address[0]))
    for sent in ways.sent:
        address = shapes.address_of(sent.given)
        written = address[0] or js_frameworks.written_in(sent.given)
        if written:
            shape = shapes.call_shape(source, sent.options_at, written) if sent.options_at >= 0 else None
            add(sent.method, address if address[0] else (written, [written]), sent.at, shape, sent.front)
        elif sent.front.rstrip("/") != sent.front and _url_path(sent.front):      # getOrder(id), which asks /api/orders/${id}
            add(sent.method, (sent.front + "${" + (re.findall(r"[\w$]+", sent.given) or ["id"])[-1] + "}", [sent.front]), sent.at)
        else:
            not_told(sent.at, sent.given)
    for m in _SWR.finditer(source):                         # useSWR('/api/orders', fetcher)
        asked = next((text for text in re.split(r"\s[?:]\s", (shapes.arguments_of(source, m.end()) or [""])[0]) if text[:1] in "'\"`"), "")
        if js_frameworks.written_in(asked).startswith("/"):
            add("GET", (js_frameworks.written_in(asked), [js_frameworks.written_in(asked)]), m.start())
    client = r"(?<![\w$])(?P<client>" + "|".join(sorted(map(re.escape, clients))) + ")"
    direct = re.compile(client + r"\.\$?(?P<method>" + _METHODS + ")" + _TYPED + r"\(\s*" + _QUOTED, re.DOTALL)   # Nuxt has $get too
    for m in direct.finditer(source):
        asked, by = shapes.arguments_of(source, m.start()), clients[m.group("client")]
        address = shapes.address_of(asked[0] if asked else "")
        address = address if address[0] else (m.group("url"), [m.group("url")])
        add(m.group("method"), address, m.start(), shapes.call_shape(source, m.start(), address[0], m.group("method"), by.ky), by.base)
    # axios({ url: '/api/items', method: 'POST' })
    blocks = []
    for m in re.finditer(client + r"(?:\.request)?" + _TYPED + r"\(\s*\{", source):
        block, base = shapes._balanced(source, m.end() - 1), clients[m.group("client")].base
        blocks.append(range(m.end() - 1, m.end() + len(block)))
        given = shapes.option(block, "url") or ""
        url, written = shapes.address_of(given)
        if url and (base or _url_path(spelled_out(url))):
            add(shapes.method_of(block), (url, written), m.start(), base=base)
        elif not _NAMED_SERVER.match(base):
            not_told(m.start(), given or f"{m.group('client')}({{...}})")
    # Generated API clients: client.get({ url: '/api/items' }) and request({ method: 'GET', url: '/api/items' }).
    for m in _CLIENT_CALL.finditer(source):
        found = _URL_OPTION.search(shapes._balanced(source, m.end() - 1))
        if found and _url_path(spelled_out(found.group("url"))):
            add(m.group(1), (found.group("url"), [found.group("url")]), m.start())
    for m in _METHOD_URL.finditer(source):
        if _url_path(spelled_out(m.group("url"))) and not any(m.start() in block for block in blocks):
            add(m.group(1), (m.group("url"), [m.group("url")]), m.start())
    dynamic = r"(?:\bfetch|" + client + r"(?:\.\$?(?:" + _METHODS + "|request))?)" + _TYPED + r"\(\s*(?P<given>[A-Za-z_$\[(][^,)\n]*)"
    for m in re.finditer(dynamic, source):
        written = re.match(r"new\s+URL\(\s*" + _QUOTED, source[m.start("given"):m.start("given") + 400], re.DOTALL)
        if written and _url_path(written.group("url")) and not m.group("client"):     # fetch(new URL('/api/orders', base))
            asked = shapes.arguments_of(source, m.start())
            add(shapes.method_of(asked[1] if len(asked) > 1 else ""), (written.group("url"), [written.group("url")]), m.start(), base=_NO_BASE_SHOWN)
            continue
        if not (m.group("client") and _NAMED_SERVER.match(clients[m.group("client")].base)):
            not_told(m.start(), m.group("given").strip())
    return calls


# A value right behind a word, as in /api/orders${query}: it may be a query, and it may be more of the path.
_GOES_ON = re.compile(r"[^/](?=\$\{)|/(?=\$\{[^}]*$)")  # the second: a text inside the value, and it ends there


def _settle_requests(model: AppModel) -> None:
    """Which routes the requests mean that do not say it whole, now that the routes are known: one whose method is given
    by a name, one of which only the beginning or the end stands there, one that a server in between passes on, and one
    to a server with a name of its own or named by a setting."""
    keys, calls = {r.key for r in model.routes}, []
    routes = {(r.method, _parts(r.path)) for r in model.routes}
    ends = {(method, "/" + "/".join(parts[k:])) for method, parts in routes for k in range(len(parts))}

    def answered(call: ApiCall) -> bool:
        return any(_match((method, call.key[1]), keys) for method in ([call.method] if call.method else _ALL_METHODS))

    def may_be(call: ApiCall) -> bool:
        """Whether a route fits what the source shows of the address: /api/orders/open fits /api/order${...}, and
        /shop/orders fits ${SHOP}/orders."""
        there = ends if call.raw.startswith("${") else keys
        return call.key in there or call.goes_on and any(m == call.method and _may_become(call.path, path) for m, path in there)

    def passed_on(call: ApiCall) -> ApiCall:
        """The request without /backend, when it stands in front of every address and no route shows it: the development
        server or a proxy takes it away. As it stands when no route fits it then either."""
        front = _bare(_parts(call.base + "/{}"))[:-1]
        if not front or any(_bare(parts)[:len(front)] == front for _, parts in routes):
            return call
        behind = dataclasses.replace(call, path=call.path[len(_url_path(call.base).rstrip("/")):])
        if not behind.path.strip("/") and not call.goes_on:       # /api/orders by itself is not a request for the start page
            return call
        return behind if answered(behind) or may_be(behind) else call

    # A setting names the server of a client or a helper. It is this application when most of what it is asked has a route here.
    asked: Dict[str, Tuple[Set[Tuple[str, str]], Set[Tuple[str, str]]]] = {}
    for call in model.calls:
        if call.path and call.base.startswith("${"):
            asked.setdefault(call.base, (set(), set()))[0 if answered(call) else 1].add(call.key)
    here = {base for base, (known, others) in asked.items() if len(known) > max(1, len(others))}

    for call in model.calls:
        end = _GOES_ON.search(call.path.split("?", 1)[0])
        if end and not answered(call):
            # Nobody can tell which route it means, so what it sends is compared with none.
            shape = dataclasses.replace(call.shape, body=None, body_type="", hidden=call.shape.hidden | {"body", "query"}) if call.shape else None
            call = dataclasses.replace(call, path=call.path[:end.end()], goes_on=True, shape=shape)
        call = passed_on(call) if call.path else call
        begins = _bare(_parts(call.path + ("/{}" if call.goes_on else "")))[:1]
        if call.method == "GET" and re.split(r"[?#]", call.path)[0] in model.public_files:
            continue
        elsewhere = call.elsewhere and call.base not in here
        known = call.method and not elsewhere and begins != ("{}",) and not may_be(call)      # {}: no word of it is known
        if not call.path or known or answered(call):
            calls.append(call)
        elif _NAMED_SERVER.match(call.raw):
            model.other_servers += 1
        else:
            calls.append(dataclasses.replace(call, path=""))
    model.calls = calls


# ── OpenAPI ───────────────────────────────────────────────────────────────────


_SPEC_KEY = r"(?:openapi|swagger)[\"']?\s*:\s*[\"']?[23]\b"      # the key with a version: swagger: "2.0"


def _is_spec(text: str) -> bool:
    """True for a text that says it is an OpenAPI or Swagger document.

    In JSON the key may stand anywhere, and parsing tells whether it is the document's own. In
    YAML it stands at the start of a line: `swagger: enabled` inside a Kubernetes file is a label."""
    if text.lstrip().startswith("{"):
        return bool(re.search(_SPEC_KEY, text))
    return bool(re.search("^[\"']?" + _SPEC_KEY, text, re.MULTILINE))


def _is_large_spec(path: Path) -> bool:
    """For a file that is too large to read: most large JSON and YAML files are data, not a spec."""
    with path.open("rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as data:
        if data.find(b"openapi") < 0 and data.find(b"swagger") < 0:
            return False
        if not data[:200].lstrip(codecs.BOM_UTF8 + b" \t\r\n").startswith(b"{"):
            return bool(re.search(("^[\"']?" + _SPEC_KEY).encode(), data, re.MULTILINE))
        if not re.search(_SPEC_KEY.encode(), data):
            return False
        try:
            document = json.loads(data[:].decode("utf-8-sig", errors="replace"))
        except (ValueError, RecursionError):
            return True
    return isinstance(document, dict) and ("openapi" in document or "swagger" in document)


def _documents(text: str, name: str) -> List[object]:
    """What a JSON or YAML file holds. A YAML file may hold several documents. Raises when it is broken."""
    try:
        return [json.loads(text)]
    except ValueError:
        if name.lower().endswith(".json"):
            raise
    import yaml

    return list(yaml.safe_load_all(text))


def spec_operations(path: Path, root: Path, text: str) -> Tuple[List[Route], str]:
    """The operations in an API spec, and what could not be read of it.

    The second part is "" for a spec that was read whole and for a file that is no spec."""
    if not _is_spec(text):
        return [], ""
    try:
        documents = _documents(text, path.name)
    except Exception:  # noqa: BLE001 - a YAML reader can fail in many ways; each means it was not read
        return [], "an API spec that could not be parsed"
    operations: List[Route] = []
    unread = 0
    lost: Set[str] = set()

    @functools.lru_cache(maxsize=None)
    def another_file(target: Path) -> object:
        """A file outside the application is not opened."""
        if root not in target.parents:
            raise ValueError(target)
        return _documents(read_source(target) or "", target.name)[0]

    for spec in documents:
        if not isinstance(spec, dict) or not ("openapi" in spec or "swagger" in spec) or not spec.get("paths"):
            continue
        main = shapes.SpecFile(spec, path, another_file, lost)
        paths, paths_file = main.follow(spec["paths"])
        if paths is None:
            unread += not (isinstance(spec["paths"], dict) and "$ref" in spec["paths"])   # one that is lost is counted below
            continue
        base = ""
        servers = spec.get("servers")
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            base = re.sub(r"^https?://[^/]+", "", str(servers[0].get("url", ""))).rstrip("/")
        base = base or str(spec.get("basePath") or "").rstrip("/")
        for route_path, written in paths.items():
            if str(route_path).startswith("x-"):          # an extension, not a path
                continue
            item, item_file = paths_file.follow(written)
            if item is None:
                unread += not (isinstance(written, dict) and "$ref" in written)
                continue
            for method in HTTP_METHODS:
                if method not in item:
                    continue
                operation, there = item_file.follow(item[method])
                if operation is None:
                    unread += not (isinstance(item[method], dict) and "$ref" in item[method])
                    continue
                shape = None
                try:
                    shape = shapes.operation_shape(operation, item, there)
                except (TypeError, AttributeError, KeyError, ValueError, RecursionError):
                    unread += 1                           # still an operation; what it takes and gives is not known
                security = operation.get("security", spec.get("security"))
                operations.append(Route(method.upper(), base + str(route_path), path.relative_to(root).as_posix(), 0,
                                        str(operation.get("operationId", "")),
                                        ["security in the spec"] if security else [], shape=shape))
    unread += len(lost)
    return operations, f"an API spec of which {unread} part(s) could not be read" if unread else ""


# ── Database ──────────────────────────────────────────────────────────────────

_CREATE = re.compile(
    r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s*\((.*?)\)\s*(?:;|$)",
    re.IGNORECASE | re.DOTALL,
)


def _split_columns(body: str) -> List[str]:
    parts, depth, current = [], 0, ""
    for ch in body:
        depth += ch == "("
        depth -= ch == ")"
        if ch == "," and depth == 0:
            parts.append(current)
            current = ""
        else:
            current += ch
    return [p.strip() for p in [*parts, current] if p.strip()]


def _without_comments(sql: str) -> str:
    """Line breaks stay, so line numbers stay right."""
    return re.sub(r"--[^\n]*|/\*.*?\*/", lambda m: " " + "\n" * m.group(0).count("\n"), sql, flags=re.DOTALL)


def sql_tables(source: str, filename: str) -> List[Table]:
    source, tables = _without_comments(source), []
    for m in _CREATE.finditer(source):
        table = Table(m.group(1).split(".")[-1], filename, _line(source, m.start()))
        constraints = []
        for part in _split_columns(m.group(2)):
            upper = part.upper()
            if re.match(r"(PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE|CONSTRAINT|CHECK|KEY|INDEX)\b", upper):
                constraints.append(part)
                continue
            name = re.match(r"[`\"\[]?(\w+)[`\"\]]?", part)
            if not name:
                continue
            ref = re.search(r"REFERENCES\s+[`\"\[]?([\w.]+)", part, re.IGNORECASE)
            table.columns.append(Column(
                name=name.group(1),
                primary_key="PRIMARY KEY" in upper,
                nullable="NOT NULL" not in upper and "PRIMARY KEY" not in upper,
                unique=bool(re.search(r"\bUNIQUE\b", upper)),
                foreign_key=ref.group(1) if ref else "",
            ))
        by_name = {c.name.lower(): c for c in table.columns}
        for constraint in constraints:
            cols = [c.strip(" `\"[]").lower() for c in
                    (re.search(r"\(([^)]*)\)", constraint) or [None, ""])[1].split(",")]
            upper = constraint.upper()
            for col in cols:
                if col not in by_name:
                    continue
                if "PRIMARY KEY" in upper:
                    by_name[col].primary_key, by_name[col].nullable = True, False
                elif "FOREIGN KEY" in upper:
                    ref = re.search(r"REFERENCES\s+[`\"\[]?([\w.]+)", constraint, re.IGNORECASE)
                    by_name[col].foreign_key = ref.group(1) if ref else "?"
                elif "UNIQUE" in upper and len(cols) > 1:
                    table.keyed = True
                elif "UNIQUE" in upper and len(cols) == 1:
                    by_name[col].unique = True
        tables.append(table)
    return tables


_UNIQUE_INDEX = re.compile(
    r"CREATE\s+UNIQUE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?[^\s`\"\]]+[`\"\]]?\s+ON\s+(?:ONLY\s+)?"
    r"[`\"\[]?([\w.]+)[`\"\]]?\s*(?:USING\s+\w+\s*)?\(([^)]*)\)", re.IGNORECASE)
_ALTER = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s+ADD\s+(?:CONSTRAINT\s+[`\"\[]?[^\s`\"\]]+[`\"\]]?\s+)?"
    r"(PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE)\s*\(([^)]*)\)(?:\s*REFERENCES\s+[`\"\[]?([\w.]+))?", re.IGNORECASE)


# Where a migration file says how to undo itself: -- +goose Down, -- migrate:down, -- Down Migration. The word alone counts
# only when a statement follows: "-- Rollback: DROP TABLE orders;" is a note, and so is what stands in the lines below it.
_WAY_BACK = re.compile(
    r"^[ \t]*--(?:[ \t]*\+[ \t]*(?:goose|migrate)[ \t]+down\b|[ \t]*migrate:down\b|"
    r"[-=*# \t]*(?:down|rollback)(?:[ \t]+migration)?(?:[ \t]*:)?[-=*# \t]*$"
    r"(?=(?:\s*--(?![ \t]*(?:DROP|ALTER|CREATE|DELETE|INSERT|UPDATE|TRUNCATE)\b)[^\n]*\n)*\s*\w))", re.IGNORECASE | re.MULTILINE)
_ALTERED = re.compile(r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?[`\"\[]?([\w.]+)[`\"\]]?\s+([^;]*)", re.IGNORECASE)
_RENAMED = re.compile(r"RENAME\s+(?:COLUMN\s+)?(?!TO\b)[`\"\[]?(\w+)[`\"\]]?\s+TO\s+[`\"\[]?(\w+)", re.IGNORECASE)
_DROPPED = re.compile(r"DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?(?!CONSTRAINT\b|PRIMARY\b|FOREIGN\b|INDEX\b|KEY\b)[`\"\[]?(\w+)",
                      re.IGNORECASE)


def apply_column_changes(tables: List[Table], source: str) -> None:
    """ALTER TABLE orders ADD COLUMN note TEXT, DROP COLUMN old, RENAME COLUMN a TO b."""
    by_name = {t.name.lower(): t for t in tables}
    for m in _ALTERED.finditer(source):
        table = by_name.get(m.group(1).split(".")[-1].lower())
        for part in _split_columns(m.group(2)) if table else []:
            added = re.match(r"ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.+)", part, re.IGNORECASE | re.DOTALL)
            renamed, dropped = _RENAMED.match(part), _DROPPED.match(part)
            if added:
                # Read like a table with this one column. ADD CONSTRAINT gives none.
                body = re.sub(r"^\((.*)\)$", r"\1", added.group(1).strip(), flags=re.DOTALL)
                for new in [c for t in sql_tables(f"CREATE TABLE t ({body});", "") for c in t.columns]:
                    if new.name.lower() not in {c.name.lower() for c in table.columns}:
                        table.columns.append(new)
            for column in table.columns:
                if renamed and column.name.lower() == renamed.group(1).lower():
                    column.name = renamed.group(2)
            if dropped:
                table.columns = [c for c in table.columns if c.name.lower() != dropped.group(1).lower()]


def apply_sql_alterations(tables: List[Table], source: str) -> None:
    """Keys added after the table was created: CREATE UNIQUE INDEX and ALTER TABLE ... ADD."""
    by_name = {t.name.lower(): t for t in tables}

    def columns(table: Table, text: str) -> List[Column]:
        wanted = [c.strip(' `"[]').lower() for c in text.split(",")]
        return [c for c in table.columns if c.name.lower() in wanted]

    for m in _UNIQUE_INDEX.finditer(source):
        table = by_name.get(m.group(1).split(".")[-1].lower())
        found = columns(table, m.group(2)) if table else []
        if len(found) == 1:
            found[0].unique = True
        elif len(found) > 1:
            table.keyed = True
    for m in _ALTER.finditer(source):
        table = by_name.get(m.group(1).split(".")[-1].lower())
        found = columns(table, m.group(3)) if table else []
        kind = " ".join(m.group(2).upper().split())
        for column in found:
            if kind == "PRIMARY KEY":
                column.primary_key, column.nullable = True, False
            elif kind == "FOREIGN KEY":
                column.foreign_key = m.group(4) or "?"
            elif kind == "UNIQUE" and len(found) == 1:
                column.unique = True
        if kind == "UNIQUE" and len(found) > 1:
            table.keyed = True


def sqlalchemy_tables(source: str, filename: str) -> List[Table]:
    try:
        tree = parse_python(source)
    except SyntaxError:
        return []
    tables = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        name = None
        columns = []
        for stmt in node.body:
            target = None
            value = getattr(stmt, "value", None)
            if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1:
                target = _name(stmt.targets[0])
            elif isinstance(stmt, ast.AnnAssign):
                target = _name(stmt.target)
            if target == "__tablename__":
                name = _const(value)
            elif target and isinstance(value, ast.Call) and _name(value.func).split(".")[-1] in (
                "Column", "mapped_column"
            ):
                column = Column(name=target)
                for kw in value.keywords:
                    flag = kw.value.value if isinstance(kw.value, ast.Constant) else None
                    if kw.arg == "primary_key" and flag is True:
                        column.primary_key, column.nullable = True, False
                    elif kw.arg == "nullable" and flag is False:
                        column.nullable = False
                    elif kw.arg == "unique" and flag is True:
                        column.unique = True
                for arg in value.args:
                    if isinstance(arg, ast.Call) and _name(arg.func).split(".")[-1] == "ForeignKey":
                        column.foreign_key = _const(arg.args[0]) if arg.args else "?"
                columns.append(column)
        if name:
            tables.append(Table(name, filename, node.lineno, columns, node.name))
    return tables


def sqlmodel_tables(trees) -> List[Table]:
    """SQLModel tables: class User(UserBase, table=True), with columns inherited from its bases."""
    classes: Dict[str, Tuple[str, ast.ClassDef]] = {}
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.setdefault(node.name, (file, node))

    def columns_of(node: ast.ClassDef, depth: int = 0) -> List[Column]:
        columns: Dict[str, Column] = {}
        for base in node.bases:
            parent = classes.get(_name(base).split(".")[-1])
            if parent is not None and depth < 8:
                for column in columns_of(parent[1], depth + 1):
                    columns[column.name] = column
        for stmt in node.body:
            if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)):
                continue
            name, value = stmt.target.id, stmt.value
            if name.startswith("_") or name in ("model_config", "__tablename__"):
                continue
            call = _name(value.func).split(".")[-1] if isinstance(value, ast.Call) else ""
            if call == "Relationship":
                continue          # a link to another model, not a column
            annotation = ast.dump(stmt.annotation)
            column = Column(name=name, nullable="None" in annotation or "Optional" in annotation)
            if call == "Field":
                for kw in value.keywords:
                    flag = kw.value.value if isinstance(kw.value, ast.Constant) else None
                    if kw.arg == "primary_key" and flag is True:
                        column.primary_key, column.nullable = True, False
                    elif kw.arg == "nullable" and isinstance(flag, bool):
                        column.nullable = flag
                    elif kw.arg == "unique" and flag is True:
                        column.unique = True
                    elif kw.arg == "foreign_key" and isinstance(flag, str):
                        column.foreign_key = flag
            columns[name] = column
        return list(columns.values())

    tables = []
    for name, (file, node) in classes.items():
        if not any(k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            continue
        table_name = name.lower()
        for stmt in node.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and _name(
                    stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target) == "__tablename__":
                table_name = _const(stmt.value) or table_name
        tables.append(Table(table_name, file, node.lineno, columns_of(node), name))
    return tables


# ── Model ─────────────────────────────────────────────────────────────────────


def prisma_tables(sources: Iterable[Tuple[str, str]]) -> List[Table]:
    """The tables that schema.prisma describes. A column that has another name in the code counts under both."""
    sources = list(sources)
    names = {name for _, source in sources for name in js_frameworks.prisma_names(source)}
    tables: List[Table] = []
    for file, source in sources:
        for made in js_frameworks.prisma_models(source, names):
            if any(table.name.lower() == made.table.lower() for table in tables):
                continue                                          # the same schema, for another database
            tables.append(Table(made.table, file, made.line, [
                Column(name, f.primary_key, f.nullable, f.unique, f.refers_to)
                for f in made.fields for name in dict.fromkeys((f.name, f.column))], made.name, made.keyed))
    return tables


def _attach_handler_data(model: AppModel, trees: List[Tuple[str, ast.AST]], dependencies: Dict[str, str]) -> None:
    """Follow each Python handler into the code it calls and record its data access."""
    index = data_access.index_functions(trees)
    models, simple = shapes.pydantic_models(trees), shapes.simple_types(trees)
    aliases = shapes.type_aliases(trees)
    by_place = {}
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                by_place[(file, node.lineno, node.name)] = node
    for route in model.routes:
        node = by_place.get((route.file, route.line, route.handler))
        if node is not None:
            route.data = data_access.handler_data(node, route.file, index)
            route.shape = shapes.handler_shape(node, route.path, models, aliases, simple)
            _without_idle_checks(route, node, index, dependencies)


def build_model(root_path: str) -> AppModel:
    root = Path(root_path).resolve()
    model = AppModel(root=str(root), public_files=_public_files(root))
    written: Counter = Counter()       # (file, text) of every SQL statement in the source
    hidden_routes: List[str] = []      # the file of each route whose address is not written there
    trees: List[Tuple[str, ast.AST]] = []
    sources: List[Tuple[str, str]] = []
    for path, rel, source in _files(root, (".py",), model, lambda r: not _left_out(r)):
        if _left_out(path.relative_to(root)):
            continue
        try:
            tree = parse_python(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError):   # ValueError: a null byte, before 3.12
            model.files_skipped[rel] = "could not be parsed as Python"
            continue
        model.names_read.append(rel)
        trees.append((rel, tree))
        sources.append((rel, source))
    aliases = annotated_aliases(trees)
    for (rel, source), (_, tree) in zip(sources, trees):
        model.routes += python_routes(source, rel, aliases)
        model.tables += sqlalchemy_tables(source, rel)
        # Tables created from Python, as in db.execute("CREATE TABLE ...").
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "CREATE TABLE" in node.value.upper():
                for table in sql_tables(node.value, rel):
                    table.line += node.lineno - 1
                    model.tables.append(table)
    model.tables += sqlmodel_tables(trees)
    prefixes = apply_router_prefixes(model.routes, trees)
    for rel, tree in trees:
        paths = [path for _, _, path in _route_decorators(tree)]
        hidden_routes += [rel for path in paths if _const(path) is None]
        texts = list(data_access.texts(tree, without=prefixes + [path for path in paths if _const(path) is not None]))
        written.update((rel, text) for text in texts if data_access.is_sql(text))
        _note_addresses(model, rel, texts)
    _attach_handler_data(model, trees, aliases)
    types: Dict[str, Tuple[Dict[str, bool], bool]] = {}
    js_files = [(path, rel, shapes.script(source).code)
                for path, rel, source in _files(root, JS_ENDINGS, model, lambda r: not _js_test(r))]
    modules = js_frameworks.Modules((rel, source) for path, rel, source in js_files if not _js_test(path.relative_to(root)))
    js_index = js_data_access.index_functions(list(modules.sources.items()))
    clients, ways = js_clients(modules), js_frameworks.ways(modules)
    routers = js_frameworks.Routers(modules, _is_guard, js_index)
    for file, way in ways.items():                          # api.get('/orders') of an object of the application
        clients[file].update({name: Client(base, not takes_body) for name, (base, takes_body) in way.objects.items() if name not in clients[file]})
    for path, rel, source in js_files:
        if path.suffix.lower() in (".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte"):
            for name, value in shapes.ts_types(source).items():
                # Two different types of one name: the body cannot be told, so neither is used.
                types[name] = value if name not in types or types[name] == value else ({}, True)
        if _js_test(path.relative_to(root)):
            continue
        model.names_read.append(rel)
        model.routes += js_routes(source, rel, clients[rel], routers.made[rel]) + next_routes(rel, modules)
        model.calls += js_calls(source, rel, clients[rel], ways[rel])
        gate = js_frameworks.gate_of(rel, source, js_index)
        model.gates += [gate] if gate else []
        actions = js_frameworks.server_actions(source)
        if actions:
            model.server_actions[rel] = actions
        hidden_routes += [rel] * _js_hidden_routes(source)
        written.update((rel, text) for text in js_data_access.statements(source))
    _place_js_routes(model, routers)
    model.libraries = routers.libraries()
    _for_every_method(model)
    _settle_requests(model)
    seen: Dict[str, List[str]] = {}                  # file → the texts whose use is known: a route, or a request with its method
    for file, texts in [(r.file, [r.path]) for r in model.routes] + [(c.file, c.written) for c in model.calls if c.path and c.method]:
        seen.setdefault(file, []).extend(texts)
    for rel, source in modules.sources.items():
        _note_addresses(model, rel, js_data_access.addresses(source), seen.get(rel, []))
    shapes.resolve_body_types([c.shape for c in model.calls if c.shape], types)
    for route in model.routes:
        if route.handler_source:
            route.data = js_data_access.handler_data(route.handler_source, route.file, route.line, js_index)
            idle = js_frameworks.idle_checks(route.auth_evidence, route.handler_source, js_index)
            route.idle_check = next(iter(idle), "")
            route.auth_evidence = ([name for name in route.auth_evidence if name not in idle]
                                   or js_frameworks.checks_inside(route.handler_source, js_index, without=idle))
    prisma = [(rel, source) for _, rel, source in _files(root, (".prisma",), model)]
    model.names_read += [rel for rel, _ in prisma]
    model.tables += prisma_tables(prisma)
    asked_in_sql = {access.table.lower() for r in model.routes if r.data for access in r.data.accesses if access.sql}
    sql_sources = []
    for _, rel, source in _files(root, (".sql",), model):
        model.names_read.append(rel)
        if any(rel.startswith(posixpath.join(posixpath.dirname(schema), "migrations", "")) for schema, _ in prisma):
            # The steps that led to schema.prisma. Only a table that is missing there and that the code asks for counts.
            model.tables += [table for table in sql_tables(source, rel) if table.name.lower() in asked_in_sql
                             and not any(known.name.lower() == table.name.lower() for known in model.tables)]
            continue
        source = _without_comments(_WAY_BACK.split(source)[0])
        # A table dropped by this file is gone, unless the file creates it again further down
        # (the usual "DROP TABLE IF EXISTS x; CREATE TABLE x" at the top of a schema).
        created_here = sql_tables(source, rel)
        for m in re.finditer(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[`\"\[]?([\w.]+)", source, re.IGNORECASE):
            name, drop_line = m.group(1).split(".")[-1].lower(), _line(source, m.start())
            model.tables = [t for t in model.tables if t.name.lower() != name]
            created_here = [t for t in created_here if t.name.lower() != name or t.line > drop_line]
        written.update((rel, text) for text in source.split(";") if data_access.is_sql(text))
        sql_sources.append(source)
        model.tables += created_here
    for source in sql_sources:      # a later migration may add a column or a key to a table from an earlier one
        apply_column_changes(model.tables, source)
        apply_sql_alterations(model.tables, source)
    for path, rel, source in _files(root, (".yaml", ".yml", ".json"), model, _may_be_a_spec, _is_large_spec):
        operations, problem = spec_operations(path, root, source)
        if problem and _may_be_a_spec(path.relative_to(root)):
            model.files_skipped[rel] = problem
        if operations:
            model.names_read.append(rel)
            model.spec_files.append(rel)
            model.spec_operations += operations
    once: Dict[Tuple[str, str, int], Table] = {}                    # a model that two readers know is one table
    for table in model.tables:
        known = once.get((table.name, table.file, table.line))
        if known is None or len(table.columns) > len(known.columns):
            once[table.name, table.file, table.line] = table
    model.tables = list(once.values())
    classes = {t.model_class: t.name for t in model.tables if t.model_class}
    for alias, cls in alias_types(trees).items():      # a variable typed CurrentUser holds a User
        if cls in classes:
            classes.setdefault(alias, classes[cls])
    for route in model.routes:
        if route.data is None:
            continue
        by_lower = {**{t.model_class.lower(): t.name for t in model.tables if t.file.endswith(".prisma")},
                    **{t.name.lower(): t.name for t in model.tables}}
        for access in route.data.accesses:
            if not access.sql:
                # A SQLAlchemy or SQLModel class, or a Prisma model named like its table.
                access.table = classes.get(access.table) or by_lower.get(access.table.lower(), "")
        # A capitalised name passed to the ORM that is not a known model is not data access.
        route.data.accesses = [a for a in route.data.accesses if a.table]
    # Each place counts once, however many handlers run through it.
    unread = {place for r in model.routes if r.data for place in r.data.unreadable}
    model.unreadable = {"requests": [file for file, _, _ in sorted({(c.file, c.line, c.raw) for c in model.calls if not c.path})],
                        "statements": [file for file, _ in sorted(unread)], "routes": hidden_routes}
    followed = Counter((file, mark) for file, _, mark in {
        (a.file, a.line, a.statement) for r in model.routes if r.data for a in r.data.accesses if a.statement})
    for (file, text), count in written.items():
        mark = data_access.mark(text)
        seen_run = min(count, followed[file, mark])
        followed[file, mark] -= seen_run
        if count > seen_run:
            model.loose_statements.setdefault(mark, (text, []))[1].extend([file] * (count - seen_run))
    return model


# ── Audit ─────────────────────────────────────────────────────────────────────


def _show(path: str) -> str:
    """A path as a person would write it: /orders/${id} becomes /orders/{id}."""
    return re.sub(r"\$\{\s*([\w.]*)[^}]*\}", lambda m: "{" + (m.group(1).split(".")[-1] or "") + "}", path)


def _where(item) -> str:
    return f"{item.file}:{item.line}" if getattr(item, "line", 0) else item.file


def _match(key: Tuple[str, str], keys: Set[Tuple[str, str]]) -> bool:
    """Exact match, or the same route under a common prefix such as /api or /api/v1."""
    if key in keys:
        return True
    method, path = key
    stripped = _PREFIX.sub("", path)
    return any(m == method and (p == stripped or _PREFIX.sub("", p) in (path, stripped)) for m, p in keys)


def _ends_like(whole: Tuple[str, ...], end: Tuple[str, ...]) -> bool:
    return len(end) <= len(whole) and all(a == b or "{}" in (a, b) for a, b in zip(whole[len(whole) - len(end):], end))


def _values_in(key: Tuple[str, str], route: Route) -> List[str]:
    """What stands in an address where this route takes a value: 7 in /orders/7 for /orders/{id}. Nothing when it does not fit."""
    asked, own = _bare(_parts(key[1])), _bare(_parts(route.path))
    if route.method != key[0] or route.front_unknown or len(asked) != len(own) or not all(a == b or b == "{}" for a, b in zip(asked, own)):
        return []
    names = [re.sub(r"\W|^<\w+:|:\w+\}$", "", part) for part in route.path.split("/") if part][-len(own):]
    values = [(a, name) for a, b, name in zip(asked, own, names) if a != b]
    return [] if any(name in route.numbers and not value.isdigit() for value, name in values) else [value for value, _ in values]


def _filled_by(key: Tuple[str, str], routes: Iterable[Route]) -> Tuple[Optional[Route], List[str]]:
    """The route that answers an address with a value written in it, and those values."""
    return next(((route, values) for route in routes for values in [_values_in(key, route)] if values), (None, []))


def takes_it(key: Tuple[str, str], route: Route) -> bool:
    """Whether this route answers every address of its kind, and this is one: /api/auth/session goes to /api/auth/[...nextauth]."""
    fixed, asked = _parts(route.path)[:-1], _parts(key[1])
    return route.takes_the_rest and route.method == key[0] and len(asked) >= len(fixed) and \
        all(a == b or "{}" in (a, b) for a, b in zip(fixed, asked))


def may_take_it(key: Tuple[str, str], routes: Iterable[Route]) -> Optional[Route]:
    """A route that may answer this address: it ends the same way, and nobody can see what stands in front of it."""
    found = [r for r in routes if r.front_unknown and r.method == key[0] and _ends_like(_parts(key[1]), _parts(r.path))]
    return max(found, key=lambda r: len(_parts(r.path)), default=None)


# Routes that exist to be called before sign-in. No access check is expected on them.
PUBLIC_BY_NATURE = re.compile(
    r"log-?in|sign-?in|sign-?up|register|access[-_]token|refresh[-_]token|oauth|sso|log-?out|sign-?out|"
    r"/auth/\{\w+\.\.\.\}|(^|/)public(/|$)|"
    r"password[-_]?(recovery|reset)|(reset|forgot|recover)[-_]?password|verify[-_]?email|confirm[-_]?email|"
    r"webhook|callback", re.IGNORECASE)
# Addresses that another service sends the browser to, with a GET.
SIGN_IN_FLOW = re.compile(PUBLIC_BY_NATURE.pattern + r"|(^|/)auth(/|$)", re.IGNORECASE)
# Routes a frontend is not expected to call.
OPERATIONAL = re.compile(r"^/$|^/(health|healthz|ready|readyz|live|livez|metrics|ping|status|docs|openapi\.json)$")
# A column that says whose row this is.
OWNER_COLUMN = re.compile(
    r"^(user|owner|customer|account|tenant|org|organi[sz]ation|member|author|creator|created_?by)(_?id)?$",
    re.IGNORECASE,
)
# Evidence that the caller is meant to reach every row.
ADMIN_WORDS = re.compile(r"admin|staff|superuser|role|permission|scope", re.IGNORECASE)
# Tables a read may reasonably write to.
LOG_LIKE = re.compile(r"log|audit|event|metric|stat|view|visit|session|token|cache|history|oauth|credential", re.IGNORECASE)


_ADDRESSES_ONE_ROW = re.compile(r"\{\}(/(edit|update|delete|remove|destroy|patch))?$", re.IGNORECASE)


def rests_on(route: Route, access: Optional[data_access.DataAccess] = None) -> List[str]:
    """Finding.relies_on for a finding about a route, or about what its handler does with the database."""
    return [f"route {route.method} {route.path}"] + (reached_by(route, access) if access is not None else [])


def reached_by(route: Route, access: data_access.DataAccess) -> List[str]:
    name = f"{route.method} {route.path}"
    return [mark for mark in (access.statement,) if mark] + [f"handler {name}", f"rows {name} {access.table}"]


def ownership_gap(route: Route, all_tables: List[Table]):
    """(table, owner column, access) when a route reaches a row by id with no sign of an owner check.

    Narrow on purpose. On real applications a wider rule reported every public article and
    every "favourite this" button:
    - the route must address one row itself (/orders/{id}, /orders/{id}/edit), not an action
      on someone else's row (/articles/{slug}/favorite);
    - it must ask for sign-in: a row anyone may read without signing in is public by design;
    - a route that changes data is judged on the table it changes, not on rows it looks up.
    """
    if route.data is None or not _ADDRESSES_ONE_ROW.search(normalize_path(route.path)):
        return None
    if not route.auth_evidence or any(ADMIN_WORDS.search(e) for e in route.auth_evidence):
        return None
    written = {a.table.lower() for a in route.data.accesses if a.kind == "write"}
    tables = {t.name.lower(): t for t in all_tables}
    if data_access.GUARD in route.data.checked:
        return None
    # Compared or filtered on, not merely mentioned: selecting a column does not check it.
    mentioned = {n.lower() for n in route.data.checked}
    for access in route.data.accesses:
        table = tables.get(access.table.lower())
        if table is None or (access.kind == "write" and not access.filters):
            continue
        if route.method in MUTATING and access.table.lower() not in written:
            continue
        # profile.user_id alone is the key of the row that is asked for. (id, user_id) still says whose row it is.
        keys = [c.name for c in table.columns if c.primary_key]
        owners = [c.name for c in table.columns if OWNER_COLUMN.match(c.name) and keys != [c.name]]
        # post.author_id and post.author.id both look at the owner: the relation's name counts too.
        stems = {re.sub(r"_?id$", "", o, flags=re.IGNORECASE).lower() for o in owners} - {"", "user"}
        if owners and not any(o.lower() in mentioned for o in owners) and not (stems & mentioned):
            return table, owners[0], access
    return None


def ownership_title(route: Route, table: Table, access) -> str:
    verb = "reads" if access.kind == "read" else "changes"
    return f"{route.method} {route.path} {verb} `{table.name}` without checking who owns the row"


def _audit_data_access(model: AppModel, add) -> None:
    """Checks that need to know what a handler reads and writes."""
    followed = [r for r in model.routes if r.data is not None]
    tables = {t.name.lower(): t for t in model.tables}
    touched: Set[str] = set()
    reported: Dict[Tuple[str, str, int], Finding] = {}

    def once(group, title, detail, access) -> None:
        key = (title, access.file, access.line)
        if key not in reported:
            reported[key] = add(group, title, detail, f"{access.file}:{access.line}")
        known = reported[key].relies_on              # by every route that runs this statement
        known += [name_ for name_ in reached_by(route, access) if name_ not in known]

    for route in followed:
        name = f"{route.method} {route.path}"
        for access in route.data.accesses:
            table = tables.get(access.table.lower())
            touched.add(access.table.lower())
            if access.built_from_values and access.from_parameter:
                once("likely", f"SQL on `{access.table}` is built by inserting a function argument into the text",
                     f"Reached from {name}. Inserted: {', '.join(access.inserted)}. If the argument comes "
                     "from the request, a caller can change the query. Pass values as parameters.", access)
            elif access.built_from_values:
                once("unclear", f"SQL on `{access.table}` is assembled from pieces",
                     f"Reached from {name}. Inserted: {', '.join(access.inserted) or 'an expression'}. "
                     "This is safe only if every piece is fixed text; a person should confirm.", access)
            if not model.tables or not access.sql:
                continue
            if table is None:
                once("wrong_now", f"The code uses table `{access.table}`, which the database does not define",
                     f"Reached from {name}. The statement will fail when it runs, unless the table is "
                     "created somewhere this audit did not read.", access)
                continue
            known = {c.name.lower() for c in table.columns}
            if known and access.single_table:
                for column in access.columns + access.filters:
                    if column.lower() not in known:
                        once("wrong_now",
                             f"The code uses column `{access.table}.{column}`, which the table does not have",
                             f"Reached from {name}. The statement will fail when it runs.", access)

        # A read that also writes.
        # A handler that also serves POST usually writes only on the POST branch.
        shares_handler = any(o is not route and o.file == route.file and o.line == route.line for o in model.routes)
        # A sign-in through another service comes back with a GET.
        if route.method == "GET" and not shares_handler and not SIGN_IN_FLOW.search(route.path):
            for access in route.data.accesses:
                if access.kind == "write" and not LOG_LIKE.search(access.table):
                    add("likely", f"{name} changes `{access.table}`",
                        "A GET request is expected to read only. Browsers, crawlers and caches repeat GET "
                        "requests freely.", f"{access.file}:{access.line}", relies_on=rests_on(route, access))
                    break

        # A row fetched by its id, with no sign that the caller owns it.
        if route.method in MUTATING and not route.auth_evidence:
            continue  # already reported: no access check at all
        gap = ownership_gap(route, model.tables)
        if gap is not None and not re.search(r"(^|/)public(/|$)", route.path):
            table, owner, access = gap
            add("likely", ownership_title(route, table, access),
                f"`{table.name}` has an owner column (`{owner}`), and nothing this handler runs "
                "compares it or filters on it. A signed-in user may be able to reach another user's "
                "row by changing the id.", f"{access.file}:{access.line}",
                check="owner_only", method=route.method, path=route.path, relies_on=rests_on(route, access))

    if followed and touched and model.tables:
        for table in model.tables:
            # A table whose name starts with an underscore is a link table an ORM manages itself.
            if table.name.lower() not in touched and not table.name.startswith("_"):
                add("unclear", f"No route reads or writes table `{table.name}`",
                    "It may be used by code this audit did not follow, or it may be unused.", _where(table))


UNCALLED = "Nothing in the frontend calls"
MANY_UNCALLED = "backend routes are not called by any frontend request this audit could read"


def uncalled_routes(model: AppModel) -> List[Route]:
    """The backend routes that no frontend request asks for, as far as the audit could read them."""
    asked = {(m, c.key[1]) for c in model.calls if c.path for m in ([c.method] if c.method else _ALL_METHODS)}
    return [r for r in model.routes if not _match(r.key, asked) and not OPERATIONAL.match(normalize_path(r.path))
            and not r.takes_the_rest                         # called by the library it belongs to
            and not any(_values_in(key, r) for key in asked)
            and not (r.front_unknown and any(m == r.method and _ends_like(_parts(p), _parts(r.path)) for m, p in asked))]


def _find(key: Tuple[str, str], routes: List[Route]) -> Optional[Route]:
    return next((r for r in routes if _match(key, {r.key})), None)


def _audit_shapes(model: AppModel, add) -> None:
    """Request bodies, query parameters and responses, compared between the layers."""
    for op in model.spec_operations:
        route = _find(op.key, model.routes)
        if route is not None and route.shape is not None and op.shape is not None:
            name = f"{route.method} {route.path}"
            for f in shapes.compare_spec_to_backend(name, op.shape, route.shape, _where(route)):
                add(f.group, f.title, f.detail, f.where, relies_on=rests_on(route) + f.sides(name, "spec"))
    seen: Set[Tuple[str, str]] = set()
    for call in model.calls:
        if not call.path or call.shape is None:
            continue
        route = _find(call.key, model.routes)
        if route is None or route.shape is None:
            continue
        name = f"{route.method} {route.path}"
        for f in shapes.compare_frontend_to_backend(name, call.shape, route.shape, _where(call)):
            if (f.title, f.where) not in seen:
                seen.add((f.title, f.where))
                if call.elsewhere:
                    f.group = "likely" if f.group == "wrong_now" else f.group
                    f.detail += " The request names its own server, or a setting names it: check that it is this backend."
                add(f.group, f.title, f.detail, f.where, relies_on=[
                    f"call {call.method} {_show(call.path)}", *rests_on(route), *f.sides(name, "frontend")])


def _names_a_table(column: str, tables: List[Table]) -> bool:
    """True when an _id column is named after a table: address_id or shipping_address_id → addresses."""
    stem = column.lower()[:-3]
    for table in tables:
        name = table.name.lower()
        singular = {name, name[:-1] if name.endswith("s") else name, name[:-2] if name.endswith("es") else name}
        if any(stem == s or stem.endswith("_" + s) for s in singular):
            return True
    return False


def audit(model: AppModel, requirements: Optional[list] = None, links: Optional[dict] = None,
          link_notes: Optional[List[str]] = None, policy=None) -> AuditReport:
    """Compare the layers. With requirements (from traceability.extract_requirements), also
    check what each requirement says against the code it is linked to."""
    report = AuditReport(model=model)
    report.inputs = [name for name, given in (("requirements", requirements), ("links", links), ("permissions", policy))
                     if given is not None]

    def add(group, title, detail, where, check="", method="", path="", relies_on=()) -> Finding:
        report.findings.append(Finding(group, title, detail, where, check, method, path, relies_on=list(relies_on)))
        return report.findings[-1]

    route_keys = {r.key for r in model.routes}
    spec_keys = {o.key for o in model.spec_operations}

    # Frontend against backend.
    if model.routes and model.calls:
        seen = set()

        def not_mounted(call: ApiCall, route: Route) -> None:
            add("likely", f"The frontend calls {call.method} {_show(call.path)}, and the router that would answer it is mounted nowhere",
                f"`{route.method} {route.path}` in `{_where(route)}` fits. This source mounts other routers by their name, and not this "
                "one. If nothing else mounts it, this request fails.", _where(call), check="exists", method=call.method,
                path=_show(call.path), relies_on=[f"call {call.method} {_show(call.path)}"] + rests_on(route))

        for call in model.calls:
            if not call.path:
                if (call.file, call.raw) not in seen:
                    seen.add((call.file, call.raw))
                    add("unclear", "A frontend request that is put together at run time",
                        f"`{call.raw[:80]}`: the source does not show the whole address, the server or the method, so it was "
                        "not checked.", _where(call))
                continue
            if call.key in seen:
                continue
            seen.add(call.key)
            answering = [r for r in model.routes if r.key == call.key]
            if answering and all(r.not_mounted for r in answering):
                not_mounted(call, answering[0])
                continue
            if call.method and not _match(call.key, route_keys) and not any(takes_it(call.key, r) for r in model.routes) \
                    and not any((call.key[1] + "/").startswith(normalize_path(address).rstrip("/") + "/") for address in model.libraries):
                filled, values = _filled_by(call.key, model.routes)
                if filled:
                    words = [value for value in values if not re.fullmatch(r"\d+|[0-9a-fA-F-]{24,36}", value)]
                    if words:
                        add("unclear", f"{call.method} {_show(call.path)} is answered by the route for {filled.path}",
                            f"`{words[0]}` takes the place of a value there. Check that the route knows this word, or whether a "
                            f"route of its own is missing. The route: `{_where(filled)}`.", _where(call),
                            relies_on=[f"call {call.method} {_show(call.path)}"] + rests_on(filled))
                    continue
                perhaps = may_take_it(call.key, model.routes)
                if perhaps and perhaps.not_mounted:
                    not_mounted(call, perhaps)
                    continue
                if perhaps:
                    add("unclear", f"The source does not show which route answers {call.method} {_show(call.path)}",
                        f"The frontend calls it. `{perhaps.method} {perhaps.path}` in `{_where(perhaps)}` may answer it, but this "
                        "audit did not find where the router of that route is mounted.", _where(call),
                        relies_on=[f"call {call.method} {_show(call.path)}"])
                    continue
                other = sorted(m for m, p in route_keys if _match((m, call.key[1]), {(m, p)}))
                hint = f" The backend defines {', '.join(other)} for that path." if other else ""
                add("wrong_now", f"The frontend calls {call.method} {_show(call.path)}, which no backend route defines",
                    "A user action that makes this request will fail." + hint, _where(call),
                    check="exists", method=call.method, path=_show(call.path),
                    relies_on=[f"call {call.method} {_show(call.path)}"])

    # Spec against backend.
    if model.spec_operations and model.routes:
        for op in model.spec_operations:
            if not _match(op.key, route_keys) and not any(takes_it(op.key, r) for r in model.routes) \
                    and not may_take_it(op.key, model.routes):
                add("wrong_now", f"The API spec documents {op.method} {op.path}, which the backend does not implement",
                    "Anyone building against the spec will call something that is not there.", op.file,
                    check="exists", method=op.method, path=op.path, relies_on=[f"operation {op.method} {op.path}"])
        for route in model.routes:
            if not _match(route.key, spec_keys) and not route.takes_the_rest and not route.front_unknown:
                add("likely", f"{route.method} {route.path} is not in the API spec",
                    "An undocumented route is easy to change or break without anyone noticing.", _where(route),
                    relies_on=rests_on(route))

    # Routes that change data with no sign of an access check.
    public: List[str] = []
    behind: List[Route] = []      # a file that sees every request first may check them
    for route in model.routes:
        if route.method in MUTATING and not route.auth_evidence and not route.in_library:
            if PUBLIC_BY_NATURE.search(route.path) or PUBLIC_BY_NATURE.search(route.handler):
                public.append(f"{route.method} {route.path}")
                continue
            if js_frameworks.next_address(route.file) and any(gate.sees(route.file, route.path) for gate in model.gates):
                behind.append(route)
                continue
            documented = [o for o in model.spec_operations if o.key == route.key and o.auth_evidence]
            if documented:
                add("wrong_now", f"The spec says {route.method} {route.path} needs authentication, but the code shows no check",
                    "No dependency, decorator or middleware on this route looks like an access check.", _where(route),
                    check="refuses_anonymous", method=route.method, path=route.path, relies_on=rests_on(route))
            else:
                add("likely", f"{route.method} {route.path} changes data and shows no access check",
                    f"`{route.idle_check}` stands in front of it, but it lets callers through who are not signed in, and "
                    "this route does not look at what it found out." if route.idle_check else
                    "No dependency, decorator or middleware on this route looks like an access check. "
                    "It may be applied somewhere this audit cannot see, such as a global middleware.",
                    _where(route), check="refuses_anonymous", method=route.method, path=route.path,
                    relies_on=rests_on(route))

    if behind:
        listed = ", ".join(f"{r.method} {r.path}" for r in behind[:12]) + (f" and {len(behind) - 12} more" if len(behind) > 12 else "")
        add("unclear", f"{len(behind)} route(s) that change data show no access check of their own",
            f"{listed}. `{model.gates[0].file}` sees these requests first and looks at who is calling. Check that it turns "
            "away callers who are not signed in, also at these addresses.", _where(behind[0]),
            relies_on=[mark for r in behind for mark in rests_on(r)])

    # No route anywhere shows an access check: one decision for a person, not a list of faults.
    changing = [r for r in model.routes if r.method in MUTATING]
    if len(changing) >= 2 and len(public) < len(changing) and not any(r.auth_evidence for r in model.routes):
        add("unclear", "No route in this application shows an access check",
            f"None of the {len(model.routes)} routes has a dependency, decorator or middleware that looks like "
            "sign-in. Either the application is meant to run without it, for example a tool used on one "
            "machine, or access control is missing everywhere. A person has to say which. If it is meant to be "
            f"open, the {len(changing) - len(public)} finding(s) about routes that change data are expected, "
            "and the thing to check is that it cannot be reached from another machine.", "")

    # Backend routes the frontend never uses.
    if model.routes and model.calls:
        uncalled = uncalled_routes(model)
        if len(uncalled) > 5:
            # This many usually means the frontend calls the API in a way this audit cannot read.
            listed = ", ".join(f"{r.method} {r.path}" for r in uncalled[:12])
            more = f" and {len(uncalled) - 12} more" if len(uncalled) > 12 else ""
            add("unclear", f"{len(uncalled)} {MANY_UNCALLED}",
                f"{listed}{more}. With this many, the frontend probably calls them through a helper, or "
                "they serve another client.", _where(uncalled[0]))
        else:
            for route in uncalled:
                add("unclear", f"{UNCALLED} {route.method} {route.path}",
                    "It may serve another client, or it may be dead code.", _where(route), relies_on=rests_on(route))

    _audit_data_access(model, add)
    _audit_shapes(model, add)

    # Database structure.
    for table in model.tables:
        if table.columns and not table.keyed and not any(c.primary_key for c in table.columns):
            add("likely", f"Table {table.name} has no primary key",
                "Rows cannot be told apart reliably, and duplicates are not prevented.", _where(table),
                relies_on=[f"table {table.name}"])
        for column in table.columns:
            if (column.name.lower().endswith("_id") and not column.foreign_key and not column.primary_key
                    and _names_a_table(column.name, model.tables)):
                add("likely", f"{table.name}.{column.name} looks like a reference but has no foreign key",
                    "The database will accept a value that points at nothing.", _where(table),
                    relies_on=[f"table {table.name}"])

    for label, found in model.layers().items():
        if not found:
            report.not_examined.append(f"No {label} were found, so checks that need them were skipped.")
    report.not_examined += [
        "Handler logic beyond data access: for Python handlers this audit follows the code to the "
        "SQL and ORM calls it makes; it does not check conditions, validation or what is returned.",
        "Queries assembled across several variables or by a query builder. JavaScript and TypeScript "
        "backends are read as text: Prisma calls and SQL strings are found, column names are not checked.",
        "Request and response shapes that the source does not state: bodies passed as a variable, "
        "handlers other than FastAPI with Pydantic models, field types, and what the frontend reads "
        "from a response.",
        "The running application: nothing was started, called or queried.",
        "Requirements: none were given. Pass --requirements to check the code against them.",
        "Access checks applied by a gateway, by a global middleware in Python, or in languages other than Python and JavaScript/TypeScript.",
        "Frontend requests made in a way other than fetch, axios, ky, or a function of this project around one of them.",
    ]
    for file, count in sorted(model.server_actions.items()):
        report.not_examined.append(f"Server actions of Next.js: {count} function(s) in `{file}` are called without an address.")
    for address, who in sorted(model.libraries.items()):
        report.not_examined.append(f"Requests to {address}: {who} answers them, and no route in this source does.")
    answered = sorted({f"{r.method} {r.path} in `{r.file}`" for r in model.routes if r.in_library})
    if answered:
        report.not_examined.append("Routes that a library answers, whose code is not in this source: " + ", ".join(named(answered)) + ".")
    lost = sorted({r.file for r in model.routes if r.front_unknown})
    if lost:
        report.not_examined.append(
            "The full address of the routes in " + ", ".join(named([f"`{file}`" for file in lost])) + ": this audit did not "
            "find, or could not read, where their router is mounted.")
    if public:
        report.not_examined.append(
            "Sign-in, sign-up and password-reset routes were taken to be open by design and not reported "
            "for having no access check: " + ", ".join(public) + ". Check they limit repeated attempts.")
    report.not_examined += [f"Skipped: {path} ({why})" for path, why in model.files_skipped.items()]
    if requirements is not None:
        import requirements_audit

        report.requirements = requirements_audit.check(model, requirements, links, link_notes)
        # A requirement turns a suspicion into a fault: drop the weaker copy of the same finding.
        report.findings = [f for f in report.findings if f.title not in report.requirements.supersedes]
        report.findings += report.requirements.findings
        report.not_examined = [n for n in report.not_examined if not n.startswith("Requirements:")]
        report.not_examined += report.requirements.not_examined
        report.asked += report.requirements.asked
    if policy is not None:
        import permissions

        report.policy = policy
        found = permissions.compare(model, policy)
        # The table says who must be refused, so its findings replace the general suspicion.
        ruled = {f"{r.method} {r.path}" for rule in policy.rules for r in model.routes if _match(rule.key, {r.key})}
        report.findings = [f for f in report.findings if not (
            f.title.endswith("changes data and shows no access check") and f.title.split(" changes data")[0] in ruled)]
        own_titles = {f.where for f in found if "does not check who owns the row" in f.title}
        report.findings = [f for f in report.findings if not (
            "without checking who owns the row" in f.title and f.where in own_titles)]
        report.findings += found
        report.asked += permissions.questions(model, policy)
        report.not_examined.append(
            "Permissions are judged from names on the route and in its handler. Run the generated "
            "permission tests against a test environment for proof.")
    else:
        report.not_examined.append("Permissions: no table was given. Pass --permissions to check who may do what.")
    order = {"wrong_now": 0, "likely": 1, "unclear": 2}
    report.findings.sort(key=lambda f: order.get(f.group, 3))   # stable: keeps the order within a group
    return report


# ── Rendering ─────────────────────────────────────────────────────────────────

_GROUPS = [
    ("wrong_now", "Wrong now", "One layer relies on something another layer does not provide."),
    ("likely", "Likely to go wrong", "Nothing is broken yet, but nothing would stop a mistake."),
    ("unclear", "Unclear", "The audit could not tell. A person should look."),
]


def _shaped(routes: List[Route]) -> int:
    return len([r for r in routes if r.shape and (r.shape.body is not None or r.shape.query or r.shape.response)])


def render_markdown(report: AuditReport) -> str:
    m = report.model
    lines = ["# Application audit", ""]
    if m.unread():
        lines += ["**Not fully read, so this is not a pass.** A fault in these would not show:", ""]
        lines += [f"- {line}" for line in named(m.unread())] + [""]
    elif not m.routes:
        lines += ["**No backend route was found, so the layers could not be compared. This is not a pass.** This audit "
                  "reads the routes of FastAPI, Flask, Express and Next.js.", ""]
    lines += [
        f"Read {m.files_read} source files under `{Path(m.root).name}`.",
        "",
        "| Layer | Found |",
        "|---|---|",
        f"| Backend routes | {len(m.routes)} |",
        f"| Frontend API calls | {len([c for c in m.calls if c.path])}"
        + (f", and {m.other_servers} to other servers, not compared" if m.other_servers else "") + " |",
        f"| Operations in the API spec | {len(m.spec_operations)} |",
        f"| Database tables | {len(m.tables)} |",
        *([f"| Requirements linked to code | {report.requirements.linked} of {report.requirements.total} |"]
          if report.requirements else []),
        f"| Routes with a declared request or response shape | {_shaped(m.routes)} of {len(m.routes)} |",
        f"| Routes whose data access was found | {len([r for r in m.routes if r.data and r.data.accesses])} of {len(m.routes)} |",
        "",
    ]
    if report.requirements:
        lines += [
            "This compares the layers with each other and with the requirements that name a route.",
            "It does not run the application, so a clean result means the source agrees with what",
            "was checked, not that the product is right.",
            "",
        ]
    else:
        lines += [
            "This compares the layers with each other. It does not run the application or know the",
            "requirements, so a clean result means the layers agree, not that the product is right.",
            "",
        ]
    if report.requirements and report.requirements.rows:
        lines += ["## Requirements", "", "| Requirement | Linked to | Checked | Result |", "|---|---|---|---|"]
        for row in report.requirements.rows:
            lines.append(f"| {row.id} | {row.linked_to or 'nothing'} | {row.checked or 'nothing'} | {row.result} |")
        lines.append("")
    if report.policy is not None:
        import permissions

        lines += permissions.table_markdown(m, report.policy)
    for key, title, meaning in _GROUPS:
        items = report.of(key)
        lines += [f"## {title} ({len(items)})", "", meaning, ""]
        for f in items:
            lines += [f"- **{f.title}**", f"  {f.detail} `{f.where}`"]
        if not items:
            lines.append("- None found.")
        lines.append("")
    lines += ["## Not examined", ""] + [f"- {item}" for item in report.not_examined] + [""]
    return "\n".join(lines).rstrip() + "\n"
