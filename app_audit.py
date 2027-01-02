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
import copy
import dataclasses
import functools
import json
import mmap
import os
import posixpath
import re
import stat
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, FrozenSet, Iterable, Iterator, List, NamedTuple, Optional, Sequence, Set, Tuple, Union

import data_access
import db_tables
import js_access
import js_data_access
import js_frameworks
import py_access
import py_routes
import shapes
from db_tables import Column, Table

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
    # JavaScript routes: the text of the route call, what stands between the address and the handler, the handler, and what a
    # request passes before all of that and has to do with its caller.
    handler_source: str = field(default="", repr=False)
    before: List[str] = field(default_factory=list, repr=False)
    named: str = field(default="", repr=False)
    at: int = field(default=0, repr=False)             # the place in its file: behind which checks it stands
    made_in: str = field(default="", repr=False)       # Next.js: the file and the line of what is named
    made_at: int = field(default=0, repr=False)
    # Python: what the route and the routers on the way depend on, the decorators under the line that declares it, and the file and
    # the name of its router, where that is made.
    depends: List[str] = field(default_factory=list, repr=False)
    decorators: Optional[List[ast.AST]] = field(default=None, repr=False)
    home: Tuple[str, str] = ("", "")
    declared_in: str = ""        # the file that registers it, when its handler stands in another one
    way: Tuple[js_frameworks.Verdict, ...] = field(default=(), repr=False)
    # Its router is mounted nowhere that this audit can see, so `path` is only how the address ends.
    front_unknown: bool = False
    in_library: bool = False     # a library answers it: export const { GET, POST } = handlers
    not_mounted: bool = False    # nothing mounts its router, although the application mounts its others
    idle_check: str = ""         # a check in front of it that lets everybody through, and whose answer nobody looks at
    idle_why: str = ""           # what is wrong with that check, when it is something else
    perhaps: str = ""            # what on the way may be a check, although nobody can tell from the source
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
    also_there: Set[str] = field(default_factory=set)     # views, and tables that a migration in Python or JavaScript makes
    spec_enforcer: str = ""  # a library that reads the API spec when the application runs, and may turn away who is not signed in
    ports: Set[str] = field(default_factory=set)                   # where the application says that it listens
    functions: Dict[str, str] = field(default_factory=dict)        # file of a function of Netlify or Vercel → the address that it answers
    renames_fields: bool = False   # the frontend turns cardToken into card_token before it sends it
    other_tables: str = ""  # what may make more tables than those: a package that is not read here, or a model whose name nobody can tell
    other_servers: int = 0  # frontend requests that go to another server, so there is nothing to compare them with
    libraries: Dict[str, str] = field(default_factory=dict)    # address → what answers every request behind it, no route here
    pages: Dict[str, str] = field(default_factory=dict)        # address → the page of Next.js that answers it, see js_frameworks.pages
    gates: List[js_frameworks.Gate] = field(default_factory=list)  # files that see a request first and may turn it away
    server_actions: Dict[str, int] = field(default_factory=dict)   # file → functions of Next.js that a page calls directly
    not_read: List[str] = field(default_factory=list)              # files that show a backend or a proxy whose routes are not read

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

    def not_compared(self) -> List[str]:
        """Why nothing found wrong is no pass: no route was found in what was read. This audit knows the routes of some frameworks."""
        return [NO_ROUTE + "."] if self.names_read and not self.routes else []


NO_ROUTE = "No backend route was found, so the layers could not be compared"


def one_line(text: str) -> str:
    """Text of an application as it may stand in a report: on one line, and without characters that steer a terminal."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]+", " ", text)


def safe(text: str) -> str:
    """One line of a Markdown report. What an application says can open no tag, no comment, no link and no picture in it."""
    text = one_line(text)
    parts = re.split(r"(`[^`]+`)", text if text.count("`") % 2 == 0 else text.replace("`", "'"))
    return "".join(part if at % 2 else part.replace("<", "&lt;").replace("](", "] (") for at, part in enumerate(parts))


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


def _not_to_be_opened(path: Path, root: Path) -> str:
    """Why a file is left alone: it stands outside the folder that is read, or opening it would wait without end."""
    if path.is_symlink() and root not in path.resolve().parents:
        return "a link to a place outside this folder"
    return "" if stat.S_ISREG(path.stat().st_mode) else "not a regular file"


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


# What answers requests and is not read: a backend in another language, and a server in between that hands requests on.
_BACKEND_BY_NAME = re.compile(r"(?:^|/)(?:\+server\.[jt]s|config/routes\.rb|routes/(?:web|api)\.php|\w*(?:Controller|Resource)\.(?:java|kt|cs|php)|main\.go|Program\.cs|mix\.exs)$")
_HANDS_ON_BY_NAME = re.compile(r"(?:^|/)(?:[\w.-]*\.conf(?:\.template)?|nginx[\w.-]*|Caddyfile|vercel\.json|netlify\.toml|_redirects)$")
_HANDS_ON = re.compile(r"\bproxy_pass\b|\breverse_proxy\b|['\"]rewrites['\"]\s*:|\[\[redirects\]\]|^/\S+\s+https?://\S+\s+200\b", re.MULTILINE)
_BACKEND_IN_TEXT = re.compile(r"['\"]@nestjs/common['\"](?=[\s\S]*@Controller\()|^urlpatterns\s*\+?=|\bNextResponse\s*\.\s*rewrite\s*\(|(?:from|require\()\s*['\"](?:fastify|@?hapi(?:/hapi)?|restify|polka|elysia|routing-controllers|tsoa|inversify-express-utils|@tsed/common|@adonisjs/core)['\"]", re.MULTILINE)


def _not_read(root: Path, sources: Iterable[Tuple[str, str]], only_next: bool) -> List[str]:
    """The files that show that something answers requests here whose routes this audit cannot read. A server in between
    counts when only Next.js was read (`only_next`): else it leads to the backend that was read."""
    found = [file for file, source in sources if _BACKEND_IN_TEXT.search(source) and not re.search(r"(?:^|/)urls\.py$", file) or
             re.search(r"(?:^|/)urls\.py$", file) and "urlpatterns" in source or
             re.search(r"(?:^|/)server/(?:api|routes)/", file) and re.search(r"\b(?:define\w*E|e)ventHandler\b", source)]      # Nuxt
    for folder, below, files in os.walk(root):
        below[:] = [name for name in below if name not in SKIP_DIRS and name not in ("tests", "test", "__tests__")]
        for name in files:
            rel = (Path(folder) / name).relative_to(root).as_posix()
            if _BACKEND_BY_NAME.search(rel):
                found.append(rel)
            elif only_next and _HANDS_ON_BY_NAME.search(rel):
                path = root / rel
                try:
                    if not _not_to_be_opened(path, root) and path.stat().st_size < MAX_FILE_BYTES and _HANDS_ON.search(read_source(path) or ""):
                        found.append(rel)
                except OSError:
                    pass
    return sorted(set(found))


def _proxies(root: Path) -> Dict[str, Tuple[str, str]]:
    """What nginx or Caddy takes away from the beginning of an address, by that beginning: what stands there instead, and the file."""
    found: Dict[str, Tuple[str, str]] = {}
    for folder, below, files in os.walk(root):
        below[:] = [name for name in below if name not in SKIP_DIRS]
        for name in files:
            path = Path(folder) / name
            if re.search(r"\.conf(?:\.template)?$|^nginx|^Caddyfile", name):
                try:
                    if not _not_to_be_opened(path, root) and path.stat().st_size < MAX_FILE_BYTES:
                        rel = path.relative_to(root).as_posix()
                        found.update({front: (behind, f"a proxy in `{rel}`") for front, behind in js_frameworks.taken_away(read_source(path) or "").items()})
                except OSError:
                    pass
    return found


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
            if path.suffix.lower() not in suffixes:
                continue
            why = _not_to_be_opened(path, root)
            if why:
                pass
            elif path.stat().st_size > MAX_FILE_BYTES:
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
        part in ("tests", "test", "__tests__", "mocks", "__mocks__", "e2e", "cypress", "playwright") for part in rel.parts[:-1])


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


_name = py_access.name_of


def _spell_out_dependencies(trees: List[Tuple[str, ast.AST]]) -> None:
    """Put the list where its name stands: dependencies=PROTECTED, and PROTECTED = [Depends(signed_in)] in any file. Also user=signed_in."""
    lists: Dict[str, List[ast.AST]] = {}
    for _, tree in trees:
        for node in ast.walk(tree):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target] if isinstance(node, ast.AnnAssign) else []
            value = getattr(node, "value", None)
            if len(targets) == 1 and isinstance(targets[0], ast.Name) and (isinstance(value, (ast.List, ast.Tuple, ast.BinOp)) or isinstance(value, ast.Call)
                                                                          and _name(value.func).split(".")[-1] in ("Depends", "Security")):
                lists.setdefault(targets[0].id, []).append(value)

    class SpellOut(ast.NodeTransformer):
        depth = 0

        def _put(self, node: ast.AST, name: str) -> ast.AST:
            there = lists.get(name, [])
            if len(there) != 1 or self.depth > 3:
                return node
            self.depth += 1
            found = self.visit(copy.deepcopy(there[0]))
            self.depth -= 1
            return found if py_access.depends_names(found) else node

        def visit_Name(self, node: ast.Name) -> ast.AST:
            return self._put(node, node.id)

        def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
            return self._put(node, node.attr)

        def visit_Call(self, node: ast.Call) -> ast.AST:
            return node                                          # Depends(signed_in) is what is looked for

    for _, tree in trees if lists else ():
        for node in ast.walk(tree):
            for given in node.keywords if isinstance(node, ast.Call) else ():
                if given.arg == "dependencies":
                    given.value = SpellOut().visit(given.value)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                node.args.defaults = [SpellOut().visit(default) for default in node.args.defaults]
                node.args.kw_defaults = [default and SpellOut().visit(default) for default in node.args.kw_defaults]


def _name_routers_of_classes(trees: List[Tuple[str, ast.AST]]) -> None:
    """Give the router of a class a name of its own, in the class and where somebody asks for it: self.router = APIRouter(prefix="/shop")
    of a class Shop is Shop__router from here on, and so is the one in app.include_router(Shop(db).router)."""
    made: Set[Tuple[str, str]] = set()                                       # (class, attribute)
    instances: Dict[str, Set[str]] = {}                                      # shop = Shop(db)
    for _, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                instances.setdefault(_name(node.targets[0]).split(".")[-1], set()).add(_name(node.value.func).split(".")[-1])
            for part in ast.walk(node) if isinstance(node, ast.ClassDef) else ():
                if isinstance(part, (ast.Assign, ast.AnnAssign)) and isinstance(part.value, ast.Call) and _name(part.value.func).split(".")[-1] in _ROUTERS:
                    target = part.targets[0] if isinstance(part, ast.Assign) else part.target
                    if isinstance(target, ast.Attribute) and _name(target.value) in ("self", "cls"):
                        made.add((node.name, target.attr))
                    elif isinstance(target, ast.Name) and part in node.body:
                        made.add((node.name, target.id))

    class Names(ast.NodeTransformer):
        inside: List[str] = []
        at_the_top = False                                                   # of a class, and not in one of its methods

        def visit_ClassDef(self, node: ast.ClassDef) -> ast.AST:
            self.inside, before = [*self.inside, node.name], (self.inside, self.at_the_top)
            for part in node.body:
                self.at_the_top = not isinstance(part, (ast.FunctionDef, ast.AsyncFunctionDef))
                if not self.at_the_top:
                    self.at_the_top = True
                    part.decorator_list = [self.visit(one) for one in part.decorator_list]
                    self.at_the_top = False
                self.visit(part)
            self.inside, self.at_the_top = before
            return node

        def visit_Name(self, node: ast.Name) -> ast.AST:
            if self.at_the_top and (self.inside[-1], node.id) in made:
                return ast.copy_location(ast.Name(f"{self.inside[-1]}__{node.id}", node.ctx), node)
            return node

        def visit_Attribute(self, node: ast.Attribute) -> ast.AST:
            self.generic_visit(node)
            owner = _name(node.value.func if isinstance(node.value, ast.Call) else node.value).split(".")[-1]
            classes = {self.inside[-1]} if owner in ("self", "cls") and self.inside else {owner} | instances.get(owner, set())
            known = [cls for cls in classes if (cls, node.attr) in made]
            return ast.copy_location(ast.Name(f"{known[0]}__{node.attr}", node.ctx), node) if len(known) == 1 else node

    for _, tree in trees if made else ():
        Names().visit(tree)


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
                for name in py_access.depends_names(value):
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


def _before_all(model: AppModel, trees: List[Tuple[str, ast.AST]], known: py_access.Application, routers: "Routers") -> None:
    """Look for what sees every request first: @app.before_request, @app.middleware("http"). One that refuses strangers wherever
    they go is a check of each route there. Of one that looks at the address nobody can tell which routes it lets through."""
    def found(name: str, file: str, outcome: py_access.Outcome, router: Optional[Tuple[str, str]]) -> None:
        for route in model.routes if outcome.does != py_access.PASSES else []:
            if not route.file.endswith(".py") or route.auth_evidence or router is not None and route.home != router:
                continue
            if outcome.does == py_access.STOPS:
                route.auth_evidence.append(f"{name} (before every request)")
            else:
                route.perhaps = route.perhaps or f"`{name}` in `{file}`, which sees every request first,"

    for file, tree in trees:
        for node in ast.walk(tree):
            on = next((_name(d) for d in node.decorator_list if re.search(r"\.(?:before_(?:app_)?request|middleware)$", _name(d))), "") \
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else ""
            if on:
                router = routers.home(file, on.rpartition(".")[0].split(".")[-1])
                only_there = on.endswith(".before_request") and router in routers.blueprints      # of a blueprint, and not of the application
                found(node.name, file, py_access.before_every_request(known, node, file), router if only_there else None)
            if isinstance(node, ast.Call) and _name(node.func).split(".")[-1] == "add_middleware" and node.args:
                name = _name(node.args[0])
                cls = known.classes.get(name.split(".")[-1])
                code = known.method(cls, "dispatch") if cls else None
                if code is not None:                                   # class SignedIn(BaseHTTPMiddleware): async def dispatch(...)
                    found(name, file, py_access.before_every_request(known, code, file), None)
                elif py_access.AUTH_WORDS.search(name) and "Session" not in name:
                    found(name, file, py_access.Outcome(py_access.PERHAPS), None)


def _judge_python_route(route: Route, func: ast.AST, known: py_access.Application) -> None:
    """Find out what on the way to a handler turns a stranger away: its dependencies, its decorators and its own code."""
    below = route.decorators if route.decorators is not None else func.decorator_list
    judged = py_access.judge(known, func, route.file, below, route.depends)
    route.auth_evidence = judged.evidence
    if judged.evidence:
        route.idle_check = route.idle_why = ""
    elif judged.idle:
        route.idle_check, route.idle_why = judged.idle, judged.why
    route.perhaps = judged.perhaps


def _declares(decorator: ast.AST) -> bool:
    """Whether a decorator declares a route: @app.get('/orders'), @bp.route('/orders')."""
    return isinstance(decorator, ast.Call) and isinstance(decorator.func, ast.Attribute) and decorator.func.attr in HTTP_METHODS + ("route", "api_route")


def _route_decorators(tree: ast.AST) -> Iterator[Tuple[ast.AST, ast.Call, ast.AST]]:
    """Every decorator that declares a route: the function under it, the decorator, and what stands for the path."""
    for node in ast.walk(tree):
        for call in getattr(node, "decorator_list", []) if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) else []:
            if _declares(call):
                path = call.args[0] if call.args else next((k.value for k in call.keywords if k.arg in ("path", "rule")), None)
                if path is not None:
                    yield node, call, path


def _with_the_rest(path: str) -> str:
    """/files/<path:name> and /files/{name:path} as /files/{name...}: a value with more than one part of an address in it."""
    return re.sub(r"<path:(\w+)>\Z|\{(\w+):path\}\Z", lambda m: "{" + (m.group(1) or m.group(2)) + "...}", path)


def _numbers(func: ast.AST, path: str) -> FrozenSet[str]:
    """The values in an address that are numbers."""
    return frozenset([a.arg for a in func.args.args + func.args.kwonlyargs if a.annotation is not None and _name(a.annotation) == "int"]
                     + re.findall(r"<int:(\w+)>", path) + re.findall(r"\{(\w+):int\}", path))


def _registered_routes(trees: List[Tuple[str, ast.AST]], places: py_routes.Places) -> Tuple[List[Route], List[str], List[ast.AST]]:
    """The routes that a call registers: app.add_url_rule('/books', view_func=Books.as_view('books')). See py_routes.registered."""
    found, hidden, read = py_routes.registered(trees, places)
    routes = [Route(one.method, _with_the_rest(one.path), one.file or one.declared_in, one.handler.lineno if one.handler is not None else one.line,
                    one.handler.name if one.handler is not None else "", router=one.router, depends=list(one.depends), decorators=list(one.decorators),
                    numbers=_numbers(one.handler, one.path) if one.handler is not None else frozenset(), in_library=one.handler is None,
                    declared_in=one.declared_in) for one in found]
    return routes, hidden, read


def python_routes(source: str, filename: str, aliases: Optional[Dict[str, str]] = None, tree: Optional[ast.AST] = None) -> List[Route]:
    try:
        tree = tree or parse_python(source)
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
        place = node.decorator_list.index(decorator)
        below = node.decorator_list[place + 1:]
        above = [_name(d) for d in node.decorator_list[:place] if py_access.named_a_check(_name(d)) and not _declares(d)]
        numbers = _numbers(node, path)
        for method in methods:
            routes.append(Route(method, _with_the_rest(path), filename, node.lineno, node.name, router=_name(decorator.func.value), numbers=numbers,
                                depends=py_access.depends_names(decorator), decorators=below, idle_check=f"@{above[0]}" if above else "",
                                idle_why="it stands above the line that declares the route, so the route answers without it" if above else ""))
    return routes


def _root_paths(trees: List[Tuple[str, ast.AST]]) -> List[str]:
    """What a proxy in front of a FastAPI application takes away: FastAPI(root_path="/backend")."""
    told = [k.value for _, tree in trees for node in ast.walk(tree) if isinstance(node, ast.Call) and _name(node.func).split(".")[-1] == "FastAPI"
            for k in node.keywords if k.arg in ("root_path", "openapi_prefix")]
    return [text for text in map(_const, told) if text and text.strip("/")]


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


# What `from flask import *` brings, of the names that say who is calling.
_ALL_OF = {"flask": ("session", "g", "request"), "quart": ("session", "g", "request"), "flask_login": ("current_user", "login_required")}


def _given_out(tree: ast.Module) -> Iterator[str]:
    """What `from module import *` takes from a module: the names at its top that begin with no underscore."""
    for node in tree.body:
        names = [node.name] if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) else [
            a.asname or a.name for a in node.names] if isinstance(node, ast.ImportFrom) else [
            t.id for t in (node.targets if isinstance(node, ast.Assign) else [node.target]) if isinstance(t, ast.Name)] if isinstance(
                node, (ast.Assign, ast.AnnAssign)) else []
        yield from (name for name in names if name[0] not in "_*")


def _imports(trees) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """(file, a name in it) → the module it is taken from, as a path, and its name there."""
    found: Dict[Tuple[str, str], Tuple[str, str]] = {}
    everything: List[Tuple[str, str]] = []
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                module = (node.module or "").replace(".", "/")
                if node.level:                         # from ..routers import orders
                    module = posixpath.normpath(posixpath.join(posixpath.dirname(file), "../" * (node.level - 1), module))
                if any(a.name == "*" for a in node.names):
                    everything.append((file, module))
                found.update({(file, a.asname or a.name): (module, a.name) for a in node.names})
            elif isinstance(node, ast.Import):
                found.update({(file, a.asname): (a.name.rpartition(".")[0].replace(".", "/"), a.name.rpartition(".")[2])
                              for a in node.names if a.asname})
    if everything:
        of_module = {_module(file): tree for file, tree in trees}
        own = {file: set(_given_out(tree)) for file, tree in trees}
        for file, module in everything:                # from routers.orders import *
            there = [name for name in of_module if name == module or name.endswith("/" + module)]
            names = _given_out(of_module[there[0]]) if len(there) == 1 else _ALL_OF.get(module, ())
            found.update({(file, name): (module, name) for name in names if (file, name) not in found and name not in own[file]})
    return found


def _module(file: str) -> str:
    """A Python file by the name an import uses: app/orders.py and app/orders/__init__.py are app/orders."""
    return re.sub(r"(^|/)__init__$", "", re.sub(r"\.py$", "", file))


class Routers(NamedTuple):
    """What is known of the routers of a Python application."""
    prefixes: List[ast.AST]                                 # where the prefixes stand that were used
    libraries: Dict[str, str]                               # the addresses where something of a library answers
    somewhere: List[str]                                    # the files that let a library answer at addresses that do not stand there
    home: Callable[[str, str], Tuple[str, str]]             # (file, a name in it) → where the router of this name is made
    blueprints: Set[Tuple[str, str]]


# What routes are declared on, and how each is told what stands in front of them.
_ROUTERS = {"APIRouter": "prefix", "FastAPI": "prefix", "Blueprint": "url_prefix", "Api": "prefix", "Namespace": "path", "namespace": "path"}


def apply_router_prefixes(routes: List[Route], trees) -> Routers:
    """Give each route its full path: APIRouter(prefix=...), include_router(..., prefix=...) and app.mount('/shop', shop).

    Dependencies declared on a router or an include apply to every route under it, so they are added to what the route depends on."""
    constants, imported, of_file = _string_constants(trees), _imports(trees), dict(trees)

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

    def prefix_of(call: ast.Call) -> Optional[ast.AST]:
        """What a router puts in front of its routes."""
        kind = _name(call.func).split(".")[-1]
        found = next((k.value for k in call.keywords if k.arg == _ROUTERS[kind]), None)
        name = _const(call.args[0]) if call.args and kind in ("Namespace", "namespace") else None
        return found if found is not None or not name else ast.Constant("/" + name)

    def evidence_of(call: ast.Call) -> List[str]:
        out = []
        for kw in call.keywords:
            if kw.arg == "dependencies":
                out += py_access.depends_names(kw.value)
        return out

    own: Dict[Tuple[str, str], Tuple[Optional[ast.AST], List[str]]] = {}     # (file, variable) → prefix, evidence
    blueprints: Set[Tuple[str, str]] = set()
    applications: Set[Tuple[str, str]] = set()
    includes: List[Tuple[str, str, ast.AST, Optional[ast.AST], List[str], bool]] = []  # file, parent, child node, prefix, evidence, mounted
    handed_back: Dict[Tuple[str, str], List[str]] = {}                       # (file, variable) → the functions that return it
    makes: Dict[str, List[Tuple[ast.Call, Set[str]]]] = {}                   # function → the router that it returns, and its parameters
    given: List[Tuple[str, str, ast.Call]] = []                              # file, variable, the call that it is given by
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.Assign, ast.AnnAssign)) and isinstance(node.value, ast.Call):
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                kind = _name(node.value.func).split(".")[-1]
                if kind in _ROUTERS and len(targets) == 1 and isinstance(targets[0], ast.Name):
                    own[(file, targets[0].id)] = (prefix_of(node.value), evidence_of(node.value))
                    if kind in ("Blueprint", "Namespace"):
                        blueprints.add((file, targets[0].id))
                    if kind in ("FastAPI", "Api"):
                        applications.add((file, targets[0].id))
                    inside = node.value.args[0] if kind == "Api" and node.value.args else node.value.func.value if kind == "namespace" else None
                    if inside is not None:                             # api = Api(blueprint, prefix='/v1'), ns = api.namespace('todos')
                        includes.append((file, _name(inside), targets[0], None, [], False))
                elif len(targets) == 1 and isinstance(targets[0], ast.Name):
                    given.append((file, targets[0].id, node.value))
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for part in ast.walk(node):
                    if isinstance(part, ast.Return) and isinstance(part.value, ast.Name):
                        handed_back.setdefault((file, part.value.id), []).append(node.name)
                    elif isinstance(part, ast.Return) and isinstance(part.value, ast.Call) and _name(part.value.func).split(".")[-1] in _ROUTERS:
                        makes.setdefault(node.name, []).append((part.value, {a.arg for a in node.args.args + node.args.kwonlyargs}))
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("include_router", "register_blueprint", "add_namespace", "mount"):
                told = {k.arg: k.value for k in node.keywords}
                if node.func.attr == "mount":                          # app.mount('/shop', shop)
                    child, prefix = (told.get(name) or (node.args[i] if len(node.args) > i else None) for name, i in (("app", 1), ("path", 0)))
                else:
                    child = node.args[0] if node.args else told.get("router") or told.get("blueprint") or told.get("ns")
                    prefix = told.get({"register_blueprint": "url_prefix", "add_namespace": "path"}.get(node.func.attr, "prefix"))
                if child is not None:
                    includes.append((file, _name(node.func.value), child, prefix, evidence_of(node), node.func.attr == "mount"))
    modules: Dict[str, List[str]] = {}
    for file, _ in trees:
        modules.setdefault(_module(file).rpartition("/")[2], []).append(file)

    def routers_in(module: str, name: str, depth: int = 0) -> List[Tuple[str, str]]:
        """The routers that go by a name in a module, also when it only hands them on from another one."""
        same = modules.get(module.rpartition("/")[2], [])
        files = [f for f in same if _module(f) == module] or [f for f in same if _module(f).endswith("/" + module)]
        return [(f, name) for f in files if (f, name) in own] or [
            key for f in files if depth < 4 and (f, name) in imported for key in routers_in(*imported[(f, name)], depth + 1)]

    def made_by(file: str, name: str) -> List[Tuple[str, str]]:
        """The routers that a function of the application makes and returns: def make_router(db): router = APIRouter() ..."""
        owner, _, name = name.rpartition(".")
        if owner:                                      # orders.make(db), after `import orders` or `from app import orders`
            module = "/".join(filter(None, imported.get((file, owner), ("", owner.replace(".", "/")))))
        else:
            module, name = imported.get((file, name), (_module(file), name))
        return [(f, variable) for (f, variable), functions in handed_back.items() if functions == [name] and (f, variable) in own
                and (_module(f) == module or _module(f).endswith("/" + module))]

    def of_a_library(file: str, node: ast.AST, depth: int = 0) -> bool:
        """Whether something that answers requests comes from a library: StaticFiles(directory='web'), GraphQLRouter(schema)."""
        begins = node
        while isinstance(begins, (ast.Call, ast.Attribute, ast.Subscript)):       # FastAPIUsers[User, UUID](...).get_auth_router(backend)
            begins = begins.func if isinstance(begins, ast.Call) else begins.value
        if not isinstance(begins, ast.Name) or depth > 4:
            return False
        made = next((n.value for n in ast.walk(of_file[file]) if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call)
                     and any(isinstance(target, ast.Name) and target.id == begins.id for target in n.targets)), None)
        if made is not None and made is not node:
            return of_a_library(file, made, depth + 1)
        module, name = imported.get((file, begins.id)) or next(
            (("", a.name.partition(".")[0]) for n in ast.walk(of_file[file]) if isinstance(n, ast.Import) for a in n.names
             if not a.asname and a.name.partition(".")[0] == begins.id), ("", ""))
        if not name:
            return False
        whole = f"{module}/{name}".strip("/")
        own_files = [f for f in of_file if module and (_module(f) == module or _module(f).endswith("/" + module)) or
                     _module(f) == whole or _module(f).endswith("/" + whole)]
        if len(own_files) == 1:                                        # from .graphql import graphql_app
            return of_a_library(own_files[0], ast.Name(name), depth + 1)
        return not own_files

    same: Dict[Tuple[str, str], Tuple[str, str]] = {}                        # router = build_router() is the one that is made there
    for file, variable, call in given:
        made, inside = made_by(file, _name(call.func)), makes.get(_name(call.func).split(".")[-1], [])
        if (file, variable) not in own and len(made) == 1:
            same[(file, variable)] = made[0]
        elif (file, variable) not in own and len(inside) == 1:         # def make(name): return APIRouter(prefix=f'/{name}')
            prefix, parameters = prefix_of(inside[0][0]), inside[0][1]
            told = prefix is not None and any(isinstance(part, ast.Name) and part.id in parameters for part in ast.walk(prefix))
            own[(file, variable)] = (ast.Name("") if told else prefix, evidence_of(inside[0][0]))

    def child_key(file: str, node: ast.AST) -> Optional[Tuple[str, str]]:
        matches: List[Tuple[str, str]] = []
        if isinstance(node, ast.Call):                 # app.include_router(make_router(db))
            matches = made_by(file, _name(node.func))
        elif isinstance(node, ast.Name):
            if (file, node.id) in own or (file, node.id) in same:
                return same.get((file, node.id), (file, node.id))
            matches = routers_in(*imported[(file, node.id)]) if (file, node.id) in imported else []
            matches = matches or [k for k in own if k[1] == node.id]
        elif isinstance(node, ast.Attribute):          # items.router → the router in items.py
            module = _name(node.value)
            if (file, module) in imported:
                matches = routers_in("/".join(filter(None, imported[(file, module)])), node.attr)
            matches = matches or [k for k in own if k[1] == node.attr and
                                  _module(k[0]).rpartition("/")[2] == module.split(".")[-1]]
        return matches[0] if len(matches) == 1 else None

    parents: Dict[Tuple[str, str], List[Tuple[Optional[Tuple[str, str]], Optional[ast.AST], List[str]]]] = {}
    every_one_named, libraries, somewhere = True, {}, []
    for file, parent, child, prefix, evidence, mounted in includes:
        key = child_key(file, child)
        parent_key = (file, parent) if (file, parent) in own else None
        if key is not None:
            parents.setdefault(key, []).append((parent_key, prefix, evidence))
            if mounted:
                applications.add(key)
        elif of_a_library(file, child):
            address = text_of(prefix)
            if address and address.strip("/"):
                libraries[address] = f"`{_name(child)}` in `{file}`"
            elif not mounted:                                          # app.mount('/', StaticFiles(...)) only hands out files
                somewhere.append(file)
        elif not mounted:                                              # for r in routers: app.include_router(r)
            every_one_named = False
    used: List[ast.AST] = []

    def home(file: str, name: str) -> Tuple[str, str]:
        """Where a router is made: routes.py of a package takes `bp` from its __init__.py."""
        found = routers_in(*imported[(file, name)]) if (file, name) not in own and (file, name) in imported else []
        return found[0] if len(found) == 1 else same.get((file, name), (file, name))

    def resolve(key, depth: int = 0) -> List[Tuple[Optional[str], List[str]]]:
        """What stands in front of the routes of a router, and what is asked there: one for each address where it is mounted."""
        prefix, evidence = own.get(key, (None, []))
        used.extend([prefix] if prefix is not None else [])
        found: Dict[Optional[str], List[str]] = {}
        for parent_key, include_prefix, include_evidence in parents.get(key, []) if depth < 8 else []:
            used.extend([include_prefix] if include_prefix is not None else [])
            for above, above_evidence in resolve(parent_key, depth + 1) if parent_key else [("", [])]:
                # Flask takes the prefix of register_blueprint in place of the blueprint's own.
                texts = [above, text_of(include_prefix), "" if key in blueprints and include_prefix is not None else text_of(prefix)]
                # An application that is mounted does not run what the other one asks for.
                asked = ([] if key in applications else above_evidence) + include_evidence + evidence
                found.setdefault(None if None in texts else "".join(filter(None, texts)), asked)
        return list(found.items())[:MOST_MOUNTED] or [(text_of(prefix), list(evidence))]

    for route in list(routes):
        if not route.router or not route.file.endswith(".py"):
            continue
        key = route.home = home(route.declared_in or route.file, route.router.split(".")[-1])
        alone = key in own and key not in parents and key not in applications
        path, depends = route.path, route.depends
        for at, (prefix, evidence) in enumerate(resolve(key)):
            one = dataclasses.replace(route, path=path, auth_evidence=[]) if at else route
            one.front_unknown = prefix is None or alone and not every_one_named or key not in own and _GIVEN_TO_A_CLASS.search(route.router) is not None
            one.not_mounted = alone and every_one_named and bool(parents)
            if prefix:
                one.path = prefix.rstrip("/") + ("/" + path.lstrip("/") if path not in ("", "/") else path)
            one.depends = evidence + depends
            if at:
                routes.append(one)
    return Routers(used, libraries, somewhere, home, blueprints)


MOST_MOUNTED = 12       # the addresses that are followed for one router
# self.router, which the class does not make by itself: who knows with which prefix. self.app is the whole application.
_GIVEN_TO_A_CLASS = re.compile(r"^(?:self|cls)\.(?!(?:_?\w*app|_?application|_?server|_?api)$)")


# ── Backend and frontend: JavaScript / TypeScript ─────────────────────────────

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
_EXPRESS_DYNAMIC = re.compile(r"\b(\w+)\.(?:get|post|put|patch|delete|all)\s*(?:<[^()]{0,200}>)?\(\s*(?:[A-Za-z_$][^,()\n]*|`\$\{[^`\n]*`|\[[^\]\n]*\]),")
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
_A_HOOK = re.compile(r"(?<![\w$.])(?:function\s+|const\s+)(use[A-Z][\w$]*)\s*(?:=\s*)?(?:<[^()]{0,200}>\s*)?\([^()]*\)\s*(?::[^={;]{0,200})?(?:=>\s*)?(?=\{)")
_DEFAULT_EXPORT = re.compile(r"(?:\bexport\s+default|\bmodule\.exports\s*=)\s*(?:(?P<made>" + _MAKES_A_CLIENT + r")|(?P<name>[A-Za-z_$][\w$]*))")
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
    return bool(py_access.AUTH_WORDS.search(name)) and not re.search(r"optional|maybe|public|anonymous|limit|https|exist", name, re.IGNORECASE)


def js_routes(source: str, filename: str, clients: Iterable[str] = (), routers: Iterable[str] = ()) -> List[Route]:
    """The routes of Express, Koa and Hono in a file. `routers` are the names it gives to express.Router(). The method is "" for
    app.all(). Who checks the caller is found later, see _who_checks."""
    routes = []
    for found in js_frameworks.declared(source):
        name = found.router.lower()
        if found.router not in routers and (found.router in clients or name not in _EXPRESS_OBJECTS and not name.endswith("router")
                                            or name in ("api", "routes") and _is_a_part(found.router, source)):
            continue  # axios.get("/x", ...) and similar are calls, not routes
        parts = [part.strip() for given in found.given
                 for part in (shapes._split_top(given[1:-1], ",") if given.startswith("[") else [given]) if part.strip()]
        answers = bool(parts) and js_access.is_inline(parts[-1]) and not js_frameworks.takes_next(parts[-1])
        if not found.method and not (answers and "*" in found.path) and (
                not parts or "*" in found.path or _is_guard(parts[-1].partition("(")[0]) or js_frameworks.hands_on(parts[-1])):
            continue  # app.all('/orders', requireUser) stands in front of the routes there, and answers nothing
        routes += [Route(found.method, address, filename, _line(source, found.at), router=found.router, at=found.at, before=parts[:-1],
                         named=parts[-1] if parts else "", handler_source=found.call)
                   for address in js_frameworks.addresses_of(found.path)]
    return routes


def _is_a_part(name: str, source: str) -> bool:
    """Whether `api` in this file is this.api of a class that was given one: it sends requests, and declares no routes."""
    return bool(re.search(r"\bthis\s*\.\s*" + name + r"\b(?!\s*(?::[^=;\n]*)?=)", source)) and not re.search(
        r"\b" + name + r"\s*(?::[^=;\n]*)?=\s*(?:new\s+)?[\w.]*(?:express|Router|Hono|Koa)\w*\(", source)


def _place_js_routes(model: AppModel, routers: js_frameworks.Routers) -> None:
    """Put what stands in front of an Express route on its address, with what a request passes on the way there."""
    placed: List[Route] = []
    for route in model.routes:
        if not route.router or route.file.endswith(".py"):
            placed.append(route)
            continue
        if (route.file, route.line, route.path, route.named) in routers.in_front:
            continue                                                # app.delete('/orders/:id', requireUser), and the route behind it
        router = (route.file, route.router)
        fronts = routers.fronts(router)
        route.front_unknown = not fronts
        route.not_mounted = not fronts and routers.forgotten(router)
        own = routers.checks(router, route.at, route.path, route.method)
        unseen = js_frameworks.Front("", (js_frameworks.Verdict(js_frameworks.PERHAPS, "what stands in front of its router, which was not found,"),))
        for front in fronts or [unseen]:
            placed.append(dataclasses.replace(route, path=js_frameworks.join(front.path, route.path),
                                              way=tuple(dict.fromkeys([*own, *front.checks]))))
    model.routes = placed


def _who_checks(route: Route, checks: js_access.Checks, index: js_data_access.FunctionIndex) -> None:
    """Find the handler of a JavaScript route, who checks its caller, and what it reads and writes."""
    handler = (checks.handler(route.made_in or route.file, route.made_at or route.line, route.named) if route.named else
               js_access.Handler(route.file, route.line, route.handler_source))
    seen = checks.look(route.file, route.before, route.way, handler, route.made_in)
    route.auth_evidence, route.perhaps = seen.evidence, seen.perhaps
    route.idle_check, route.idle_why = seen.idle.name, seen.idle.why
    # What stands in front of the handler and checks nobody may load rows for it: loadOrder, in router.get('/:id', loadOrder, show).
    others = [found for part in route.before for found in [checks.handler(route.file, route.line, part)]
              if found.code and not js_access.is_inline(part) and checks.judge(route.file, part).kind not in (js_frameworks.GUARD, js_frameworks.IDLE)]
    elsewhere = [found for found in [handler, *others] if (found.file, found.line) != (route.file, route.line)] if route.named else []
    here = not route.made_in or (route.made_in, route.made_at) == (route.file, route.line) or not handler.code
    if here and route.made_in and handler.code and handler.code not in route.handler_source:
        route.handler_source += "\n" + handler.code              # export default withUser(handler): `handler` stands further up
    route.data = js_data_access.handler_data(route.handler_source if here else "", route.file, route.line, index, elsewhere)
    route.data.checked |= checks.of_the_row(route.before, route.file) | checks.of_the_row(handler.wrappers, route.made_in or route.file)


def next_routes(filename: str, modules: js_frameworks.Modules) -> List[Route]:
    """The routes of a Next.js file, whose address is its place. The method is "" for one that answers every method."""
    address = js_frameworks.next_address(js_frameworks.page_of(filename, modules)) if filename in modules.sources else ""
    return [Route(handler.method, address, filename, handler.line, handler_source=handler.code, in_library=not handler.code,
                  named=handler.named, made_in=handler.made_in, made_at=handler.made_at)
            for handler in js_frameworks.next_handlers(filename, modules)] if address else []


def _without_hono(model: AppModel, modules: js_frameworks.Modules, routers: js_frameworks.Routers) -> None:
    """Leave out app/api/[[...route]]/route.ts with GET = handle(app): the routes of that Hono application are read one by one."""
    def handed_over(route: Route) -> bool:
        given = re.match(r"\s*=\s*handle\(\s*([\w$]+)\s*\)", route.handler_source or "")
        made = modules.inside(route.file, given.group(1)) if given and route.takes_the_rest else None
        return bool(made) and made[1] in routers.made.get(made[0], {})
    model.routes = [route for route in model.routes if not handed_over(route)]


def _for_every_method(model: AppModel) -> None:
    """A handler that answers every method counts for those that the frontend uses, and for GET when it uses none."""
    asked: Dict[str, Set[str]] = {}
    for call in model.calls:
        if call.path and call.method in _ALL_METHODS:
            asked.setdefault(normalize_path(call.path), set()).add(call.method)
    named: Dict[str, Set[str]] = {}
    for route in model.routes:
        if route.method:
            named.setdefault(route.key[1], set()).add(route.method)

    def used(route: Route) -> Set[str]:
        """What the frontend asks of an address, and of all that are behind it: pages/api/[...path].ts."""
        return asked.get(route.key[1], set()) | {method for path, methods in (asked.items() if route.takes_the_rest else ()) for method in methods
                                                 if takes_it((method, path), dataclasses.replace(route, method=method))}

    model.routes = [dataclasses.replace(route, method=method) for route in model.routes for method in (
        [route.method] if route.method else sorted(used(route) - named.get(route.key[1], set())) or ([] if route.key[1] in named else ["GET"]))]


def _js_hidden_routes(source: str) -> int:
    """How many routes of Express, Koa or Hono a file declares without writing the path there."""
    if not re.search(r"['\"`](?:express|hono|koa|koa-router|@koa/router|@hono/[\w-]+)['\"`/]", source):
        return 0
    return len([m for m in _EXPRESS_DYNAMIC.finditer(source)
                if m.group(1).lower() in _EXPRESS_OBJECTS or m.group(1).lower().endswith("router")]
               ) + len(re.findall(r"\b\w+\s*\.\s*openapi\s*\(", source))       # app.openapi(route, handler) of Hono


def _base_of(options: str) -> str:
    """What a client puts in front of every address, by the brackets of axios.create({ baseURL: '/api' }): /api here,
    "" for nothing, and ${baseURL} when it does not stand there."""
    given = _BASE.search(options)
    if given:
        return given.group("url")
    nothing = re.match(r"\(\s*[){]", options) and not re.search(r"\bbaseURL\b|\bprefixUrl\b|\.\.\.", options)
    named = re.search(r"\b(?:baseURL|prefixUrl)\s*:\s*([A-Za-z_$][\w$.]*)\s*(?:[,}]|\|\||\?\?|\(\s*\)|!)", options)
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
        for m in js_frameworks.IMPORTED.finditer(source):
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
        for name in modules.taken[file]:
            at = modules.inside(file, name)                      # handed on by a file in between: export { http } from './clients'
            client = own.get(at[0], {}).get(at[1]) if at and at[1] and at[1] != "axios" else exported.get(at[0]) if at else None
            if client and at[0] != file:
                names[file].setdefault(name, client)
    hooks: Dict[Tuple[str, str], Client] = {}        # function useAxiosPrivate() { ...; return axiosPrivate; }
    for file, source in sources:
        for m in _A_HOOK.finditer(source) if len(own[file]) > 2 or "axios" in source else ():
            last = re.search(r"\breturn\s+([\w$]+)\s*;?\s*\}\Z", shapes._balanced(source, m.end()))
            if last and last.group(1) in names[file]:
                hooks[file, m.group(1)] = names[file][last.group(1)]
    for file, source in sources if hooks else ():
        for m in js_frameworks.BY_A_HOOK.finditer(source):
            there = modules.inside(file, m.group(2))
            if there in hooks:
                names[file][m.group(1)] = hooks[there]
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
    settings = js_frameworks.settings(source)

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
        setting = re.match(r"\$\{([^}]*)\}(?=/)", url)        # ${API_URL}/orders: the setting says which server it is
        server = (settings.get(setting.group(1).strip()) or setting.group()) if setting else ""
        calls.append(ApiCall(method.upper(), _url_path(url), filename, _line(source, at), url, shape, base or front or server, written))

    for m in _FETCH.finditer(source):
        if any(m.start() in place for place in ways.passing_on):
            continue
        asked = shapes.arguments_of(source, m.start())
        address = shapes.address_of(asked[0] if asked else "")
        address = address if address[0] else (m.group("url"), [m.group("url")])
        options = asked[1] if len(asked) > 1 else ""
        add(shapes.method_of(options) if asked else "", address, m.start(), shapes.call_shape(source, m.start(), address[0]),
            _base_of(f"({options})") if re.search(r"\bbaseURL\b", options) else "")           # $fetch of Nuxt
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
        given = shapes.arguments_of(source, m.end()) or [""]
        asked = next((text for text in re.split(r"\s[?:]\s|&&", re.sub(r"^\(\s*\)\s*=>\s*", "", given[0])) if text.strip()[:1] in tuple("'\"`")), "").strip()
        front = js_frameworks.fetched_by(given[1].strip() if len(given) > 1 else "", ways.helpers)
        if js_frameworks.written_in(asked).startswith("/") and front is not None:
            add("GET", (js_frameworks.written_in(asked), [js_frameworks.written_in(asked)]), m.start(), base=front)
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


def _is_a_file(path: str, files: FrozenSet[str]) -> bool:
    """Whether an address is that of a file which is handed out as it is, also with a value in it: /locales/${lang}/common.json."""
    fixed = re.split(r"\$\{[^{}]*\}", path)
    if len(fixed) == 1 or len(files) > MOST_PUBLIC_FILES or not (fixed[0].strip("/") or re.search(r"\.\w{1,5}$", fixed[-1])):
        return path in files                                      # /${route} may be anything
    pattern = re.compile("[^/]+".join(re.escape(part) for part in fixed))
    return any(pattern.fullmatch(file) for file in files)


MOST_PUBLIC_FILES = 20_000


_ON_THIS_COMPUTER = re.compile(r"https?://(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|host\.docker\.internal):(\d+)")
# Where programs listen that an application often asks: Ollama, LM Studio, Elasticsearch, Qdrant, Meilisearch, Typesense, Solr, Supabase, CouchDB, LocalStack, Gradio, ComfyUI.
_OF_OTHER_PROGRAMS = {"11434", "1234", "9200", "6333", "7700", "8108", "8983", "54321", "5984", "4566", "7860", "8188", "15672", "8025", "4318", "9411"}
# app.listen(4000), const port = process.env.PORT || 4000, uvicorn.run(app, port=8000)
_LISTENS = re.compile(r"\blisten\s*\(\s*\{?\s*(?:port\s*:\s*)?(\d{2,5})\b|\bport\w*\s*(?::\s*\w+\s*)?[=:]\s*(?:\+|Number\(|parseInt\(|int\()?\s*(?:[\w$.()\[\]'\"?]{1,60}\s*(?:\|\||\?\?|,)\s*)?['\"]?(\d{2,5})\b"
                      r"|\bPORT['\"]?\s*(?:\]|\))?\s*(?:\|\||\?\?|,)\s*['\"]?(\d{2,5})\b", re.IGNORECASE)


def _settle_requests(model: AppModel) -> None:
    """Which routes the requests mean that do not say it whole, now that the routes are known: one whose method is given
    by a name, one of which only the beginning or the end stands there, one that a server in between passes on, and one
    to a server with a name of its own or named by a setting."""
    keys, calls = {r.key for r in model.routes}, []
    defined = _Known(keys)
    routes = {(r.method, _parts(r.path)) for r in model.routes}
    ends = {(method, "/" + "/".join(parts[k:])) for method, parts in routes for k in range(len(parts))}

    def answered(call: ApiCall) -> bool:
        return any((method, call.key[1]) in defined for method in ([call.method] if call.method else _ALL_METHODS))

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
    here = {base for base, (known, others) in asked.items() if base != _NO_BASE_SHOWN and len(known) > max(1, len(others))}

    # http://localhost:11434 is another program when this application listens somewhere else, and answers nothing there.
    at_port: Dict[str, List[ApiCall]] = {}
    for call in model.calls:
        port = _ON_THIS_COMPUTER.match(call.raw)
        if port and call.path:
            at_port.setdefault(port.group(1), []).append(call)
    backend = {route.file for route in model.routes}              # what this asks on the same computer is never itself
    others = {id(call) for port, there in at_port.items() if (port not in model.ports if model.ports else port in _OF_OTHER_PROGRAMS)
              and (all(call.file in backend for call in there) or not any(answered(call) or may_be(call) for call in there)) for call in there}

    # Next.js answers on its own address. What a page asks at http://localhost:8000 is another server, and no route of it was read.
    beside = bool(model.routes) and all(js_frameworks.next_address(r.file) for r in model.routes)

    for call in model.calls:
        if id(call) in others:
            model.other_servers += 1
            continue
        end = _GOES_ON.search(call.path.split("?", 1)[0])
        if end and not answered(call):
            # Nobody can tell which route it means, so what it sends is compared with none.
            shape = dataclasses.replace(call.shape, body=None, body_type="", hidden=call.shape.hidden | {"body", "query"}) if call.shape else None
            call = dataclasses.replace(call, path=call.path[:end.end()], goes_on=True, shape=shape)
        call = passed_on(call) if call.path else call
        begins = _bare(_parts(call.path + ("/{}" if call.goes_on else "")))[:1]
        address = re.split(r"[?#]", call.path)[0]
        if call.method == "GET" and (address in model.public_files or _is_a_file(address, model.public_files) and not answered(call)):
            continue
        elsewhere = (call.elsewhere or beside and re.match(r"https?://[^/]+:(?!3000(?!\d))\d+", call.raw) is not None) and call.base not in here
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
                                        ["security in the spec"] if security and {} not in security else [], shape=shape))
    unread += len(lost)
    return operations, f"an API spec of which {unread} part(s) could not be read" if unread else ""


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


# Frameworks whose handlers look like those of FastAPI, @app.get("/orders"), and read the request in another way.
_OTHER_FRAMEWORKS = {"flask", "apiflask", "flask_openapi3", "flask_smorest", "flask_restx", "quart", "sanic", "bottle", "litestar", "robyn", "aiohttp"}


def _packages(tree: ast.AST) -> Iterator[str]:
    """The packages that a file imports."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            yield from (name.name.split(".")[0] for name in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            yield node.module.split(".")[0]


def _attach_handler_data(model: AppModel, trees: List[Tuple[str, ast.AST]], dependencies: Dict[str, str], routers: Routers) -> None:
    """Follow each Python handler into the code it calls and record its data access."""
    index = data_access.index_functions(trees)
    known = py_access.application(trees, dependencies, index, _imports(trees))
    models, simple = shapes.pydantic_models(trees), shapes.simple_types(trees)
    aliases, callables = shapes.type_aliases(trees), shapes.callables(trees)
    not_fastapi = {file for file, tree in trees if _OTHER_FRAMEWORKS & set(_packages(tree))}
    by_place = {}
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                by_place[(file, node.lineno, node.name)] = node
    for route in model.routes:
        node = by_place.get((route.file, route.line, route.handler))
        if node is not None:
            route.data = data_access.handler_data(node, route.file, index)
            route.shape = None if route.file in not_fastapi else shapes.handler_shape(node, route.path, models, aliases, simple, callables, route.depends)
            _judge_python_route(route, node, known)
    _before_all(model, trees, known, routers)


_ENFORCES = re.compile(r"(?:\bfrom\s*|\brequire\(\s*|\bimport\s*)['\"]((?:@[\w-]+/)?(?:express-openapi(?:-validator)?|openapi-backend|openapi-enforcer[\w-]*|openapi-validator-middleware|exegesis[\w-]*"
                       r"|swagger-tools|swagger-express-m(?:w|iddleware)|fastify-openapi-glue|fastify-openapi[\w-]*))['\"]|^[ \t]*(?:from|import)[ \t]+(connexion|openapi_core)\b", re.MULTILINE)


def _enforcer(source: str) -> str:
    found = _ENFORCES.search(source) if "openapi" in source or "swagger" in source or "exegesis" in source or "connexion" in source else None
    return next(filter(None, found.groups())) if found else ""


# Where a view is made, and a table in the code of a migration. Their columns are not read.
_MADE = re.compile(
    r"\bCREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL|TEMP|TEMPORARY|UNLOGGED|MATERIALIZED|RECURSIVE|VIRTUAL|FOREIGN|EXTERNAL)\s+){0,3}(?:TABLE|VIEW)\s+"
    r"(?:IF\s+NOT\s+EXISTS\s+)?(?:[\"`\[]?\w+[\"`\]]?\s*\.\s*)?[\"`\[]?(\w+)"
    r"|\b(?:create_table|createTable|createTableIfNotExists|create_view|createView|createMaterializedView|(?:pg|mysql|sqlite|singlestore)(?:Table|View)|pgMaterializedView|CreateModel)"
    r"\(\s*(?:new\s+Table\(\s*\{\s*)?(?:name\s*[:=]\s*)?['\"](\w+)['\"]", re.IGNORECASE)


_ALTERS = re.compile(r"\b(?:ALTER|RENAME)\s+TABLE\b|\bsp_rename\b", re.IGNORECASE)


def _ports(source: str) -> Set[str]:
    return {port for found in _LISTENS.findall(source) for port in found if port} if "port" in source or "PORT" in source or "listen" in source else set()


def _made_in(source: str) -> Set[str]:
    return {(a or b).lower() for a, b in _MADE.findall(source)}


def build_model(root_path: str) -> AppModel:
    root = Path(root_path).resolve()
    model = AppModel(root=str(root), public_files=_public_files(root))
    written: Counter = Counter()       # (file, text) of every SQL statement in the source
    trees: List[Tuple[str, ast.AST]] = []
    sources: List[Tuple[str, str]] = []
    migrations: List[Tuple[str, List[str]]] = []        # source in Python and JavaScript that may change a table, and its texts
    for path, rel, source in _files(root, (".py",), model, lambda r: not _left_out(r)):
        if _left_out(path.relative_to(root)):
            if re.search(r"(?:^|/)(?:migrations|alembic)/", rel):
                model.also_there |= _made_in(source)
                migrations.append((source, [source] if _ALTERS.search(source) else []))
            continue
        model.also_there |= _made_in(source)
        try:
            tree = parse_python(source)
        except (SyntaxError, ValueError, RecursionError, MemoryError):   # ValueError: a null byte, before 3.12
            model.files_skipped[rel] = "could not be parsed as Python"
            continue
        model.names_read.append(rel)
        trees.append((rel, tree))
        sources.append((rel, source))
    _spell_out_dependencies(trees)
    _name_routers_of_classes(trees)
    aliases = annotated_aliases(trees)
    for (rel, source), (_, tree) in zip(sources, trees):
        model.routes += python_routes(source, rel, aliases, tree)
        # Tables created from Python, as in db.execute("CREATE TABLE ...").
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and "CREATE TABLE" in node.value.upper():
                for table in db_tables.sql_tables(node.value, rel):
                    table.line += node.lineno - 1
                    model.tables.append(table)
    places = py_routes.Places(trees, _imports(trees))
    described, no_name = db_tables.sqlalchemy_tables(trees, places.find)
    model.tables = described + model.tables + db_tables.sqlmodel_tables(trees)
    model.other_tables = "a model whose table has a name that is made when it runs" if no_name else ""
    registered, hidden_routes, read = _registered_routes(trees, places)
    model.routes += registered
    routers = apply_router_prefixes(model.routes, trees)
    prefixes, in_libraries, library_files = routers[:3]
    for (rel, tree), (_, source) in zip(trees, sources):
        paths = [path for _, _, path in _route_decorators(tree)]
        hidden_routes += [rel for path in paths if _const(path) is None]
        texts = list(data_access.texts(tree, without=prefixes + read + [path for path in paths if _const(path) is not None]))
        written.update((rel, text) for text in texts if data_access.is_sql(text))
        _note_addresses(model, rel, texts)
        migrations.append((source, texts))
        model.ports |= _ports(source)
        model.spec_enforcer = model.spec_enforcer or _enforcer(source)
    _attach_handler_data(model, trees, aliases, routers)
    types: Dict[str, Tuple[Dict[str, bool], bool]] = {}
    js_files = [(path, rel, shapes.script(source).code)
                for path, rel, source in _files(root, JS_ENDINGS, model, lambda r: not _js_test(r))]
    modules = js_frameworks.Modules((rel, source) for path, rel, source in js_files if not _js_test(path.relative_to(root)))
    js_index = js_data_access.index_functions(list(modules.sources.items()))
    clients, ways = js_clients(modules), js_frameworks.ways(modules)
    checks = js_access.Checks(modules, js_index, _is_guard)
    routers = js_frameworks.Routers(modules, checks)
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
        model.also_there |= _made_in(source)
        model.routes += js_routes(source, rel, routers.no_routers(rel).union(clients[rel]), routers.routers_in(rel)) + next_routes(rel, modules)
        model.calls += js_calls(source, rel, clients[rel], ways[rel])
        gate = js_access.gate_of(rel, source, js_index)
        model.gates += [gate] if gate else []
        actions = js_frameworks.server_actions(source)
        if actions:
            model.server_actions[rel] = actions
        hidden_routes += [rel] * _js_hidden_routes(source)
        written.update((rel, text) for text in js_data_access.statements(source))
        migrations.append((source, js_data_access.texts(source) if _ALTERS.search(source) else []))
        model.spec_enforcer = model.spec_enforcer or _enforcer(source)
        model.ports |= _ports(source)
        model.renames_fields = model.renames_fields or _RENAMES.search(source) is not None
    model.not_read = _not_read(root, [*sources, *modules.sources.items()],
                               only_next=bool(model.routes) and all(js_frameworks.next_address(r.file) for r in model.routes))
    _place_js_routes(model, routers)
    hidden_routes += routers.unseen
    _without_hono(model, modules, routers)
    model.pages = {normalize_path(address): file for address, file in js_frameworks.pages(modules.sources).items()}
    model.libraries = {**in_libraries, **js_frameworks.sent_on(modules), **routers.libraries()}
    model.not_read = sorted({*model.not_read, *library_files})
    for address, (file, folder) in js_frameworks.functions(modules).items():
        if not folder or any((root / folder / name).exists() for name in ("vercel.json", "package.json")):
            model.functions[file] = address
            model.libraries[address] = f"the function in `{file}`"
    fronts = {**{front: ("", who) for front, who in js_frameworks.proxied(modules).items()}, **_proxies(root)}
    for front, (instead, who) in fronts.items():
        if any((r.path + "/").startswith(front.rstrip("/") + "/") for r in model.routes):
            continue                                                # a proxy to the backend that is read here
        through = [call for call in model.calls if (call.path + "/").startswith(front.rstrip("/") + "/") and not call.elsewhere]
        behind = [instead + call.path[len(front.rstrip("/")):] or "/" for call in through]
        known_routes = _Known(r.key for r in model.routes)
        if any((call.method or "GET", normalize_path(path)) in known_routes for call, path in zip(through, behind)):
            for call, path in zip(through, behind):
                call.path = path                                    # /backend/orders is /orders behind the proxy
        else:
            model.libraries.setdefault(front, who)
    for front in js_frameworks.base_paths(modules):                 # /shop/api/orders is app/api/orders under basePath: '/shop'
        for call in model.calls:
            if (call.path + "/").startswith(front + "/") and not call.elsewhere:
                call.path = call.path[len(front):] or "/"
    for front in _root_paths(trees):
        for call in model.calls:
            if (call.path + "/").startswith(front.rstrip("/") + "/") and not call.elsewhere:
                call.path = call.path[len(front.rstrip("/")):] or "/"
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
            _who_checks(route, checks, js_index)
    prisma = [(rel, source) for _, rel, source in _files(root, (".prisma",), model)]
    model.names_read += [rel for rel, _ in prisma]
    model.tables += prisma_tables(prisma)
    asked_in_sql = {access.table.lower() for r in model.routes if r.data for access in r.data.accesses if access.sql}
    sql_sources = []
    in_code, in_sql = set(model.also_there), Counter()               # how often a table or a view is made under a name
    for _, rel, source in _files(root, (".sql",), model):
        model.names_read.append(rel)
        in_sql.update((a or b).lower() for a, b in _MADE.findall(db_tables.without_comments(source)))
        model.also_there |= set(in_sql)
        if any(rel.startswith(posixpath.join(posixpath.dirname(schema), "migrations", "")) for schema, _ in prisma):
            # The steps that led to schema.prisma. Only a table that is missing there and that the code asks for counts.
            model.tables += [table for table in db_tables.sql_tables(source, rel) if table.name.lower() in asked_in_sql
                             and not any(known.name.lower() == table.name.lower() for known in model.tables)]
            continue
        if db_tables.TAKES_BACK.search(rel):                        # 002_note.down.sql, rollback/002.sql
            continue
        source = db_tables.without_comments(db_tables.WAY_BACK.split(source)[0])
        # A table dropped by this file is gone, unless the file creates it again further down
        # (the usual "DROP TABLE IF EXISTS x; CREATE TABLE x" at the top of a schema).
        created_here = db_tables.sql_tables(source, rel)
        for m in re.finditer(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?[`\"\[]?([\w.]+)", source, re.IGNORECASE):
            name, drop_line = m.group(1).split(".")[-1].lower(), _line(source, m.start())
            model.tables = [t for t in model.tables if t.name.lower() != name]
            created_here = [t for t in created_here if t.name.lower() != name or t.line > drop_line]
        written.update((rel, text) for text in source.split(";") if data_access.is_sql(text))
        sql_sources.append(source)
        model.tables += created_here
    for source in sql_sources:      # a later migration may add a column or a key to a table from an earlier one
        db_tables.apply_column_changes(model.tables, source)
        db_tables.apply_sql_alterations(model.tables, source)
    renamed = Counter(old.lower() for table in model.tables for old in table.was)
    model.also_there -= {old for old, times in renamed.items() if old not in in_code and in_sql[old] <= times}
    for source, texts in migrations if model.tables else ():
        db_tables.apply_code_changes(model.tables, source, texts)
        model.other_tables = model.other_tables or db_tables.described_elsewhere(source)
    db_tables.with_inherited(model.tables)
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


@functools.lru_cache(maxsize=20_000)
def _stripped(path: str) -> str:
    return _PREFIX.sub("", path)


def _same(key: Tuple[str, str], other: Tuple[str, str]) -> bool:
    """One route, also under a common prefix such as /api or /api/v1."""
    return key == other or key[0] == other[0] and (other[1] == _stripped(key[1]) or _stripped(other[1]) in (key[1], _stripped(key[1])))


def _match(key: Tuple[str, str], keys: Iterable[Tuple[str, str]]) -> bool:
    return any(_same(key, other) for other in keys)


class _Known:
    """What `_same` finds among many routes or requests, without asking each one of them."""

    def __init__(self, keys: Iterable[Tuple[str, str]]):
        self._whole: Dict[Tuple[str, str], int] = {}
        self._short: Dict[Tuple[str, str], int] = {}
        for i, key in enumerate(keys):
            self._whole.setdefault(key, i)
            self._short.setdefault((key[0], _stripped(key[1])), i)

    def first(self, key: Tuple[str, str]) -> Optional[int]:
        short = (key[0], _stripped(key[1]))
        return min((i for i in (self._whole.get(key), self._whole.get(short), self._short.get(key), self._short.get(short)) if i is not None), default=None)

    def __contains__(self, key: object) -> bool:
        return self.first(key) is not None                                     # type: ignore[arg-type]


def _ends_like(whole: Tuple[str, ...], end: Tuple[str, ...]) -> bool:
    return len(end) <= len(whole) and all(a == b or "{}" in (a, b) for a, b in zip(whole[len(whole) - len(end):], end))


def _values_in(key: Tuple[str, str], route: Route) -> List[str]:
    """What stands in an address where this route takes a value: 7 in /orders/7 for /orders/{id}. Nothing when it does not fit."""
    if route.method != key[0] or route.front_unknown:
        return []
    asked, own = _bare(_parts(key[1])), _bare(_parts(route.path))
    if len(asked) != len(own) or not all(a == b or b == "{}" for a, b in zip(asked, own)):
        return []
    names = [re.sub(r"\W|^<\w+:|:\w+\}$", "", part) for part in route.path.split("/") if part][-len(own):]
    values = [(a, name) for a, b, name in zip(asked, own, names) if a != b]
    return [] if any(name in route.numbers and not value.isdigit() for value, name in values) else [value for value, _ in values]


# The name of a value that is never one of a few words: /orders/${order.id}, /users/${email}.
_AN_ID = re.compile(r"(?:^|[^a-z])(?:ids?|uuid|guid|pk|number|email|user_?name|token|hash|sku|isbn|date|page|index)$|(?<=[a-z])(?:Ids?|Uuid|ID|Number|Email|Token|Hash|Date)$")


def _words_for(call: ApiCall, routes: Iterable[Route]) -> List[str]:
    """The words that routes have where a request puts a value in: daily and weekly for /reports/${period}. Nothing when the
    value is an id."""
    asked = _bare(_parts(call.key[1]))
    names = [re.sub(r"\.value$|\(\)$", "", name.strip()) for name in re.findall(r"\$\{([^{}]*)\}", call.path)]
    found: Set[str] = set()
    for route in routes if names and len(names) == asked.count("{}") else ():
        own = _bare(_parts(route.path)) if route.method == call.method else ()
        if len(own) == len(asked) and all(a == b or a == "{}" for a, b in zip(asked, own)):
            values = [(name, word) for name, word in zip(names, [b for a, b in zip(asked, own) if a == "{}"]) if word != "{}"]
            if values and not any(_AN_ID.search(name) for name, _ in values):
                found.add("/".join(word for _, word in values))
    return sorted(found)


class _Fits:
    """The routes by the words of their addresses: which ones fit /reports/${period}, without a look at each of thousands."""

    def __init__(self, routes: Iterable[Route]) -> None:
        self.routes = [(_bare(_parts(route.path)), route) for route in routes]
        self.found: Dict[Tuple[int, Tuple[int, ...]], Dict[Tuple[str, ...], List[Route]]] = {}

    def of(self, call: ApiCall) -> List[Route]:
        asked = _bare(_parts(call.key[1]))
        fixed = tuple(i for i, part in enumerate(asked) if part != "{}")
        if len(fixed) == len(asked):
            return []
        if (len(asked), fixed) not in self.found:
            there = self.found[(len(asked), fixed)] = {}
            for own, route in self.routes:
                if len(own) == len(asked):
                    there.setdefault((route.method, *(own[i] for i in fixed)), []).append(route)
        return self.found[(len(asked), fixed)].get((call.method, *(asked[i] for i in fixed)), [])


def _filled_by(key: Tuple[str, str], routes: Iterable[Route]) -> Tuple[Optional[Route], List[str]]:
    """The route that answers an address with a value written in it, and those values."""
    return next(((route, values) for route in routes for values in [_values_in(key, route)] if values), (None, []))


def answers_one(key: Tuple[str, str], route: Route) -> bool:
    """Whether a route answers an address in which a number or an id is written out: GET /orders/7 goes to /orders/{id}."""
    values = _values_in(key, route)
    return takes_it(key, route) or bool(values) and all(re.fullmatch(r"\d+|[0-9a-fA-F-]{24,36}", value) for value in values)


def takes_it(key: Tuple[str, str], route: Route) -> bool:
    """Whether this route answers every address of its kind, and this is one: /api/auth/session goes to /api/auth/[...nextauth]."""
    fixed, asked = _parts(route.path)[:-1], _parts(key[1])
    return route.takes_the_rest and route.method == key[0] and len(asked) >= len(fixed) and \
        all(a == b or "{}" in (a, b) for a, b in zip(fixed, asked))


def may_take_it(key: Tuple[str, str], routes: Iterable[Route]) -> Optional[Route]:
    """A route that may answer this address: it ends the same way, and nobody can see what stands in front of it."""
    found = [r for r in routes if r.front_unknown and r.method == key[0] and _ends_like(_parts(key[1]), _parts(r.path))
             and (not r.not_mounted or _shares_a_word(_parts(key[1]), r))]
    return max(found, key=lambda r: len(_parts(r.path)), default=None)


def _shares_a_word(asked: Tuple[str, ...], route: Route) -> bool:
    """Whether an address and a forgotten route have a word in common, in the address of the route, its router or its file:
    /api/orders/7 and /:id in routes/orders.js. Else `/` and `/:id` of it would fit every address there is."""
    own = [part for part in _parts(route.path) if part != "{}"]
    if own:
        return own[-1] in asked or any(part in asked for part in own)
    words = re.findall(r"[a-z]{3,}", re.sub(r"(?<=[a-z])(?=[A-Z])", " ", f"{route.file} {route.router}").lower())
    return any(word.rstrip("s") == part.rstrip("s") for part in asked for word in words if word not in ("api", "router", "routes", "route"))


# Words of routes that exist to be called before sign-in. No access check is expected on them.
_BEFORE_SIGN_IN = re.compile(
    r"(?<![a-z])(?:log[-_ ]?(?:in|out|off)|sign[-_ ]?(?:in|up|out|on)|access[-_ ]?token|refresh[-_ ]?token|oauth2?|sso|"
    r"password[-_ ]?(?:recovery|reset)|(?:reset|forgot|forgotten|recover|lost)[-_ ]?password|(?:verify|confirm)[-_ ]?email|email[-_ ]?verification|"
    r"magic[-_ ]?link|callback)(?![a-z])(?![-_ ]?(?:logs?|attempts?|clients?|apps?|applications?|history|events?|records?|reports?|stats|settings)\b)|/auth/\{\w+\.\.\.\}", re.IGNORECASE)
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


def _in_words(name: str) -> str:
    """handleSignIn as handle Sign In."""
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", " ", name)


# POST /users/register makes an account and POST /auth/refresh renews a sign-in, while POST /devices/register and POST /reports/refresh
# do something that not everybody may do. These are the words that stand beside them in a sign-in.
_OF_A_SIGN_IN = re.compile(
    r"users?|accounts?|auth\w*|customers?|clients?|members?|admins?|owners?|students?|teachers?|patients?|doctors?|employees?|drivers?|guests?|visitors?|participants?|players?|"
    r"persons?|people|compan(?:y|ies)|organi[sz]ations?|orgs?|tenants?|vendors?|sellers?|merchants?|partners?|business(?:es)?|sessions?|tokens?|jwt|identity|identities|security|me|my|profiles?|"
    r"onboarding|credentials?|passkeys?|webauthn|public|rest|rpc|trpc|graphql|api|apis|v\d+|app|web|mobile|portal|site|server|backend|services?|admin|"
    r"handle|handler|do|perform|process|submit|new|create|start|begin|finish|complete|confirm|verify|request|resend|with|by|via|using|for|email|phone|sms|password|google|github|"
    r"facebook|apple|microsoft|oidc|saml|form|page|view|controller|action|route|endpoint|async|post|get|step|access|the|a|an", re.IGNORECASE)
_ADDS_OR_RENEWS = re.compile(r"(?<![a-z])(?:regist(?:er|ration)|refresh)(?![a-z])", re.IGNORECASE)


def _signs_up(route: Route) -> bool:
    """Whether a route registers a person or renews a sign-in, by the words that stand beside `register` and `refresh`."""
    if route.method not in ("GET", "POST", ""):
        return False                                              # DELETE /registrations/{id}
    parts = [re.findall(r"[a-z]+\d*", _in_words(part).lower()) for part in route.path.split("/") if part and part[0] not in "{:<["]
    at = next((i for i, words in enumerate(parts) if _ADDS_OR_RENEWS.search(" ".join(words))), None)
    beside = [word for words in parts[:None if at is None else at + 1] for word in words if not _ADDS_OR_RENEWS.fullmatch(word)]
    others = [word for word in beside if not _OF_A_SIGN_IN.fullmatch(word)]
    refreshes = at is not None and "refresh" in parts[at]
    if at is not None:                                            # /shop/register of an application named Shop, and not /devices/register
        return not others or not refreshes and not any(word.endswith("s") and not word.endswith("ss") or word in _THINGS for word in others)
    said = _in_words((route.handler or route.named.rpartition(".")[2])).lower()
    if not _ADDS_OR_RENEWS.search(said) or not re.fullmatch(r"[\w ]+", said):
        return False
    named = [word for word in re.findall(r"[a-z]+", said) if not _ADDS_OR_RENEWS.fullmatch(word)]
    return all(_OF_A_SIGN_IN.fullmatch(word) for word in named) and (bool(set(named) & _PEOPLE) or not others)


_THINGS = set("device vehicle car product event course tournament domain webhook plugin agent sensor machine asset item printer camera node worker pet animal property "
              "household book file image report cache feed index data dashboard stat".split())
_PEOPLE = set("user account customer client member student teacher patient doctor employee driver guest visitor participant player person company organization "
              "organisation tenant vendor seller merchant partner business token session auth".split())


def _hears_from_outside(route: Route) -> bool:
    """Whether another service calls this address to tell something: POST /webhooks/stripe, /stripe/webhooks. A list of webhooks,
    which this application calls itself, is no such address: POST /webhooks, POST /projects/{id}/webhooks."""
    parts = [part for part in re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "-", route.path).lower().split("/") if part]
    for i, part in enumerate(parts):
        if re.search(r"(?<![a-z])webhook(?![a-z])", part):
            return True
        if re.search(r"(?<![a-z])webhooks(?![a-z])", part):
            before = next((one for one in reversed(parts[:i]) if not re.fullmatch(r"api|v\d+|rest|public|internal", one)), "")
            behind = parts[i + 1] if i + 1 < len(parts) else ""
            if behind:
                return behind[0] not in "{:<[" or re.search(r"provider|source|service|token|secret|key|slug|name|type|platform|vendor|integration", behind) is not None
            return bool(before) and before[0] not in "{:<[" and not before.endswith("s") or part != "webhooks"
    return False


def open_by_design(route: Route) -> bool:
    """Whether a route is there for callers who are not signed in: sign-in itself, what another service calls, and what is
    called public. /lessons is no sso, and /cash-registers no register. Who changes a webhook or a public page has to sign in."""
    if route.method == "POST" and _hears_from_outside(route):
        return True
    if route.method in ("GET", "POST") and re.search(r"(^|/)public(/|$)", route.path, re.IGNORECASE):
        return True
    return bool(_BEFORE_SIGN_IN.search(_in_words(route.path)) or _BEFORE_SIGN_IN.search(_in_words(route.handler))
                or route.named and _BEFORE_SIGN_IN.fullmatch(_in_words(route.named.rpartition(".")[2]))) or _signs_up(route)


def sign_in_flow(route: Route) -> bool:
    """Whether another service sends the browser to this address with a GET, in the course of a sign-in."""
    return open_by_design(route) or re.search(r"(^|/)auth(/|$)|webhook", route.path, re.IGNORECASE) is not None


def how_sure(model: AppModel, route: Route) -> Tuple[str, str]:
    """How sure the source makes it that nobody checks the caller of a route without evidence, as the group of a finding, and
    what to say about it. It is a fact only when all that a request passes on its way was found and read."""
    gate = next((g for g in model.gates if js_frameworks.next_address(route.file) and g.sees(route.file, route.path)), None)
    if route.in_library:
        return "unclear", "A library answers it, and the code of that library is not in this source."
    if gate:
        return "unclear", (f"`{gate.file}` sees this request first and looks at who is calling. Check that it turns away callers who are not "
                           "signed in, also at this address.")
    if route.idle_check and route.perhaps and not route.idle_why:        # orders.save(order, user), and nobody can see what it does
        return "likely", (f"`{route.idle_check}` stands in front of it, but it lets callers through who are not signed in. Whether "
                          f"{route.perhaps} turns them away, this audit cannot tell.")
    if route.idle_check:
        return "likely", (f"`{route.idle_check}` stands in front of it, but " + (route.idle_why or (
            "it lets callers through who are not signed in, and this route does not look at what it found out")) + ".")
    unknown = route.perhaps or (
        "what stands at the place where its router is mounted, which was not found," if route.front_unknown else "")
    if unknown:
        return "likely", (f"Nothing on this route looks like an access check. {unknown[:1].upper()}{unknown[1:]} may be one, and this audit "
                          "cannot tell.")
    return "wrong_now", "No dependency, decorator or middleware on this route looks like an access check."


def who_may_answer(model: AppModel, key: Tuple[str, str]) -> str:
    """What may answer a request for which no route was found, or "" when nothing in this source can."""
    library = next((address for address in sorted(model.libraries) if (key[1] + "/").startswith(normalize_path(address).rstrip("/") + "/")), None)
    if library:
        return f"{model.libraries[library]} answers requests to {library}."
    route = may_take_it(key, model.routes)
    if route:
        return (f"`{route.method} {route.path}` in `{_where(route)}` may answer it, but this audit did not find where the router of that "
                "route is mounted.")
    filled, values = _filled_by(key, model.routes)
    if filled:
        return f"`{filled.method} {filled.path}` in `{_where(filled)}` answers it, with `{values[0]}` in the place of a value."
    not_shown = sorted(set((model.unreadable or {}).get("routes", [])))
    if not_shown:
        return f"Some routes do not say their address where they stand: {', '.join(named(not_shown))}. One of them may answer it."
    if model.not_read:
        return f"Something else answers requests here too, and this audit cannot read where: {', '.join(named(model.not_read, 3))}."
    return ""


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
        stems = {re.sub(r"_?id$", "", o, flags=re.IGNORECASE).lower() for o in owners} - {""}
        # `user` alone may be anybody: if user is None. As a part of what a row is asked for it is the owner: where: { id, user: { id: me } }
        related = stems & {name.lower() for name in access.filters}
        if owners and not any(o.lower() in mentioned for o in owners) and not ((stems - {"user"}) & mentioned) and not related:
            return table, owners[0], access
    return None


def ownership_title(route: Route, table: Table, access) -> str:
    verb = "reads" if access.kind == "read" else "changes"
    return f"{route.method} {route.path} {verb} `{table.name}` without checking who owns the row"


# Tables of the database itself, of the platform it runs on, and of the tools that change it.
_NOT_OF_THE_APP = re.compile(r"\w+\.\w|pg_|sqlite_|dual$|_*\w*migrations?$|alembic_version$|flyway_schema_history$|typeorm_metadata$", re.IGNORECASE)


def _audit_data_access(model: AppModel, add) -> None:
    """Checks that need to know what a handler reads and writes."""
    followed = [r for r in model.routes if r.data is not None]
    tables = {t.name.lower(): t for t in model.tables}
    columns_of: Dict[str, Set[str]] = {}                         # also of two databases that each have a table `users`
    for t in model.tables:
        columns_of.setdefault(t.name.lower(), set()).update(c.name.lower() for c in t.columns)
    unsure = {t.name.lower() for t in model.tables if t.unsure or not t.columns}
    at_one_place = Counter((route.file, route.line) for route in model.routes)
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
            if table is None and (access.table.lower() in model.also_there or _NOT_OF_THE_APP.match(access.table)
                                  or access.table[0] == "_" and any(t.file.endswith(".prisma") for t in model.tables)):
                continue                               # Prisma makes _OrderToTag for a relation of many to many
            if table is None:
                once("unclear" if model.other_tables else "wrong_now", f"The code uses table `{access.table}`, which the database does not define",
                     f"Reached from {name}. " + (f"Tables may also come from {model.other_tables}, which this audit does not read." if model.other_tables
                                                 else "The statement will fail when it runs, unless the table is created somewhere this audit did not read."), access)
                continue
            known = columns_of[table.name.lower()]
            if known and access.single_table:
                for column in access.columns + access.filters:
                    if column.lower() not in known and table.name.lower() in unsure:
                        once("unclear", f"The source does not show whether table `{access.table}` has a column `{column}`",
                             f"Reached from {name}. The table takes columns from a place that this audit could not read.", access)
                    elif column.lower() not in known:
                        once("wrong_now",
                             f"The code uses column `{access.table}.{column}`, which the table does not have",
                             f"Reached from {name}. The statement will fail when it runs.", access)

        # A read that also writes.
        # A handler that also serves POST usually writes only on the POST branch.
        shares_handler = at_one_place[route.file, route.line] > 1
        # A sign-in through another service comes back with a GET.
        if route.method == "GET" and not shares_handler and not sign_in_flow(route):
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
            if table.name.lower() not in touched and not table.name.startswith("_") and not table.links:
                add("unclear", f"No route reads or writes table `{table.name}`",
                    "It may be used by code this audit did not follow, or it may be unused.", _where(table))


UNCALLED = "Nothing in the frontend calls"
MANY_UNCALLED = "backend routes are not called by any frontend request this audit could read"


def uncalled_routes(model: AppModel) -> List[Route]:
    """The backend routes that no frontend request asks for, as far as the audit could read them."""
    asked: Dict[str, Set[Tuple[str, str]]] = {}                # by the method, for large applications
    for call in model.calls:
        for method in ([call.method] if call.method else _ALL_METHODS) if call.path else ():
            asked.setdefault(method, set()).add((method, call.key[1]))
    known = _Known(key for keys in asked.values() for key in keys)
    fits = _Fits(model.routes)
    by_a_word = {id(route) for call in model.calls if call.path for route in fits.of(call) if _words_for(call, [route])}
    return [r for r in model.routes for keys in [asked.get(r.method, set())]
            if r.key not in known and not OPERATIONAL.match(normalize_path(r.path))
            and not r.takes_the_rest                         # called by the library it belongs to
            and not any(_values_in(key, r) for key in keys)
            and id(r) not in by_a_word
            and not (r.front_unknown and any(_ends_like(_parts(p), _parts(r.path)) for _, p in keys))]


# Packages and functions that write every name in a body in another way.
_RENAMES = re.compile(r"['\"](?:humps|camelcase-keys|snakecase-keys|decamelize-keys(?:-deep)?|axios-case-converter|ts-case-convert|change-case-object|snake-camel|snakeize|camelize(?:-ts)?)['\"]"
                      r"|(?<![\w$])(?:to|as|keysTo|convert\w{0,20}?To|deep\w{0,12}|camel(?:Case)?To)_?[sS]nake(?:_?[cC]ase)?(?:Keys|Deep|Object|Body|Data)?\s*(?:=|\()")


def _audit_shapes(model: AppModel, add) -> None:
    """Request bodies, query parameters and responses, compared between the layers."""
    known = _Known(route.key for route in model.routes)
    for op in model.spec_operations:
        at = known.first(op.key)
        route = None if at is None else model.routes[at]
        if route is not None and route.shape is not None and op.shape is not None:
            name = f"{route.method} {route.path}"
            for f in shapes.compare_spec_to_backend(name, op.shape, route.shape, _where(route)):
                add(f.group, f.title, f.detail, f.where, relies_on=rests_on(route) + f.sides(name, "spec"))
    seen: Set[Tuple[str, str]] = set()
    for call in model.calls:
        if not call.path or call.shape is None:
            continue
        at = known.first(call.key)
        route = None if at is None else model.routes[at]
        if route is None or route.shape is None:
            continue
        name = f"{route.method} {route.path}"
        sent = shapes.as_the_backend_writes(call.shape, route.shape) if model.renames_fields else call.shape
        for f in shapes.compare_frontend_to_backend(name, sent, route.shape, _where(call)):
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

    by_key: Dict[Tuple[str, str], List[Route]] = {}
    for route in model.routes:
        by_key.setdefault(route.key, []).append(route)
    route_keys = set(by_key)
    known_routes, spec_keys = _Known(route_keys), _Known(o.key for o in model.spec_operations)

    # Frontend against backend.
    if model.routes and model.calls:
        fits = _Fits(model.routes)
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
            answering = by_key.get(call.key, [])
            if answering and all(r.not_mounted for r in answering):
                not_mounted(call, answering[0])
                continue
            if call.method and call.key not in known_routes and not any(takes_it(call.key, r) for r in model.routes) \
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
                words = _words_for(call, fits.of(call))
                if words:
                    add("unclear", f"The source does not show which route answers {call.method} {_show(call.path)}",
                        f"The frontend calls it, and a part of the address is put in when it runs. The backend has routes for {', '.join(named([f'`{word}`' for word in words]))} "
                        "there. Check that it is always one of these.", _where(call), relies_on=[f"call {call.method} {_show(call.path)}"])
                    continue
                not_shown = sorted(set((model.unreadable or {}).get("routes", [])))
                if not_shown:
                    add("unclear", f"The source does not show which route answers {call.method} {_show(call.path)}",
                        f"The frontend calls it. Some routes do not say their address where they stand: {', '.join(named(not_shown))}. One of "
                        "them may answer it.", _where(call), relies_on=[f"call {call.method} {_show(call.path)}"])
                    continue
                page = model.pages.get(call.key[1]) if call.method == "GET" else None
                if page == "":
                    continue                                       # /sitemap.xml is made by app/sitemap.ts
                if page:
                    add("likely", f"The frontend calls GET {_show(call.path)}, which is a page and no route for data",
                        f"`{page}` answers it with a page to look at. If the code expects data, this request does not give it.",
                        _where(call), relies_on=[f"call {call.method} {_show(call.path)}"])
                    continue
                other = sorted(m for m, p in route_keys if _match((m, call.key[1]), {(m, p)}))
                hint = f" The backend defines {', '.join(other)} for that path." if other else ""
                beside = f" Something else answers requests here too, and this audit cannot read where: {', '.join(named(model.not_read, 3))}." \
                    if model.not_read and not other else ""
                add("likely" if beside else "wrong_now", f"The frontend calls {call.method} {_show(call.path)}, which no backend route defines",
                    ("If nothing else answers it, a user action that makes this request will fail." if beside else
                     "A user action that makes this request will fail.") + hint + beside, _where(call),
                    check="exists", method=call.method, path=_show(call.path),
                    relies_on=[f"call {call.method} {_show(call.path)}"])

    # Spec against backend.
    if model.spec_operations and model.routes:
        described = {op.file for op in model.spec_operations if op.key in known_routes or any(takes_it(op.key, r) for r in model.routes)}
        for file in sorted({op.file for op in model.spec_operations} - described):
            add("unclear", f"No route of this source is in the API spec `{file}`",
                "It may describe another backend, as a spec does that is only kept to make types from. So it was not compared.", file)
        for op in model.spec_operations:
            if op.file not in described or op.key in known_routes or any(takes_it(op.key, r) for r in model.routes):
                continue
            other = who_may_answer(model, op.key)
            if other:
                add("unclear", f"The source does not show which route answers {op.method} {op.path}", f"The API spec documents it. {other}",
                    op.file, relies_on=[f"operation {op.method} {op.path}"])
            else:
                add("wrong_now", f"The API spec documents {op.method} {op.path}, which the backend does not implement",
                    "Anyone building against the spec will call something that is not there.", op.file,
                    check="exists", method=op.method, path=op.path, relies_on=[f"operation {op.method} {op.path}"])
        for route in model.routes if described else []:
            if route.key not in spec_keys and not route.takes_the_rest and not route.front_unknown:
                add("likely", f"{route.method} {route.path} is not in the API spec",
                    "An undocumented route is easy to change or break without anyone noticing.", _where(route),
                    relies_on=rests_on(route))

    # Routes that change data with no sign of an access check.
    public: List[str] = []
    behind: List[Route] = []      # a file that sees every request first may check them
    for route in model.routes:
        if route.method in MUTATING and not route.auth_evidence and not route.in_library:
            if open_by_design(route):
                public.append(f"{route.method} {route.path}")
                continue
            if js_frameworks.next_address(route.file) and any(gate.sees(route.file, route.path) for gate in model.gates):
                behind.append(route)
                continue
            group, why = how_sure(model, route)
            documented = [o for o in model.spec_operations if o.key == route.key and o.auth_evidence]
            if documented and model.spec_enforcer:
                add("unclear", f"The source does not show what checks {route.method} {route.path}",
                    f"The spec says that it needs authentication, and `{model.spec_enforcer}` reads the spec. Check that it turns away callers who are not signed in.",
                    _where(route), check="refuses_anonymous", method=route.method, path=route.path, relies_on=rests_on(route))
            elif documented:
                add(group, f"The spec says {route.method} {route.path} needs authentication, but the code shows no check",
                    why, _where(route),
                    check="refuses_anonymous", method=route.method, path=route.path, relies_on=rests_on(route))
            else:
                add("likely", f"{route.method} {route.path} changes data and shows no access check",
                    why + (" It may be applied somewhere this audit cannot see, such as a gateway." if group == "wrong_now" else ""),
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
        "backends are read as text: Prisma calls and SQL strings are found, and the names in a Prisma call are not compared with the schema.",
        "Request and response shapes that the source does not state: bodies passed as a variable, "
        "handlers other than FastAPI with Pydantic models, field types, and what the frontend reads "
        "from a response.",
        "The running application: nothing was started, called or queried.",
        "Requirements: none were given. Pass --requirements to check the code against them.",
        "Access checks applied by a gateway or another server in front of this one, or in languages other than Python and JavaScript/TypeScript.",
        "Frontend requests made in a way other than fetch, axios, ky, or a function of this project around one of them.",
    ]
    for file, count in sorted(model.server_actions.items()):
        report.not_examined.append(f"Server actions of Next.js: {count} function(s) in `{file}` are called without an address.")
    for file, address in sorted(model.functions.items()):
        report.not_examined.append(f"The function in `{file}`, which answers {address}: who may call it, and what it does.")
    for address, who in sorted((address, who) for address, who in model.libraries.items() if address not in model.functions.values()):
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
        lines += [f"- {safe(line)}" for line in named(m.unread())] + [""]
    if m.not_compared():
        lines += [f"**{NO_ROUTE}. This is not a pass.** This audit reads the routes of FastAPI, Flask, Express, Koa, Hono and Next.js.", ""]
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
            lines.append("| " + " | ".join(safe(cell).replace("|", "\\|") for cell in (
                row.id, row.linked_to or "nothing", row.checked or "nothing", row.result)) + " |")
        lines.append("")
    if report.policy is not None:
        import permissions

        lines += permissions.table_markdown(m, report.policy)
    for key, title, meaning in _GROUPS:
        items = report.of(key)
        lines += [f"## {title} ({len(items)})", "", meaning, ""]
        for f in items:
            lines += [f"- **{safe(f.title)}**", f"  {safe(f.detail)} {safe(f'`{f.where}`')}"]
        if not items:
            lines.append("- None found.")
        lines.append("")
    lines += ["## Not examined", ""] + [f"- {safe(item)}" for item in report.not_examined] + [""]
    return "\n".join(lines).rstrip() + "\n"
