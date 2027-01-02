"""
data_access.py — what each backend handler reads and writes.

Stage 4 of docs/ROADMAP.md, second step. For a Python handler it follows the function, and
the project functions it calls, and collects the SQL statements and SQLAlchemy calls it
finds: which table, read or write, which columns the statement filters on, and whether the
SQL text is built by inserting values into it.

It reads source. It does not run anything, and it sees only statements written as text or
as direct ORM calls. A query assembled across several variables is missed, and that is
reported as "not examined", never as "clean".
"""

from __future__ import annotations

import ast
import functools
import hashlib
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, Iterator, List, Optional, Set, Tuple

MAX_DEPTH = 4
GUARD = "(a call that looks like a permission check)"
# Functions whose name says they decide whether the caller may proceed.
GUARD_CALL = re.compile(r"owner|permission|authori[sz]e|allowed|can_|\bcan(?-i:[A-Z])|has_?access|check_?access|ensure_|forbid", re.IGNORECASE)

_INTO = r"(?:INSERT(?:\s+OR\s+\w+|\s+IGNORE)?|REPLACE)\s+INTO\b"
_CTE = r"[\"`]?(\w+)[\"`]?\s*(?:\([^()]*\)\s*)?AS\s*(?:(?:NOT\s+)?MATERIALIZED\s*)?\("      # WITH mine AS (SELECT ...)
_SQL_START = (r"^\s*(SELECT\b.+?\bFROM\b|" + _INTO + r"|UPDATE\s+(?:ONLY\s+)?[\w.\"`]+(?:\s+(?:AS\s+)?\w+)?\s+SET\b"
              r"|DELETE\s+FROM\b|WITH\s+(?:RECURSIVE\s+)?" + _CTE + ")")
# Text counts as SQL when its keywords are in capitals, or (any case) when it is handed
# straight to a call that runs SQL. "Select a file from the list" is neither.
_IS_SQL = re.compile(_SQL_START, re.DOTALL)
_IS_SQL_ANY_CASE = re.compile(_SQL_START, re.IGNORECASE | re.DOTALL)
_SQL_WORD = re.compile(r"\s*(?:\Z|(?:SELECT|INSERT|REPLACE|UPDATE|DELETE|WITH)\b)", re.IGNORECASE)
_RUNS_SQL = {"execute", "executemany", "executescript", "text", "fetch", "fetchrow", "fetchval",
             "fetch_all", "fetch_one", "read_sql", "read_sql_query", "raw", "exec_driver_sql"}
# Statements that touch no row of a table by themselves. Running one hides nothing.
_TOUCHES_NO_ROW = re.compile(
    r"\s*(?:BEGIN|START|COMMIT|END|ROLLBACK|SAVEPOINT|RELEASE|PRAGMA|SET|RESET|SHOW|USE|VACUUM|ANALYZE|REINDEX|LOCK|LISTEN|"
    r"NOTIFY|CREATE|ALTER|DROP|GRANT|REVOKE|COMMENT|ATTACH|DETACH|SELECT(?!.*\bFROM\b))\b", re.IGNORECASE | re.DOTALL)
# What a statement says beside its commands: 'removed from cart', -- taken from the old list
_ASIDE = re.compile(r"'(?:[^'\\]|\\.|'')*'|--[^\n]*|/\*.*?\*/", re.DOTALL)
_SCHEMA = r"(?:[\"`\[]?\w+[\"`\]]?\s*\.\s*)"                                # public. or "public".
_IDENT = r"[\"`\[]?([A-Za-z_][\w$]*)[\"`\]]?"
_INSERT = re.compile(_INTO + r"\s*" + _SCHEMA + "{0,2}" + _IDENT + r"\s*(?:\(([^)]*)\))?", re.IGNORECASE)
_UPDATE = re.compile(r"UPDATE\s+(?:ONLY\s+)?" + _SCHEMA + "{0,2}" + _IDENT + r"(?:\s+(?:AS\s+)?\w+)?\s+SET\b(.*?)(?:\bWHERE\b(.*))?$",
                     re.IGNORECASE | re.DOTALL)
_DELETE = re.compile(r"DELETE\s+FROM\s+(?:ONLY\s+)?" + _SCHEMA + "{0,2}" + _IDENT + r"(?:.*?\bWHERE\b(.*))?$", re.IGNORECASE | re.DOTALL)
_WHERE = re.compile(r"\bWHERE\b(.*?)(?:\bGROUP\s+BY\b|\bORDER\s+BY\b|\bLIMIT\b|\bRETURNING\b|$)", re.IGNORECASE | re.DOTALL)
# o.user_id =, "userId" =, created_at::date >=. Not :limit >=, which is a value.
_COMPARED = re.compile(r"(?<![\w.:@$\"`])" + _SCHEMA + "{0,3}" + _IDENT + r"(?:::\w+)?\s*(?:=|!=|<>|<=|>=|<|>|(?:\bNOT\s+)?\b(?:IN|I?LIKE|IS|BETWEEN)\b)", re.IGNORECASE)
# Words that stand where a column may stand: commands, values, and what a database adds to every row by itself.
_SQL_WORDS = set("and or not null true false where select from set in is like case when then else end any all some exists between by having on as "
                 "current_date current_time current_timestamp localtime localtimestamp nocase binary ctid xmin xmax oid rowid rownum".split())

# Calls that run a statement, and the ORM's own words for building one: db.execute(select(Item)).
_RUNS_STATEMENT = _RUNS_SQL - {"text", "fetch", "raw"}
_BUILDS_STATEMENT = {"select", "insert", "update", "delete", "query", "select_from"}

# What a project calls the thing that asks for the rows of a table: orderRepository, OrderModel.
_KEEPERS = ("", "model", "table", "repo", "repository", "dao", "store", "entity", "collection", "schema", "manager", "service")
# url_for("orders"), render("orders"): the name of a page.
PAGES = {"url_for", "redirect", "render", "render_template", "reverse"}

_ORM_READ = {"query", "select", "select_from", "get", "scalars", "get_or_404"}
_ORM_WRITE = {"add", "merge", "insert", "update", "delete", "add_all"}


@dataclass
class DataAccess:
    kind: str                 # read | write
    table: str                # table name, or a model class name until resolved
    file: str
    line: int
    filters: List[str] = field(default_factory=list)   # columns the statement filters on
    columns: List[str] = field(default_factory=list)   # columns the statement writes
    built_from_values: bool = False                    # SQL text assembled with values
    inserted: List[str] = field(default_factory=list)  # names inserted into the text
    from_parameter: bool = False                       # one of them is a parameter of the function
    sql: bool = True                                   # False for ORM calls
    single_table: bool = True
    statement: str = ""                                # mark() of the SQL text, "" for ORM calls


@dataclass
class HandlerData:
    accesses: List[DataAccess] = field(default_factory=list)
    names: Set[str] = field(default_factory=set)       # every name the handler's code mentions
    # Names the code compares or filters on: `item.owner_id != user.id`, `WHERE owner_id = ?`.
    # A column that is only selected or assigned has not been checked.
    checked: Set[str] = field(default_factory=set)
    functions_followed: int = 0
    # Places, as (file, line), where the database is asked something this reader could not follow: the
    # statement or a part of it is kept elsewhere, two functions share the name that is called, or it is too many
    # calls away.
    unreadable: Set[Tuple[str, int]] = field(default_factory=set)
    words: Set[str] = field(default_factory=set)       # the names in the code itself, and texts of one word

    def speaks_of(self, table: str) -> bool:
        """Whether the code names this table or its model: orders, Order, orderRepository, knex("orders")."""
        whole, said = table.lower().replace("_", ""), {word.lower().replace("_", "") for word in self.words}
        one = {re.sub(ending, "", whole) for ending in ("s$", "es$")} | {re.sub("ies$", "y", whole), whole, whole + "s"}
        return any(name + kind in said for name in one for kind in _KEEPERS)


# ── SQL text ──────────────────────────────────────────────────────────────────


def mark(text: str) -> str:
    """A short name for one statement, the same however it is spaced and with or without its last `;`."""
    even = " ".join(text.split()).rstrip("; ")
    return "sql " + hashlib.sha256(even.encode("utf-8", "replace")).hexdigest()[:16]


def is_sql(text: str) -> bool:
    return bool(_IS_SQL_ANY_CASE.match(text))


# Where a value stands in a statement. A piece that is put in anywhere else can name a column: WHERE {}, SELECT {}.
_VALUES = re.compile(r"\b(?:IN|VALUES)\s*\((?:[^()]|\((?![^()]*\bSELECT\b)[^()]*\))*\)|(?:[=<>|(]|\bBETWEEN\s+\S+\s+AND\b|\b(?:I?LIKE|LIMIT|OFFSET|BETWEEN)\b)\s*['\"%$:]*\{\}",
                     re.IGNORECASE)


def is_open(statement: str) -> bool:
    """Whether a part of a statement that can name a column is only put in when it runs, as {} shows it."""
    return "{}" in _VALUES.sub(" ", statement)


def _compared(clause: str) -> List[str]:
    found = []
    for name in _COMPARED.findall(clause or ""):
        if name.lower() not in _SQL_WORDS and name not in found:
            found.append(name)
    return found


def _parts_of_with(flat: str) -> Tuple[Set[str], List[str]]:
    """WITH mine AS (SELECT ...) SELECT ...: the names it gives, and every statement in it."""
    names, statements, at = set(), [], re.match(r"WITH\s+(?:RECURSIVE\s+)?", flat, re.IGNORECASE).end()  # type: ignore[union-attr]
    while True:
        head = re.compile(_CTE, re.IGNORECASE).match(flat, at)
        if head is None:
            break
        depth, end = 1, head.end()
        while depth and end < len(flat):
            depth += (flat[end] == "(") - (flat[end] == ")")
            end += 1
        names.add(head.group(1).lower())
        statements.append(flat[head.end():end - 1].strip())
        at = re.compile(r"\s*,?\s*").match(flat, end).end()                                      # type: ignore[union-attr]
    return names, statements + [flat[at:]]


_WORD_OF_SQL = re.compile(r"\"[^\"]*\"|`[^`]*`|\[\w+\]|[A-Za-z_][\w$]*|\d[\w.]*|\S")
_TAKES_FROM = {"EXTRACT", "TRIM", "SUBSTRING", "OVERLAY"}         # EXTRACT(MONTH FROM created_at): no table stands there
_ENDS_TABLES = {"WHERE", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "FETCH", "FOR", "WINDOW", "UNION", "INTERSECT", "EXCEPT", "SET", "SELECT", "RETURNING"}
# Schemas of the database itself and of the platform it runs on. Their tables keep the name of the schema: auth.users.
_OWN_SCHEMAS = {"information_schema", "pg_catalog", "performance_schema", "mysql", "sys", "auth", "storage", "cron", "vault"}


def _table_at(words: List[str], at: int) -> Tuple[str, int]:
    """The table that is named here and where the words go on. "" for a query in brackets and a function, such as unnest(...)."""
    while words[at:at + 1] and words[at].upper() in ("ONLY", "LATERAL"):
        at += 1
    name: List[str] = []
    while words[at:at + 1] and re.match(r"[\"`\[]?[A-Za-z_]", words[at]):
        name.append(words[at].strip('"`[]'))
        at += 1
        if words[at:at + 1] != ["."]:
            break
        at += 1
    if not name or words[at:at + 1] == ["("]:
        return "", at
    return ".".join(name[-2:] if name[-2:-1] and name[-2].lower() in _OWN_SCHEMAS else name[-1:]), at


def _tables(flat: str) -> List[str]:
    """What a statement reads from, in order: the tables behind FROM and JOIN, and "" for anything else that gives rows."""
    words, found, at = _WORD_OF_SQL.findall(flat), [], 0
    brackets = [["", ""]]                              # for each that is open: the word in front of it, and "," while a list of tables goes on in it
    while at < len(words):
        word, before = words[at].upper(), words[at - 1].upper() if at else ""
        at += 1
        if word == "(":
            brackets.append([before, ""])
        elif word == ")":
            if len(brackets) > 1:
                brackets.pop()
        elif word in _ENDS_TABLES:
            brackets[-1][1] = ""
        elif word == "JOIN" or word == brackets[-1][1] or word == "USING" and words[at:at + 1] != ["("] \
                or word == "FROM" and brackets[-1][0] not in _TAKES_FROM and before != "DISTINCT":
            table, at = _table_at(words, at)
            found.append(table)
            brackets[-1][1] = ","
    return found


def _behind(flat: str, table: "re.Match[str]") -> str:
    """The statement behind the name of the table that it changes, and behind the quote that ends this name."""
    return flat[table.end(1):].lstrip("\"`]")


def _also_read(flat: str, table: "re.Match[str]", file: str, line: int, built: bool) -> List[DataAccess]:
    """The other tables of a statement that changes one: INSERT ... SELECT, UPDATE ... FROM, and a query in brackets."""
    return [DataAccess("read", name, file, line, built_from_values=built, single_table=False)
            for name in dict.fromkeys(_tables(_behind(flat, table))) if name]


def parse_sql(text: str, file: str = "", line: int = 0, built: bool = False) -> List[DataAccess]:
    """The tables one SQL statement touches. Empty when the text is not SQL."""
    if not _IS_SQL_ANY_CASE.match(text):
        return []
    flat = " ".join(_ASIDE.sub(lambda m: "''" if m.group()[0] == "'" else " ", text).split())
    head = flat.split(None, 1)[0].upper()
    if head == "WITH":
        names, statements = _parts_of_with(flat)
        return [access for statement in statements for access in parse_sql(statement, file, line, built)
                if access.table.lower() not in names]
    if head in ("INSERT", "REPLACE"):
        m = _INSERT.search(flat)
        if not m:
            return []
        columns = [c for c in (part.strip(' "`[]') for part in (m.group(2) or "").split(",")) if re.fullmatch(r"[A-Za-z_][\w$]*", c)]
        return [DataAccess("write", m.group(1), file, line, columns=columns, built_from_values=built)] + _also_read(flat, m, file, line, built)
    if head == "UPDATE":
        m = _UPDATE.search(flat)
        if not m:
            return []
        # UPDATE o SET ... FROM orders o: the name of the table stands behind FROM.
        meant = re.search(r"\b(?:FROM|JOIN)\s+" + _SCHEMA + "{0,2}" + _IDENT + r"\s+(?:AS\s+)?" + re.escape(m.group(1)) + r"\b", _behind(flat, m), re.IGNORECASE)
        return [DataAccess("write", meant.group(1) if meant else m.group(1), file, line, filters=_compared(m.group(3)),
                           columns=_compared(m.group(2)), built_from_values=built, single_table=not _tables(_behind(flat, m)))] + _also_read(flat, m, file, line, built)
    if head == "DELETE":
        m = _DELETE.search(flat)
        if not m:
            return []
        return [DataAccess("write", m.group(1), file, line, filters=_compared(m.group(2)),
                           built_from_values=built, single_table=not _tables(_behind(flat, m)))] + _also_read(flat, m, file, line, built)
    tables = list(dict.fromkeys(_tables(flat)))
    where = _WHERE.search(flat)
    filters = _compared(where.group(1)) if where else []
    renamed = {name.lower() for name in re.findall(r"\bAS\s+[\"`\[]?(\w+)", flat, re.IGNORECASE)}      # SQLite: SELECT lower(name) AS n ... WHERE n = ?
    single = len(tables) == 1 and not any(name.lower() in renamed for name in filters)
    return [DataAccess("read", t, file, line, filters=list(filters), built_from_values=built, single_table=single) for t in tables if t]


def _piece(node: ast.AST) -> Optional[Tuple[str, List[ast.AST]]]:
    """A text with {} where a value is inserted, and those values. None for anything but a text."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value, []
    if isinstance(node, ast.JoinedStr):
        fixed = [isinstance(part, ast.Constant) and isinstance(part.value, str) for part in node.values]
        return ("".join(part.value if known else "{}" for part, known in zip(node.values, fixed)),    # type: ignore[attr-defined]
                [part for part, known in zip(node.values, fixed) if not known])
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        inner = _piece(node.func.value)
        return (inner[0], inner[1] + list(node.args) + [k.value for k in node.keywords]) if inner else None
    return None


def _joined(node: ast.AST) -> List[Tuple[ast.AST, bool]]:
    """What an expression joins with + and %, in order, each with whether + stands before it. A long sum is not
    a deep one: it is taken apart without calling this again for every piece."""
    pieces = []
    while isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        pieces.append((node.right, isinstance(node.op, ast.Add)))
        node = node.left
    return [(node, True), *reversed(pieces)]


def _sql_text(node: ast.AST, any_case: bool = False) -> Optional[Tuple[str, bool, List[ast.AST]]]:
    """(text, built from values, the values) when this expression is SQL text, else None."""
    if not isinstance(node, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call)):
        return None
    if not hasattr(node, "sql_text"):          # it is asked for several times, and again for every part of a sum
        node.sql_text = _put_together(node)    # type: ignore[attr-defined]
    whole = node.sql_text                      # type: ignore[attr-defined]
    return whole if whole and (any_case or _IS_SQL.match(whole[0])) else None


def _put_together(node: ast.AST) -> Optional[Tuple[str, bool, List[ast.AST]]]:
    pieces = _joined(node)
    first = _piece(pieces[0][0])
    text, built, inserted = [], False, []
    for part, joined in pieces if first and _SQL_WORD.match(first[0]) else []:
        piece = _piece(part) if joined else None
        text.append(piece[0] if piece else " {}")
        built = built or piece is None or bool(piece[1])
        inserted += piece[1] if piece else [part]
    whole = "".join(text)
    if _IS_SQL_ANY_CASE.match(whole):
        return whole, built, inserted
    while isinstance(node, ast.BinOp):         # then nor is the beginning of it
        node = node.left
        node.sql_text = None                   # type: ignore[attr-defined]
    return None


def texts(tree: ast.AST, without: Iterable[ast.AST] = ()) -> Iterator[str]:
    """Every text in Python source, with {} where a value is inserted. A statement put together from
    several pieces is one text, the same one that is read when a handler runs it."""
    stack, left_out = [tree], {id(node) for node in without}
    while stack:
        node = stack.pop()
        if id(node) in left_out:
            continue
        sql = _sql_text(node, any_case=True)
        piece = None if sql or isinstance(node, ast.Call) else _piece(node)
        if sql is not None or piece is not None:
            yield (sql or piece)[0]            # type: ignore[index]
            stack += (sql or piece)[-1]        # type: ignore[index]
        elif isinstance(node, ast.BinOp):
            stack += [part for part, _ in _joined(node)] if isinstance(node.op, (ast.Add, ast.Mod)) else [node.left, node.right]
        else:
            stack.extend(ast.iter_child_nodes(node))


# ── Following a handler ───────────────────────────────────────────────────────


def _last(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return ""


class FunctionIndex(Dict[str, List[Tuple[str, ast.AST]]]):
    """Every function and method in the project, by name."""

    @functools.cached_property
    def asking(self) -> Set[str]:
        """The names of functions that ask the database something, themselves or through one they call."""
        callers: Dict[str, Set[str]] = {}
        found: List[str] = []
        for name, functions in self.items():
            for _, func in functions:
                variables = _model_variables(func)
                for node in ast.walk(func):
                    if _sql_text(node) is not None or (isinstance(node, ast.Call) and (
                            _runs_statement(node) or _orm_accesses(node, "", variables)
                            or (isinstance(node.func, ast.Name) and node.func.id in _BUILDS_STATEMENT))):
                        found.append(name)
                    elif isinstance(node, ast.Call):
                        callers.setdefault(_last(node.func), set()).add(name)
        asking: Set[str] = set()
        while found:
            name = found.pop()
            if name not in asking:
                asking.add(name)
                found += callers.get(name, ())
        return asking


def index_functions(trees: Iterable[Tuple[str, ast.AST]]) -> FunctionIndex:
    index = FunctionIndex()
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                index.setdefault(node.name, []).append((file, node))
    return index


_ONE_ROW = {"first", "one", "one_or_none", "scalar", "scalar_one", "scalar_one_or_none", "first_or_404", "one_or_404"}


def _row_of(call: ast.Call, assigned: Dict[str, List[ast.AST]]) -> str:
    """The model class of the one row that a query gives: session.exec(select(Item).where(...)).first() → Item."""
    node: ast.AST = call
    seen = set()
    while True:
        if isinstance(node, ast.Call):
            name = _last(node.func)
            if name in ("select", "query") and node.args:
                model = _last(node.args[0])
                return model if len(node.args) == 1 and model[:1].isupper() else ""
            runs = name in ("exec", "execute", "scalars", "scalar") and node.args
            node = node.args[0] if runs else node.func
        elif isinstance(node, (ast.Attribute, ast.Await)):
            node = node.value
        elif isinstance(node, ast.Name) and node.id not in seen and len(assigned.get(node.id, [])) == 1:
            seen.add(node.id)                                    # statement = select(Item).where(...)
            node = assigned[node.id][0]
        else:
            return ""


def _model_variables(func: ast.AST) -> Dict[str, str]:
    """Variables in a function that hold a model instance: item = Item(...), item = session.get(Item, id)."""
    found: Dict[str, str] = {}
    assigned: Dict[str, List[ast.AST]] = {}
    args = getattr(func, "args", None)
    for arg in (args.posonlyargs + args.args + args.kwonlyargs) if args else []:
        name = _last(arg.annotation) if arg.annotation is not None else ""
        if name[:1].isupper():
            found[arg.arg] = name                                # item: Item, current_user: CurrentUser
    given = [n for n in _walk_own(func) if isinstance(n, ast.Assign) and len(n.targets) == 1 and isinstance(n.targets[0], ast.Name)]
    for node in given:
        assigned.setdefault(node.targets[0].id, []).append(node.value)
    for node in given:
        value = node.value.value if isinstance(node.value, ast.Await) else node.value
        if not isinstance(value, ast.Call):
            continue
        cls = ""
        if isinstance(value.func, ast.Name) and value.func.id[:1].isupper():
            cls = value.func.id                                  # Item(...)
        elif isinstance(value.func, ast.Attribute):
            owner = _last(value.func.value)
            if owner[:1].isupper():
                cls = owner                                      # Item.model_validate(...)
            elif value.func.attr in ("get", "get_or_404", "merge") and value.args:
                first = _last(value.args[0])
                cls = first if first[:1].isupper() else _queried(value)      # session.get(Item, id), Item.query.get(id)
            elif value.func.attr in _ONE_ROW:
                cls = _queried(value) or _row_of(value, assigned)
        if cls:
            found[node.targets[0].id] = cls
    return found


def _queried(node: ast.AST) -> str:
    """The model class a query starts from: Order.query.filter_by(id=1) → Order."""
    while isinstance(node, (ast.Call, ast.Attribute)):
        if isinstance(node, ast.Attribute) and node.attr == "query" and _last(node.value)[:1].isupper():
            return _last(node.value)
        node = node.func if isinstance(node, ast.Call) else node.value
    return ""


def _orm_accesses(call: ast.Call, file: str, variables: Optional[Dict[str, str]] = None) -> List[DataAccess]:
    method = _last(call.func)
    out = []
    if isinstance(call.func, ast.Attribute) and _queried(call.func.value):          # Order.query.get(id)
        model, start = _queried(call.func.value), call.func.value
        if method in ("update", "delete"):
            out.append(DataAccess("write", model, file, call.lineno, sql=False))
        elif isinstance(start, ast.Attribute) and start.attr == "query":            # once for the whole chain
            out.append(DataAccess("read", model, file, call.lineno, sql=False))
    if method in _ORM_READ or method in _ORM_WRITE:
        kind = "write" if method in _ORM_WRITE else "read"
        for arg in call.args:
            target = arg.func if (isinstance(arg, ast.Call) and method in ("add", "merge")) else arg
            name = _last(target) if isinstance(target, (ast.Name, ast.Attribute)) else ""
            if method in ("add", "delete", "merge", "refresh") and isinstance(target, ast.Name) and variables:
                name = variables.get(name, name)                 # session.add(item) where item is an Item
            if name[:1].isupper():   # a model class by convention
                out.append(DataAccess(kind, name, file, call.lineno, sql=False))
    return out


def _runs_statement(call: ast.Call) -> bool:
    """True for db.execute(...) and conn.fetch(...). A fetch(...) that is called on nothing may be anything."""
    name = _last(call.func)
    return name in _RUNS_STATEMENT or (name in ("fetch", "raw") and isinstance(call.func, ast.Attribute))


def _looks_up_a_key(call: ast.Call) -> bool:
    """True for session.get("user_id"): a value kept under a fixed name, not a row of the database."""
    return (_last(call.func) in ("get", "pop", "setdefault") and bool(call.args)
            and isinstance(call.args[0], ast.Constant) and isinstance(call.args[0].value, str))


def _touches_no_row(node: ast.AST) -> bool:
    """True for "BEGIN", "SELECT 1" and "SET LOCAL role = " + role. A SELECT that is put together may go on with FROM."""
    first = _piece(_joined(node)[0][0])
    return bool(first and _TOUCHES_NO_ROW.match(first[0])) and (
        isinstance(node, ast.Constant) or not first[0].lstrip()[:6].upper() == "SELECT")          # type: ignore[index]


def _statement_run(node: ast.AST, assigned: Dict[str, List[ast.AST]], index: FunctionIndex) -> Optional[List[ast.AST]]:
    """The SQL texts a call may run, when it can be read what it runs: a text, an ORM query, or a function of
    the project that makes it, which is followed like any other. None when that cannot be read."""
    look, seen, found, texts_run = [node], set(), False, []
    while look:
        node = look.pop()
        found = found or _touches_no_row(node)
        for part in ast.walk(node):
            name = _last(part.func) if isinstance(part, ast.Call) else ""
            if _sql_text(part, any_case=True) is not None:
                texts_run.append(part)
            found = found or name in _BUILDS_STATEMENT or bool(_queried(part)) or (
                name in index.asking and len(index[name]) == 1)
        if isinstance(node, ast.Call) and _last(node.func) == "text":
            look += node.args                                # db.execute(text(query))
        while isinstance(node, (ast.Call, ast.Attribute)):   # query.where(...).limit(5) starts from query
            node = node.func if isinstance(node, ast.Call) else node.value
        if isinstance(node, ast.Name) and node.id not in seen:
            seen.add(node.id)                                # query = select(Item); query = query.where(...)
            look += assigned.get(node.id, [])
    return texts_run if found or texts_run else None


def _walk_own(func: ast.AST):
    """Nodes of a function, without the bodies of functions defined inside it."""
    stack = list(ast.iter_child_nodes(func))
    while stack:
        node = stack.pop()
        yield node
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(node))


_THE_CALLER = re.compile(r"(?:current_?)?(?:user|account|member|customer|owner|principal)|me", re.IGNORECASE)
_NO_ROW = {"request", "req", "g", "ctx", "context", "self", "cls", "session", "state", "info", "settings", "config", "models", "schemas"}


def _compares_the_owner(node: ast.Compare) -> bool:
    """Whether a comparison asks whose row it is without naming a column: order.user != user, order not in user.orders, and
    User.id == user.id of a joined table."""
    sides = [node.left, *node.comparators]
    owners = [s for s in sides if isinstance(s, ast.Attribute) and isinstance(s.value, ast.Name)]
    if len(sides) != 2 or not owners:
        return False
    if any(s.attr in ("user", "owner", "customer", "account") and s.value.id not in _NO_ROW for s in owners) and not any(isinstance(s, ast.Constant) for s in sides):
        return True
    if isinstance(node.ops[0], (ast.In, ast.NotIn)):
        return isinstance(node.left, ast.Name) and owners == [node.comparators[0]] and _THE_CALLER.fullmatch(owners[0].value.id) is not None
    return (len(owners) == 2 and {s.attr for s in owners} == {"id"} and len({s.value.id for s in owners}) == 2
            and all(_THE_CALLER.fullmatch(s.value.id) for s in owners))


def handler_data(func: ast.AST, file: str, index: FunctionIndex) -> HandlerData:
    data = HandlerData()
    seen: Set[int] = set()

    def visit(node: ast.AST, where: str, depth: int) -> None:
        if id(node) in seen:
            return
        if depth > MAX_DEPTH:
            if getattr(node, "name", "") in index.asking:
                data.unreadable.add((where, node.lineno))
            return
        seen.add(id(node))
        data.functions_followed += 1
        consumed: Set[int] = set()   # string nodes that are part of a larger SQL expression
        variables = _model_variables(node)
        args = getattr(node, "args", None)
        params = {a.arg for a in (args.posonlyargs + args.args + args.kwonlyargs)} if args else set()

        def record(sql, line) -> None:
            names = sorted({n.id for expr in sql[2] for n in ast.walk(expr) if isinstance(n, ast.Name)})
            found = parse_sql(sql[0], where, line, sql[1])
            if is_open(sql[0]):
                data.unreadable.add((where, line))
            for access in found:
                access.inserted = names
                access.from_parameter = bool(params & set(names))
                access.statement = mark(sql[0])
                data.names.update(access.filters)
                data.checked.update(access.filters)
            data.accesses.extend(found)
        nodes = sorted(_walk_own(node), key=lambda n: (getattr(n, "lineno", 0), getattr(n, "col_offset", 0)))
        assigned: Dict[str, List[ast.AST]] = {}
        pages = {id(arg) for n in nodes if isinstance(n, ast.Call) and _last(n.func) in PAGES for arg in n.args}
        data.words |= {word for n in nodes if id(n) not in pages for word in (
            _last(n), n.value if isinstance(n, ast.Constant) and isinstance(n.value, str) else "") if word.isidentifier()}
        for n in nodes:
            target = n.targets[0] if isinstance(n, ast.Assign) and len(n.targets) == 1 else getattr(n, "target", None)
            if isinstance(target, ast.Name) and isinstance(n, (ast.Assign, ast.AnnAssign, ast.NamedExpr)) and n.value:
                assigned.setdefault(target.id, []).append(n.value)
        for child in nodes:
            if isinstance(child, ast.Name):
                data.names.add(child.id)
            elif isinstance(child, ast.Attribute):
                data.names.add(child.attr)
            elif isinstance(child, ast.keyword) and child.arg:
                data.names.add(child.arg)
            elif isinstance(child, ast.Subscript):
                key = child.slice
                if isinstance(key, ast.Constant) and isinstance(key.value, str):
                    data.names.add(key.value)        # post["author_id"]
            if isinstance(child, ast.Compare) and _compares_the_owner(child):
                data.checked.add(GUARD)
            if isinstance(child, ast.Compare):
                for part in ast.walk(child):
                    if isinstance(part, ast.Name):
                        data.checked.add(part.id)
                    elif isinstance(part, ast.Attribute):
                        data.checked.add(part.attr)
                    elif isinstance(part, ast.Subscript) and isinstance(part.slice, ast.Constant) \
                            and isinstance(part.slice.value, str):
                        data.checked.add(part.slice.value)
            if isinstance(child, ast.Call):
                called = _last(child.func)
                if called in ("filter_by", "get_by", "find_by", "where", "filter"):
                    data.checked.update(k.arg for k in child.keywords if k.arg)
                if GUARD_CALL.search(called):
                    data.checked.add(GUARD)
            if isinstance(child, ast.Call) and _last(child.func) in _RUNS_SQL and child.args:
                direct = _sql_text(child.args[0], any_case=True)
                if direct is not None and id(child.args[0]) not in consumed:
                    for sub in ast.walk(child.args[0]):
                        consumed.add(id(sub))
                    record(direct, child.lineno)
                elif _runs_statement(child):
                    run = _statement_run(child.args[0], assigned, index)
                    if run is None:
                        data.unreadable.add((where, child.lineno))
                    for part in run or []:           # sql = "select id from orders"; db.execute(sql)
                        if id(part) not in consumed:
                            consumed.update(id(sub) for sub in ast.walk(part))
                            record(_sql_text(part, any_case=True), part.lineno)
            if isinstance(child, (ast.Constant, ast.JoinedStr, ast.BinOp, ast.Call)) and id(child) not in consumed:
                sql = _sql_text(child)
                if sql is not None:
                    for sub in ast.walk(child):
                        consumed.add(id(sub))
                    record(sql, child.lineno)
                    continue
            if isinstance(child, ast.Call):
                data.accesses += _orm_accesses(child, where, variables)
                name = _last(child.func)
                targets = index.get(name, [])
                if len(targets) > 1 and isinstance(child.func, ast.Attribute):
                    # crud.create_user(...) means the create_user in crud.py, whatever else shares the name.
                    module = _last(child.func.value)
                    in_module = [t for t in targets if t[0].replace("\\", "/").rsplit("/", 1)[-1] == module + ".py"]
                    targets = in_module if len(in_module) == 1 else targets
                # Follow a call only when the project defines exactly one function of that name.
                if len(targets) == 1 and targets[0][1] is not node:
                    visit(targets[0][1], targets[0][0], depth + 1)
                elif len(targets) > 1 and name in index.asking and not _looks_up_a_key(child):
                    data.unreadable.add((where, child.lineno))

    visit(func, file, 0)
    return data
