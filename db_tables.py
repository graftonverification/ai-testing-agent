"""The tables of a database, as SQL files and the models of SQLAlchemy and SQLModel describe them.

A column that is missing here is reported as a fact, so a definition that is not wholly understood says so (`Table.unsure`): one that is
changed by code that puts the name together when it runs, or that takes columns from a class of a library.
"""

import ast
import copy
import re
from dataclasses import dataclass, field
from typing import Callable, Dict, Iterable, Iterator, List, Optional, Set, Tuple

from py_access import name_of

Trees = List[Tuple[str, ast.AST]]
Find = Callable[[str, ast.AST], Optional[Tuple[str, ast.AST]]]         # what a name means in a file, see py_routes.Places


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
    made_of: List[str] = field(default_factory=list)       # tables whose columns it has too: LIKE orders, INHERITS (orders)
    unsure: bool = False   # it may have columns that are not listed here
    was: List[str] = field(default_factory=list)           # the names that it had before ALTER TABLE gave it this one
    links: bool = False    # it only joins two others, and the models read it: relationship(secondary=user_roles)


# ── SQL ───────────────────────────────────────────────────────────────────────

_NAME = r"(?:[`\"\[]?[\w$-]+[`\"\]]?\s*\.\s*)*[`\"\[]?([\w$]+)[`\"\]]?"                  # orders, public.orders, "public"."orders", [dbo].[orders]
_CREATE = re.compile(r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:(?:GLOBAL|LOCAL|TEMP|TEMPORARY|UNLOGGED|FOREIGN|EXTERNAL)\s+){0,3}TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?"
                     + _NAME + r"\s*(?:(?P<how>LIKE|PARTITION\s+OF)\s+" + _NAME.replace("(", "(?P<other>", 2).replace("(?P<other>?:", "(?:", 1) + r"|(?=\())", re.IGNORECASE)
_INHERITS = re.compile(r"\s*INHERITS\s*\(([^()]*)\)", re.IGNORECASE)
_LIKE = re.compile(r"LIKE\s+" + _NAME, re.IGNORECASE)
_REFERENCES = re.compile(r"REFERENCES\s+" + _NAME, re.IGNORECASE)
_CONSTRAINT = re.compile(r"(?:PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE|CONSTRAINT|CHECK|EXCLUDE|FULLTEXT|SPATIAL|PERIOD)\b", re.IGNORECASE)
# KEY idx_name (order_id) of MySQL is an index, and key VARCHAR(64) a column with that name.
_INDEX = re.compile(r"(?:KEY|INDEX)\s*(?:[`\"\[]?(?P<name>\w+)[`\"\]]?\s*)?(?:USING\s+\w+\s*)?\(", re.IGNORECASE)
_TYPES = re.compile(r"(?:n?(?:var)?char|character|dec(?:imal)?|numeric|float|double|real|(?:big|small|tiny|medium)?int(?:eger)?|(?:var)?bit|(?:var)?binary|datetime2?|time(?:stamp)?(?:tz)?"
                    r"|text|blob|enum|set|year|vector|geometry|geography|number|varchar2)$", re.IGNORECASE)


def _line(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _inside(source: str, at: int) -> Optional[str]:
    """What stands between the bracket that opens here and the one that closes it. A bracket in a text does not count."""
    depth, quote = 0, ""
    for i in range(at, len(source)):
        ch = source[i]
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if not depth:
                return source[at + 1:i]
    return None


def split_columns(body: str) -> List[str]:
    """The parts between the commas, without those in brackets and in texts."""
    parts, depth, begin, quote = [], 0, 0, ""
    for i, ch in enumerate(body):
        if quote:
            quote = "" if ch == quote else quote
        elif ch in "'\"`":
            quote = ch
        elif ch in "()":
            depth += 1 if ch == "(" else -1
        elif ch == "," and depth == 0:
            parts.append(body[begin:i])
            begin = i + 1
    return [part.strip() for part in [*parts, body[begin:]] if part.strip()]


def without_comments(sql: str) -> str:
    """Line breaks stay, so line numbers stay right."""
    return re.sub(r"--[^\n]*|/\*.*?\*/", lambda m: " " + "\n" * m.group(0).count("\n"), sql, flags=re.DOTALL)


def _is_constraint(part: str) -> bool:
    index = _INDEX.match(part)
    return _CONSTRAINT.match(part) is not None or index is not None and not (index.group("name") and _TYPES.match(index.group("name")))


def _add_columns(table: Table, body: str) -> None:
    """Read what stands in the brackets of CREATE TABLE."""
    constraints = []
    for part in split_columns(body):
        upper = part.upper()
        like = _LIKE.match(part)
        if like:
            table.made_of.append(like.group(1))
            continue
        if _is_constraint(part):
            constraints.append(part)
            continue
        name = re.match(r"\"([^\"]+)\"|`([^`]+)`|\[([^\]]+)\]|([\w$]+)", part)
        if not name:
            table.unsure = True
            continue
        ref = _REFERENCES.search(part)
        table.columns.append(Column(
            name=next(filter(None, name.groups())),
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
                ref = _REFERENCES.search(constraint)
                by_name[col].foreign_key = ref.group(1) if ref else "?"
            elif "UNIQUE" in upper and len(cols) > 1:
                table.keyed = True
            elif "UNIQUE" in upper and len(cols) == 1:
                by_name[col].unique = True


def sql_tables(source: str, filename: str) -> List[Table]:
    source, tables = without_comments(source), []
    for m in _CREATE.finditer(source):
        table = Table(m.group(1), filename, _line(source, m.start()))
        if m.group("how"):                                        # CREATE TABLE old_orders LIKE orders
            table.made_of.append(m.group("other"))
        else:
            body = _inside(source, m.end())
            if body is None:
                continue
            _add_columns(table, body)
            above = _INHERITS.match(source, m.end() + len(body) + 2)
            table.made_of += re.findall(r"([\w$]+)[`\"\]]?\s*(?:,|$)", above.group(1)) if above else []
        tables.append(table)
    return tables


def with_inherited(tables: List[Table]) -> None:
    """Give the tables that are made like another one the columns of that one."""
    by_name = {t.name.lower(): t for t in tables}
    for _ in range(4):
        for table in tables:
            for other in [by_name.get(name.lower()) for name in table.made_of]:
                if other is None:
                    table.unsure = True
                elif other is not table:
                    table.unsure = table.unsure or other.unsure
                    table.columns += [column for column in other.columns if column.name.lower() not in {c.name.lower() for c in table.columns}]


_UNIQUE_INDEX = re.compile(
    r"CREATE\s+UNIQUE\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?[`\"\[]?[^\s`\"\]]+[`\"\]]?\s+ON\s+(?:ONLY\s+)?"
    + _NAME + r"\s*(?:USING\s+\w+\s*)?\(([^)]*)\)", re.IGNORECASE)
_ALTER = re.compile(
    r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?" + _NAME + r"\s+ADD\s+(?:CONSTRAINT\s+[`\"\[]?[^\s`\"\]]+[`\"\]]?\s+)?"
    r"(PRIMARY\s+KEY|FOREIGN\s+KEY|UNIQUE)\s*\(([^)]*)\)(?:\s*REFERENCES\s+" + _NAME + r")?", re.IGNORECASE)
# Where a migration file says how to undo itself: -- +goose Down, -- migrate:down, -- Down Migration. The word alone counts
# only when a statement follows: "-- Rollback: DROP TABLE orders;" is a note, and so is what stands in the lines below it.
WAY_BACK = re.compile(
    r"^[ \t]*--(?:[ \t]*\+[ \t]*(?:goose|migrate)[ \t]+down\b|[ \t]*migrate:down\b|"
    r"[-=*# \t]*(?:down|rollback)(?:[ \t]+migration)?(?:[ \t]*:)?[-=*# \t]*$"
    r"(?=(?:\s*--(?![ \t]*(?:DROP|ALTER|CREATE|DELETE|INSERT|UPDATE|TRUNCATE)\b)[^\n]*\n)*\s*\w))", re.IGNORECASE | re.MULTILINE)
# A file of its own for that: 002_note.down.sql, down/002.sql, 002_rollback.sql, and U2__note.sql of Flyway.
TAKES_BACK = re.compile(r"(?:^|[/._-])(?:down|rollback|undo|revert|downgrade|teardown)(?=[/._-])|(?:^|/)U\d[\d._]*__", re.IGNORECASE)
_ALTERED = re.compile(r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?" + _NAME + r"\s*\*?\s+", re.IGNORECASE)
_ENDS = re.compile(r";|^[ \t]*GO[ \t]*$|^[ \t]*(?:ALTER|CREATE|DROP|INSERT|UPDATE|DELETE|EXEC|BEGIN|COMMIT)\s+(?:UNIQUE\s+)?(?:TABLE|INDEX|INTO|FROM|VIEW|PROCEDURE|TRANSACTION|sp_)", re.IGNORECASE | re.MULTILINE)
# ALTER TABLE %I ADD COLUMN tenant_id, in a loop over all tables: nobody can tell which ones.
_ALTERS_ANY = re.compile(r"ALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:%|'|\"'|\$)", re.IGNORECASE)
_DROPPED_TABLE = re.compile(r"DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?" + _NAME, re.IGNORECASE)
_RENAMED = re.compile(r"(?:RENAME\s+(?:COLUMN\s+)?(?!TO\b|AS\b|CONSTRAINT\b|INDEX\b|KEY\b)[`\"\[]?(\w+)[`\"\]]?\s+TO|CHANGE\s+(?:COLUMN\s+)?[`\"]?(\w+)[`\"]?)\s+[`\"\[]?(\w+)", re.IGNORECASE)
_RENAMED_TABLE = re.compile(r"RENAME\s+(?:TO|AS)\s+" + _NAME, re.IGNORECASE)
_RENAMED_TABLES = re.compile(r"\bRENAME\s+TABLE\s+([^;]+)", re.IGNORECASE)               # MySQL: RENAME TABLE posts TO articles
_SP_RENAME = re.compile(r"\bsp_rename\s+N?'(?:\[?dbo\]?\.)?\[?(\w+)\]?(?:\.\[?(\w+)\]?)?'\s*,\s*N?'(\w+)'", re.IGNORECASE)
_DROPPED = re.compile(r"DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?(?!CONSTRAINT\b|PRIMARY\b|FOREIGN\b|INDEX\b|KEY\b|PARTITION\b|CHECK\b|DEFAULT\b)[`\"\[]?(\w+)",
                      re.IGNORECASE)
_ADDED = re.compile(r"ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?(.+)", re.IGNORECASE | re.DOTALL)
# What ALTER TABLE does besides, and that changes no name of a column.
_NO_NAME_CHANGED = re.compile(
    r"(?:ALTER|MODIFY|SET|RESET|ENABLE|DISABLE|OWNER|VALIDATE|CLUSTER|REPLICA|ATTACH|DETACH|CONVERT|ENGINE|AUTO_INCREMENT|COMMENT|CHARACTER|CHARSET|DEFAULT|COLLATE|FORCE|NO|NOT|OF"
    r"|ORDER|PARTITION|TABLESPACE|ROW_FORMAT|WITH|CHECK|NOCHECK|REBUILD|RENAME\s+(?:CONSTRAINT|INDEX|KEY)|DROP|ALGORITHM|LOCK|USING|ADD)\b", re.IGNORECASE)


def _changes(source: str) -> Iterator[Tuple[int, str, str]]:
    """Each ALTER TABLE: where it stands, the table, and what it does."""
    for m in _ALTERED.finditer(source):
        end = _ENDS.search(source, m.end())
        yield m.start(), m.group(1), source[m.end():end.start() if end else len(source)]


def _add_all(table: Table, columns: Iterable[Column]) -> None:
    for column in columns:
        if column.name.lower() not in {c.name.lower() for c in table.columns}:
            table.columns.append(column)


def _alter(tables: List[Table], name: str, changes: str) -> None:
    """ALTER TABLE orders ADD COLUMN note TEXT, DROP COLUMN old, RENAME COLUMN a TO b, and RENAME TO articles."""
    def named() -> List[Table]:
        return [t for t in tables if t.name.lower() == name.lower()]

    adds = False
    for part in split_columns(changes):
        renamed, dropped, added, other = _RENAMED.match(part), _DROPPED.match(part), _ADDED.match(part), _RENAMED_TABLE.match(part)
        if other:
            for table in named()[:1]:                         # a table of the same name may be made after it
                table.was.append(table.name)
                table.name = name = other.group(1)
            continue
        known = added or renamed or dropped or _NO_NAME_CHANGED.match(part)
        for table in named()[-1:]:
            if added or adds and not known:                   # Read like a table with this one column. ADD CONSTRAINT gives none.
                body = re.sub(r"^\((.*)\)$", r"\1", (added.group(1) if added else part).strip(), flags=re.DOTALL)
                new = Table("", "", 0)
                _add_columns(new, body)
                _add_all(table, new.columns)
            elif not known:
                above = re.match(r"INHERIT\s+" + _NAME, part, re.IGNORECASE)
                table.made_of += [above.group(1)] if above else []
                table.unsure = table.unsure or not above
            for column in table.columns:
                if renamed and column.name.lower() == (renamed.group(1) or renamed.group(2)).lower():
                    column.name = renamed.group(3)
            if dropped:
                table.columns = [c for c in table.columns if c.name.lower() != dropped.group(1).lower()]
        adds = bool(added) or adds and not known


def apply_column_changes(tables: List[Table], source: str) -> None:
    """What the statements of a file change in the names of tables and columns, in their order."""
    if _ALTERS_ANY.search(source):
        for table in tables:
            table.unsure = True
    steps: List[Tuple[int, str, Tuple[str, ...]]] = [(at, "alter", (name, changes)) for at, name, changes in _changes(source)]
    steps += [(m.start(), "rename", pair) for m in _RENAMED_TABLES.finditer(source)
              for pair in re.findall(_NAME + r"\s+TO\s+" + _NAME, m.group(1), re.IGNORECASE)]
    steps += [(m.start(), "sp_rename", m.groups("")) for m in _SP_RENAME.finditer(source)]
    steps += [(m.start(), "drop", (m.group(1),)) for m in _DROPPED_TABLE.finditer(source)]
    for _, what, given in sorted(steps, key=lambda step: step[0]):
        named = [t for t in tables if t.name.lower() == given[0].lower()]
        if what == "alter":
            _alter(tables, *given)
        elif what == "drop":                                      # ALTER TABLE orders RENAME TO old; ...; DROP TABLE old
            for table in [t for t in named if t.was]:
                tables.remove(table)
        elif what == "sp_rename" and given[1]:
            for column in [c for table in named for c in table.columns if c.name.lower() == given[1].lower()]:
                column.name = given[2]
        else:
            for table in named[:1]:
                table.was.append(table.name)
                table.name = given[-1]


# ── Changes in Python and JavaScript ──────────────────────────────────────────

# op.add_column("orders", sa.Column("note")), knex.schema.alterTable('orders', (t) => { t.string('note'); })
_BY_A_CALL = re.compile(r"(?<![\w$])(?:add_column|addColumns?|alter_column|rename_column|renameColumn|changeColumn|alterTable|batch_alter_table|rename_table|renameTable"
                        r"|schema\s*\.\s*table|AddField|RenameField|AlterModelTable)\s*(?=\()")
_CALLED = ("add_column", "addColumn", "alter_column", "rename_column", "renameColumn", "changeColumn", "alterTable", "alter_table", "rename_table", "renameTable", "schema",
           "AddField", "RenameField", "AlterModelTable")
_WORD = re.compile(r"(['\"`])([A-Za-z_]\w*)\1")


def apply_code_changes(tables: List[Table], source: str, texts: Iterable[str]) -> None:
    """Changes that stand in code. It can make them in any order, and take them back: each one only adds names here.

    {} in a text is what is put in when it runs: then nobody can tell the name of the column, or of the table."""
    def unsure(name: str) -> None:
        for table in tables:
            table.unsure = table.unsure or name in ("", table.name.lower())

    for text in texts:
        if not re.search(r"\bALTER\s+TABLE\b|\bRENAME\s+TABLE\b|\bsp_rename\b", text, re.IGNORECASE):
            continue
        if re.search(r"\{\}|%s|%\(\w+\)s", text):
            named = [name.lower() for _, name, _ in _changes(text)]
            for name in named or [""]:
                unsure(name)
            continue
        words = set(re.findall(r"\w+", text.lower()))           # a migration is about one table of hundreds
        about = [t for t in tables if t.name.lower() in words] if not _ALTERS_ANY.search(text) else list(tables)
        after = copy.deepcopy(about)
        apply_column_changes(after, text)
        for table, changed in zip(about, after) if len(after) == len(about) else ():
            if changed.name != table.name:
                tables.append(changed)
            _add_all(table, changed.columns)
            table.unsure = table.unsure or changed.unsure
            table.made_of += [name for name in changed.made_of if name not in table.made_of]
    for m in _BY_A_CALL.finditer(source) if any(name in source for name in _CALLED) else ():
        given = _inside(source, m.end())
        words = [word for _, word in _WORD.findall(given or "")]
        if given is None or len(given) > 5_000 or not words or "batch_alter_table" in m.group(0):
            unsure(words[0].lower() if words else "")
            continue
        for table in [t for t in tables if t.name.lower() == words[0].lower()]:
            _add_all(table, [Column(word) for word in words[1:]])


# Other packages that describe tables in code, in a way that is not read here. Drizzle can put something in front of every name.
_OTHERS = ("typeorm", "sequelize", "mikro-orm", "objection", "bookshelf", "waterline", "peewee", "tortoise", "pony", "django.db", "piccolo", "ormar", "gino", "TableCreator")
_DESCRIBED_ELSEWHERE = re.compile(
    r"(?:\bfrom\s*|\brequire\(\s*|\bimport\s*)['\"](typeorm|sequelize(?:-typescript)?|@mikro-orm|objection|bookshelf|waterline)\b"
    r"|^[ \t]*(?:from|import)[ \t]+(peewee|tortoise|pony|django\.db|piccolo|ormar|gino)\b|\b((?:pg|mysql|sqlite|singlestore)TableCreator)\b", re.MULTILINE)


def described_elsewhere(source: str) -> str:
    """The package that describes tables in this file: typeorm, peewee."""
    found = _DESCRIBED_ELSEWHERE.search(source) if any(name in source for name in _OTHERS) else None
    return next(filter(None, found.groups())) if found else ""


def apply_sql_alterations(tables: List[Table], source: str) -> None:
    """Keys added after the table was created: CREATE UNIQUE INDEX and ALTER TABLE ... ADD."""
    by_name = {t.name.lower(): t for t in tables}

    def columns(table: Table, text: str) -> List[Column]:
        wanted = [c.strip(' `"[]').lower() for c in text.split(",")]
        return [c for c in table.columns if c.name.lower() in wanted]

    for m in _UNIQUE_INDEX.finditer(source):
        table = by_name.get(m.group(1).lower())
        found = columns(table, m.group(2)) if table else []
        if len(found) == 1:
            found[0].unique = True
        elif len(found) > 1:
            table.keyed = True                                                                          # type: ignore[union-attr]
    for m in _ALTER.finditer(source):
        table = by_name.get(m.group(1).lower())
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
            table.keyed = True                                                                          # type: ignore[union-attr]


# ── SQLAlchemy ────────────────────────────────────────────────────────────────


def _last(node: Optional[ast.AST]) -> str:
    return name_of(node).rpartition(".")[2] if node is not None else ""


def _const(node: Optional[ast.AST]) -> Optional[str]:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _flag(call: ast.Call, name: str) -> object:
    return next((k.value.value for k in call.keywords if k.arg == name and isinstance(k.value, ast.Constant)), None)


def _columns_of_call(call: ast.Call, attribute: str) -> List[Column]:
    """Column("created_at", DateTime) of `created`: the table calls it created_at. It counts under both names, as the code uses both."""
    column = Column(name=attribute)
    column.primary_key = _flag(call, "primary_key") is True
    column.nullable = not column.primary_key and _flag(call, "nullable") is not False
    column.unique = _flag(call, "unique") is True
    for arg in call.args:
        if isinstance(arg, ast.Call) and _last(arg.func) == "ForeignKey":
            column.foreign_key = (_const(arg.args[0]) if arg.args else "?") or "?"
    own = _const(call.args[0]) if call.args else next((_const(k.value) for k in call.keywords if k.arg == "name"), None)
    names = [name for name in dict.fromkeys((own, attribute)) if name]
    return [Column(name, column.primary_key, column.nullable, column.unique, column.foreign_key) for name in names]


_COLUMN = ("Column", "mapped_column")
# Parts of a model that are no column of its table.
_NO_COLUMN = ("relationship", "Relationship", "backref", "association_proxy", "column_property", "synonym", "hybrid_property", "dynamic_loader", "query_expression", "Table", "validates", "object_session")
# Bases of other packages that bring no column.
_BRINGS_NONE = {"object", "ABC", "Generic", "Protocol", "DeclarativeBase", "DeclarativeBaseNoMeta", "MappedAsDataclass", "AsyncAttrs", "Model", "SQLModel", "UserMixin", "RoleMixin", "AnonymousUserMixin", "BaseModel", "Base"}


@dataclass
class _Class:
    """What one class of the application says about a table, without its bases."""
    file: str
    node: ast.ClassDef
    table: Optional[str] = None                    # its __tablename__, and "" when nobody can tell
    makes_name: Optional[ast.AST] = None           # def __tablename__(cls): return cls.__name__.lower()
    abstract: bool = False
    columns: List[Column] = field(default_factory=list)
    unsure: bool = False


def _spelled(node: Optional[ast.AST], cls: str) -> Optional[str]:
    """The name that an expression makes of the name of a class: cls.__name__.lower() + "s"."""
    if _const(node) is not None:
        return _const(node)
    if isinstance(node, ast.Attribute) and node.attr == "__name__":
        return cls
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        parts = [_spelled(node.left, cls), _spelled(node.right, cls)]
    elif isinstance(node, ast.JoinedStr):
        parts = [_spelled(part.value if isinstance(part, ast.FormattedValue) else part, cls) for part in node.values]
    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ("lower", "upper", "strip") and not node.args:
        inner = _spelled(node.func.value, cls)
        return getattr(inner, node.func.attr)() if inner is not None else None
    elif isinstance(node, ast.Call) and name_of(node.func) == "re.sub" and len(node.args) > 2 and _const(node.args[0]) is not None and _const(node.args[1]) is not None:
        inner = _spelled(node.args[2], cls)
        try:
            return re.sub(node.args[0].value, node.args[1].value, inner) if inner is not None and len(inner) < 100 else None      # type: ignore[attr-defined]
        except re.error:
            return None
    else:
        return None
    return None if None in parts else "".join(part or "" for part in parts)


def _read_class(file: str, node: ast.ClassDef, keys: Set[str]) -> _Class:
    """`keys` are the names of Annotated types with a primary key in them: intpk = Annotated[int, mapped_column(primary_key=True)]."""
    found = _Class(file, node)
    for stmt in node.body:
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)) and any("declared_attr" in name_of(d) for d in stmt.decorator_list):
            back = next((part.value for part in ast.walk(stmt) if isinstance(part, ast.Return)), None)
            if stmt.name == "__tablename__":
                found.makes_name = back or ast.Name("")
            elif isinstance(back, ast.Call) and _last(back.func) in _COLUMN:
                found.columns += _columns_of_call(back, stmt.name)
            elif not stmt.name.startswith("__") and not (isinstance(back, ast.Call) and _last(back.func) in _NO_COLUMN):
                found.unsure = True
            continue
        target = name_of(stmt.targets[0]) if isinstance(stmt, ast.Assign) and len(stmt.targets) == 1 else name_of(stmt.target) if isinstance(stmt, ast.AnnAssign) else ""
        value = getattr(stmt, "value", None)
        if not target:
            continue
        mapped = isinstance(stmt, ast.AnnAssign) and any(_last(part) == "Mapped" for part in ast.walk(stmt.annotation) if isinstance(part, (ast.Name, ast.Attribute)))
        while isinstance(value, ast.Call) and _last(value.func) in ("deferred", "declared_attr") and value.args:
            value = value.args[0]
        call = _last(value.func) if isinstance(value, ast.Call) else ""
        if target == "__tablename__":
            found.table = _const(value) or ""
        elif target == "__table__" and call == "Table":
            found.table = _const(value.args[0]) or "" if value.args else ""
        elif target == "__abstract__":
            found.abstract = isinstance(value, ast.Constant) and value.value is True
        elif target.startswith("__"):
            continue
        elif call in _COLUMN:
            columns = _columns_of_call(value, target)
            if mapped and _flag(value, "nullable") is None and re.search(r"Optional|None", ast.dump(stmt.annotation)) is None:
                for column in columns:
                    column.nullable = False
            found.columns += columns
        elif call == "composite":                              # composite(Point, mapped_column("x"), mapped_column("y"))
            found.columns += [column for arg in value.args if isinstance(arg, ast.Call) and _last(arg.func) in _COLUMN for column in _columns_of_call(arg, "")]
        elif mapped and not isinstance(value, ast.Call):       # title: Mapped[str]
            written = ast.dump(stmt.annotation)
            key = any(isinstance(part, ast.Name) and part.id in keys for part in ast.walk(stmt.annotation))
            found.columns.append(Column(target, key, not key and re.search(r"Optional|None", written) is not None))
        elif call and call not in _NO_COLUMN:
            found.unsure = True                                # created = timestamp(): who knows what that gives
    return found


def sqlalchemy_tables(trees: Trees, find: Find) -> Tuple[List[Table], bool]:
    """The tables of SQLAlchemy and Flask-SQLAlchemy models, and whether there may be others whose names nobody can tell."""
    keys = {t.id for _, tree in trees for node in ast.walk(tree) if isinstance(node, ast.Assign) for t in node.targets if isinstance(t, ast.Name)
            and isinstance(node.value, ast.Subscript) and _last(node.value.value) == "Annotated" and "primary_key" in ast.dump(node.value)}
    declared = {t.id: node.value for _, tree in trees for node in ast.walk(tree) if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call)
                and re.search(r"(?:declarative|automap)_base$", name_of(node.value.func)) for t in node.targets if isinstance(t, ast.Name)}
    known: Dict[int, _Class] = {}
    order: List[_Class] = []
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                known[id(node)] = _read_class(file, node, keys)
                order.append(known[id(node)])

    def bases(one: _Class) -> Iterator[Tuple[ast.AST, Optional[_Class]]]:
        for base in one.node.bases:
            base = base.value if isinstance(base, ast.Subscript) else base
            there = find(one.file, base)
            yield base, known.get(id(there[1])) if there else None
        for made in [declared[_last(base)] for base in one.node.bases if _last(base) in declared]:
            own = next((k.value for k in made.keywords if k.arg == "cls"), None)             # declarative_base(cls=WithTimestamps)
            there = find(one.file, own) if own is not None else None
            if there:
                yield own, known.get(id(there[1]))                                                    # type: ignore[misc]

    def line(one: _Class, depth: int = 0) -> List[_Class]:
        """A class and everything that it is made from."""
        return [one] + [other for _, base in (bases(one) if depth < 8 else ()) if base and base is not one for other in line(base, depth + 1)]

    def of_flask(one: _Class) -> bool:
        return any(_last(base) == "Model" and base is not None and not isinstance(base, ast.Name) for other in line(one) for base in other.node.bases)

    def name(one: _Class) -> Optional[str]:
        """The table of a class, None when it has none of its own, and "" when nobody can tell."""
        if one.table is not None or one.abstract:
            return None if one.abstract else one.table
        made = next((other.makes_name for other in line(one) if other.makes_name is not None), None)
        if made is not None and (one.columns or any(other.columns for other in line(one)[1:])):
            above = [other for other in line(one)[1:] if other.table]
            return None if above or one.makes_name is made else _spelled(made, one.node.name) or ""
        if of_flask(one) and not any(other.table or _takes_part(other) for other in line(one)[1:]) and _takes_part(one):
            return re.sub(r"((?<=[a-z0-9])[A-Z]|(?!^)[A-Z](?=[a-z]))", r"_\1", one.node.name).lower().lstrip("_")
        return None

    def _takes_part(one: _Class) -> bool:
        """Whether Flask-SQLAlchemy gives a model a table: it is not abstract, and it has a key, also from a mixin."""
        return not one.abstract and bool(one.columns) and any(column.primary_key for other in line(one) for column in other.columns) \
            and any(_last(base) == "Model" or known_base is not None for base, known_base in bases(one))

    tables: Dict[int, Table] = {}
    hidden = False
    for one in order:
        own = name(one)
        hidden = hidden or own == ""
        if own:
            table = Table(own, one.file, one.node.lineno, [], one.node.name, unsure=one.unsure)
            todo, seen = [one], set()
            while todo:
                part = todo.pop(0)
                if id(part) in seen or len(seen) > 60:
                    continue
                seen.add(id(part))
                table.unsure = table.unsure or part.unsure
                table.columns += [c for c in part.columns if c.name not in {k.name for k in table.columns}]
                for base, there in bases(part):
                    if there is None:
                        table.unsure = table.unsure or _last(base) not in _BRINGS_NONE and _last(base) not in declared
                    elif there is one or not name(there):         # a class with a table of its own keeps its columns there
                        todo.append(there)
            tables[id(one)] = table
    for one in order:                                             # class Admin(User): level = Column(Integer) adds it to the table of User
        above = next((other for other in line(one)[1:] if id(other) in tables), None) if id(one) not in tables and not one.abstract else None
        if above is not None:
            table = tables[id(above)]
            table.columns += [Column(c.name, False, True, c.unique, c.foreign_key) for c in one.columns if c.name not in {k.name for k in table.columns}]
    return [*tables.values(), *_table_objects(trees)], hidden


def _table_objects(trees: Trees) -> Iterator[Table]:
    """user_roles = Table("user_roles", Base.metadata, Column("user_id", ForeignKey("users.id")), ...)"""
    given = [k.value for _, tree in trees for call in ast.walk(tree) if isinstance(call, ast.Call) for k in call.keywords if k.arg == "secondary"]
    joins = {_const(node) or _last(node) for node in given}
    named = {id(node.value): _last(node.targets[0]) for _, tree in trees for node in ast.walk(tree) if isinstance(node, ast.Assign)}
    for file, tree in trees:
        for call in ast.walk(tree):
            name = _const(call.args[0]) if isinstance(call, ast.Call) and _last(call.func) == "Table" and call.args else None
            columns = [arg for arg in call.args if isinstance(arg, ast.Call) and _last(arg.func) in _COLUMN] if name else []      # type: ignore[attr-defined]
            if name and columns:
                unsure = any(isinstance(arg, ast.Starred) for arg in call.args) or any(k.arg and k.arg.startswith("autoload") for k in call.keywords)      # type: ignore[attr-defined]
                yield Table(name, file, call.lineno, [column for arg in columns for column in _columns_of_call(arg, "")], unsure=unsure,              # type: ignore[attr-defined]
                            links=bool(joins & {name, named.get(id(call))}))


def sqlmodel_tables(trees: Trees) -> List[Table]:
    """SQLModel tables: class User(UserBase, table=True), with columns inherited from its bases."""
    classes: Dict[str, Tuple[str, ast.ClassDef]] = {}
    for file, tree in trees:
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.setdefault(node.name, (file, node))

    def columns_of(node: ast.ClassDef, depth: int = 0) -> List[Column]:
        columns: Dict[str, Column] = {}
        for base in node.bases:
            parent = classes.get(_last(base))
            if parent is not None and depth < 8:
                for column in columns_of(parent[1], depth + 1):
                    columns[column.name] = column
        for stmt in node.body:
            if not (isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name)):
                continue
            name, value = stmt.target.id, stmt.value
            if name.startswith("_") or name in ("model_config", "__tablename__"):
                continue
            call = _last(value.func) if isinstance(value, ast.Call) else ""
            if call == "Relationship":
                continue          # a link to another model, not a column
            annotation = ast.dump(stmt.annotation)
            column = Column(name=name, nullable="None" in annotation or "Optional" in annotation)
            if call == "Field":
                for kw in value.keywords:                                                              # type: ignore[union-attr]
                    flag = kw.value.value if isinstance(kw.value, ast.Constant) else None
                    if kw.arg == "primary_key" and flag is True:
                        column.primary_key, column.nullable = True, False
                    elif kw.arg == "nullable" and isinstance(flag, bool):
                        column.nullable = flag
                    elif kw.arg == "unique" and flag is True:
                        column.unique = True
                    elif kw.arg == "foreign_key" and isinstance(flag, str):
                        column.foreign_key = flag
                    elif kw.arg == "sa_column" and isinstance(kw.value, ast.Call):        # sa_column=Column("created_at", DateTime)
                        for other in _columns_of_call(kw.value, name):
                            columns[other.name] = other
                        column = columns[name]
            columns[name] = column
        return list(columns.values())

    tables = []
    for name, (file, node) in classes.items():
        if not any(k.arg == "table" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            continue
        table_name = name.lower()
        for stmt in node.body:
            if isinstance(stmt, (ast.Assign, ast.AnnAssign)) and name_of(
                    stmt.targets[0] if isinstance(stmt, ast.Assign) else stmt.target) == "__tablename__":
                table_name = _const(stmt.value) or table_name
        unsure = any(_last(base) not in _BRINGS_NONE and _last(base) not in classes for base in node.bases)
        tables.append(Table(table_name, file, node.lineno, columns_of(node), name, unsure=unsure))
    return tables
