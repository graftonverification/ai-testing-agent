"""
js_data_access.py — what a JavaScript or TypeScript handler reads and writes.

The Python reader (`data_access.py`) works on a syntax tree. There is no JavaScript parser
in the standard library, so this reader works on text: it finds each function's body by
matching brackets, follows calls to functions the project defines once, and looks for

- Prisma calls        prisma.article.findMany({ where: { authorId } })
- SQL in strings      db.query('SELECT ... FROM orders WHERE id = $1') and sql`...` templates

It is less exact than the Python reader and says less: the names in a Prisma call are not compared
with the schema, and a query built by a query builder (Knex, Sequelize, TypeORM) is not read. What it
does give is which tables a route touches and which names its code mentions, which is what the
ownership check needs.
"""

from __future__ import annotations

import functools
import re
from typing import Dict, Iterable, List, Protocol, Set, Tuple

import data_access
from js_frameworks import expression_from
from shapes import _balanced, script

MAX_DEPTH = 4

_FUNCTION = re.compile(r"\b(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*(?:<[^>(]{0,300}>)?\s*\(")
_ARROW = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=;]{0,200}?)?=\s*(?:async\s*)?(?:<[^>(]{0,300}>\s*)?\(")
_SHORT = re.compile(r"\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?[A-Za-z_$][\w$]*\s*=>\s*")      # token => SESSIONS[token]
_METHOD = re.compile(r"^[ \t]*(?:public\s+|private\s+|protected\s+|static\s+|async\s+)*([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^{;]+)?\{",
                     re.MULTILINE)
_PRISMA = re.compile(
    r"\b(?:this\.)?(?:prisma|db|tx|client|prismaClient)\.([A-Za-z_$][\w$]*)\."
    r"(findMany|findFirst|findFirstOrThrow|findUnique|findUniqueOrThrow|count|aggregate|groupBy|"
    r"create|createMany|update|updateMany|upsert|delete|deleteMany)\s*\(")
_PRISMA_WRITES = {"create", "createMany", "update", "updateMany", "upsert", "delete", "deleteMany"}
_IDENT = re.compile(r"[A-Za-z_$][\w$]*")
_CALL = re.compile(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(|\.([A-Za-z_$][\w$]*)\s*\(")
_COMPARE = re.compile(r"(?<![\w$.?!\[\]'\"()])([\w$.?!\[\]'\"()]+)\s*(?:===|!==|==|!=)\s*([\w$.?!\[\]'\"()]+)"
                      r"|(?<![\w$.?!])([\w$.?!]+)\.equals\(\s*([\w$.?!]+)|\bObject\.is\(\s*([\w$.?!]+)\s*,\s*([\w$.?!]+)")
# db.query(sql), pool.execute(QUERIES.create), db.query({text: SQL}), db.query(ordersOf(id)): a statement
# that is run by its name. `get` and `all` mean that only when they are asked of a database.
_RUN_BY_NAME = re.compile(
    r"(?:\.\$?(?:query|execute|raw|prepare|queryRawUnsafe|executeRawUnsafe|oneOrNone|manyOrNone)"
    r"|\b(?:\w*(?:[dD]b|[dD]atabase|[pP]ool|[cC]onn|[cC]onnection|[sS]qlite)|client|pg|sql|tx?|trx)"
    r"\.(?:get|all|run|each|exec|any|one|none|many|multi|result))\s*(?:<[^;(){}]*>)?"
    r"\(\s*(?:\{\s*text\s*:\s*)?([A-Za-z_$][\w$.]*)\s*(?:\[[^\]]*\]\s*)?([,)}(])")
# rows.find((row) => ...), rows.find(function (row) {...}): a list is asked, not the database.
_GIVES_A_FUNCTION = re.compile(r"\(\s*(?:async\b\s*)?(?:function\b|\([^()]*\)\s*(?::[^=]{0,80})?=>|[A-Za-z_$][\w$]*\s*=>)")
_KEYWORDS = {"if", "for", "while", "switch", "catch", "function", "return", "await", "typeof", "new", "throw"}

FunctionIndex = Dict[str, List[Tuple[str, str, int]]]   # name → [(file, body, line)]


def _line(source: str, index: int) -> int:
    return source.count("\n", 0, index) + 1


def _filled(text: str) -> str:
    """The text of a template with {} where a value is inserted."""
    return re.sub(r"\$\{[^}]*\}", "{}", text)


def _whole_texts(source: str) -> List[Tuple[int, int, str]]:
    """Every text in a file, as (start, end, text). 'SELECT id ' + 'FROM orders' is one."""
    found: List[Tuple[int, int, str]] = []
    for start, end in script(source).texts:
        if found and _PLUS.fullmatch(source, found[-1][1], start):
            first, _, text = found.pop()
            found.append((first, end, text + source[start + 1:end - 1]))
        else:
            found.append((start, end, source[start + 1:end - 1]))
    return found


def texts(source: str) -> List[str]:
    """Every text in a file, with {} where a value is inserted."""
    return [_filled(text) for _, _, text in _whole_texts(source)]


def _words(source: str) -> Set[str]:
    """The names in the code itself, and its texts of one word, but not render("orders")."""
    code, at = [], 0
    for start, end in script(source).texts:
        before = re.search(r"([\w$]+)\s*\(\s*\Z", source[max(at, start - 40):start])
        code += [source[at:start], "" if before and before.group(1) in data_access.PAGES else source[start + 1:end - 1]
                 if _IDENT.fullmatch(source, start + 1, end - 1) else ""]
        at = end
    return set(_IDENT.findall(" ".join(code + [source[at:]])))


_PLUS = re.compile(r"\s*\+\s*")
_MORE = re.compile(r"\s*\+(?!\s*['\"`])")
_SQL_BEGINS = re.compile(r"\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|WITH)\b")
# <Link to="/orders">, <Route path="/orders">, router.push("/orders"): a page of the frontend, not the backend.
_A_PAGE = re.compile(r"(?:(?<!const )(?<!let )(?<!var )\b(?:to|href|path)\s*=\s*\{?|\b(?:navigate|redirect|revalidatePath|push|replace)\()\s*\Z")


def addresses(source: str) -> List[str]:
    """The texts that may be the address of a request."""
    return [_filled(text) for start, _, text in _whole_texts(source) if not _A_PAGE.search(source, max(0, start - 40), start)]


@functools.lru_cache(maxsize=None)
def _asks_the_database(body: str) -> bool:
    return bool(_PRISMA.search(body) or statements(body))


def statements(source: str) -> List[str]:
    """Every SQL statement written in a file, whatever is done with it."""
    return [text for text in texts(source) if data_access.is_sql(text)]


_BEHIND_FUNCTION = re.compile(r"\s*(?::\s*[^={;]{0,200}?)?(?=\{)")
_BEHIND_ARROW = re.compile(r"\s*(?::\s*[^={;]{0,200}?)?=>\s*")


MOST_IN_AN_EXPRESSION = 5_000


def index_functions(sources: List[Tuple[str, str]]) -> FunctionIndex:
    """Every named function in the project's JavaScript and TypeScript, with its body. The body of (token) => find(token) is
    written as if it had brackets."""
    index: FunctionIndex = {}
    for file, source in sources:
        read = 0                                                  # behind the last body that is an expression

        def add(m: "re.Match[str]", at: int) -> None:
            nonlocal read
            block = source[at:at + 1] == "{"
            if not block and read > m.start() and read - m.start() > MOST_IN_AN_EXPRESSION:
                return                                            # only a program writes functions into each other like this
            body = _balanced(source, at) if block else expression_from(source, at)
            if body:
                index.setdefault(m.group(1), []).append((file, body if block else "{ return " + body + "; }", _line(source, m.start())))
            if not block:
                read = at + len(body)

        for pattern in (_FUNCTION, _ARROW):
            for m in pattern.finditer(source):
                args = _balanced(source, m.end() - 1)
                if not args:
                    continue
                behind = m.end() - 1 + len(args)
                opener = (_BEHIND_ARROW if pattern is _ARROW else _BEHIND_FUNCTION).match(source, behind)
                if opener:
                    add(m, opener.end())
        for m in _SHORT.finditer(source):
            add(m, m.end())
        for m in _METHOD.finditer(source):          # methods of a class or an object
            if m.group(1) in _KEYWORDS or m.group(1) == "constructor":
                continue
            body = _balanced(source, m.end() - 1)
            if body and all(known[2] != _line(source, m.start()) or known[0] != file
                            for known in index.get(m.group(1), [])):
                index.setdefault(m.group(1), []).append((file, body, _line(source, m.start())))
    return index


def compared(code: str) -> Set[str]:
    """The names that some code compares: existingArticle.author.id !== id, Number(order.userId) !== Number(req.user.id)."""
    return {name for m in _COMPARE.finditer(code) for part in m.groups() if part for name in _IDENT.findall(part)}


class Code(Protocol):
    """A piece of code and where it stands."""
    file: str
    line: int
    code: str


def handler_data(body: str, file: str, line: int, index: FunctionIndex, elsewhere: Iterable[Code] = ()) -> data_access.HandlerData:
    """What one handler's code reads and writes, following the project functions it calls. `elsewhere` is code that belongs to
    it and stands in another place: the function that is only named in router.get('/', listOrders)."""
    data = data_access.HandlerData()
    seen: Set[Tuple[str, int]] = set()

    def visit(text: str, where: str, start_line: int, depth: int) -> None:
        if (where, start_line) in seen:
            return
        if depth > MAX_DEPTH:
            if _asks_the_database(text):
                data.unreadable.add((where, start_line))
            return
        seen.add((where, start_line))
        data.functions_followed += 1
        data.names.update(_IDENT.findall(text))
        data.words |= _words(text)
        for m in _PRISMA.finditer(text):
            call = _balanced(text, m.end() - 1)
            kind = "write" if m.group(2) in _PRISMA_WRITES else "read"
            keys = re.findall(r"([A-Za-z_$][\w$]*)\s*[:,}]", call)      # where: { slug, authorId: id }
            where_block = re.search(r"\bwhere\s*:\s*\{", call)
            filters = re.findall(r"([A-Za-z_$][\w$]*)\s*[:,}]", _balanced(call, where_block.end() - 1)) if where_block else []
            data.accesses.append(data_access.DataAccess(
                kind, m.group(1), where, start_line + text.count("\n", 0, m.start()),
                filters=list(dict.fromkeys(filters)), sql=False))
            data.names.update(keys)
            data.checked.update(filters)
        for begin, end, value in _whole_texts(text):
            more = "{}" if _MORE.match(text, end) else ""            # 'SELECT ' + FIELDS + ' FROM orders'
            if _SQL_BEGINS.match(value) and data_access.is_open(_filled(value) + more):
                data.unreadable.add((where, start_line + text.count("\n", 0, begin)))
            if not data_access._IS_SQL.match(value) and not (
                    data_access._IS_SQL_ANY_CASE.match(value)
                    and re.search(r"\b(query|execute|raw|run|all|get|prepare|sql)\w*\s*[(`]\s*$", text[max(0, begin - 80):begin])):
                continue
            # sql`... ${id}` and prisma.$queryRaw`... ${id}` pass the value on as a parameter.
            tagged = re.search(r"(?:\$(?:queryRaw|executeRaw)|\bsql|\bSQL)\s*(?:<[^()]{0,200}>\s*)?\Z", text[max(0, begin - 240):begin])
            built = text[begin] == "`" and "${" in value and not tagged
            found = data_access.parse_sql(_filled(value), where, start_line + text.count("\n", 0, begin), built)
            for access in found:
                access.statement = data_access.mark(_filled(value))
                access.inserted = sorted(set(re.findall(r"\$\{\s*([A-Za-z_$][\w$]*)", value)))
                data.names.update(access.filters)
                data.checked.update(access.filters)
            data.accesses.extend(found)
        for m in _RUN_BY_NAME.finditer(text):
            # const sql = `SELECT ...` in the same function was read above, and a function of the project is followed.
            followed = m.group(2) == "(" and len(index.get(m.group(1).split(".")[-1], [])) == 1
            if not followed and not re.search(
                    r"\b(?:const|let|var)\s+" + re.escape(m.group(1)) + r"\s*(?::[^=;]*)?=\s*['\"`]", text):
                data.unreadable.add((where, start_line + text.count("\n", 0, m.start())))
        data.checked |= compared(text)
        for m in _CALL.finditer(text):
            name = m.group(1) or m.group(2)
            if data_access.GUARD_CALL.search(name):
                data.checked.add(data_access.GUARD)
            targets = index.get(name, [])
            # Follow a call only when the project defines exactly one function of that name.
            if name not in _KEYWORDS and len(targets) == 1 and (targets[0][0], targets[0][2]) not in seen:
                visit(targets[0][1], targets[0][0], targets[0][2], depth + 1)
            elif (name not in _KEYWORDS and len(targets) > 1 and any(_asks_the_database(t[1]) for t in targets)
                  and not (m.group(2) and _GIVES_A_FUNCTION.match(text, m.end() - 1))):
                data.unreadable.add((where, start_line + text.count("\n", 0, m.start())))

    visit(body, file, line, 0)
    for piece in elsewhere:
        visit(piece.code, piece.file, piece.line, 0)
    return data
