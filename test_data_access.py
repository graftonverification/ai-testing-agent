"""What a handler reads and writes (roadmap stage 4, second step)."""

import ast

import pytest

import app_audit
import data_access


def _data(source, handler="handler"):
    tree = ast.parse(source)
    index = data_access.index_functions([("app.py", tree)])
    node = index[handler][0][1]
    return data_access.handler_data(node, "app.py", index)


def _titles(report, group):
    return [f.title for f in report.of(group)]


def test_sql_statements_are_read():
    read = data_access.parse_sql(
        "SELECT o.id FROM orders o JOIN customers c ON c.id = o.customer_id WHERE o.id = ? AND c.email LIKE ?")
    assert [(a.kind, a.table, a.single_table) for a in read] == [
        ("read", "orders", False), ("read", "customers", False)]
    assert read[0].filters == ["id", "email"]
    insert = data_access.parse_sql("insert into orders (customer_id, total) values (?, ?)")[0]
    assert (insert.kind, insert.table, insert.columns) == ("write", "orders", ["customer_id", "total"])
    update = data_access.parse_sql("UPDATE orders SET total = ?, status = 'x' WHERE id = ? AND customer_id = ?")[0]
    assert (update.columns, update.filters) == (["total", "status"], ["id", "customer_id"])
    delete = data_access.parse_sql("DELETE FROM orders WHERE id = ?")[0]
    assert (delete.kind, delete.filters) == ("write", ["id"])
    assert data_access.parse_sql("Hello") == []


@pytest.mark.parametrize("statement, touched", [
    ("WITH mine AS (SELECT id FROM orders WHERE user_id = ?), paid (id) AS (SELECT id FROM bills) "
     "SELECT mine.id FROM mine JOIN paid ON paid.id = mine.id JOIN shops ON shops.id = mine.id",
     [("read", "orders"), ("read", "bills"), ("read", "shops")]),
    ("WITH gone AS (DELETE FROM orders WHERE id = ? RETURNING id) INSERT INTO old (id) SELECT id FROM gone",
     [("write", "orders"), ("write", "old")]),
    ("INSERT OR IGNORE INTO orders (title) VALUES (?)", [("write", "orders")]),
    ("REPLACE INTO orders (title) VALUES (?)", [("write", "orders")]),
    ("UPDATE orders AS o SET title = ? WHERE o.user_id = ?", [("write", "orders")]),
    ("UPDATE ONLY orders o SET title = ? WHERE o.user_id = ?", [("write", "orders")]),
    ("DELETE FROM orders WHERE user_id IN (SELECT id FROM users WHERE gone)", [("write", "orders"), ("read", "users")]),
])
def test_other_ways_to_write_a_statement_are_read(statement, touched):
    read = data_access.parse_sql(statement)
    assert [(a.kind, a.table) for a in read] == touched == [(a.kind, a.table) for a in data_access.parse_sql(statement.lower())]
    assert "user_id" not in statement or "user_id" in read[0].filters


@pytest.mark.parametrize("call, hidden", [
    ("db.execute(MINE)", True), ("db.execute(statements.mine)", True), ("db.execute(QUERIES['mine'])", True),
    ("db.execute('BEGIN')", False), ("db.execute('PRAGMA foreign_keys = ON')", False), ("db.execute('SELECT 1')", False),
    ("db.execute('SET LOCAL role = %s' % role)", False), ("db.execute('CREATE TEMP TABLE t (id INTEGER)')", False),
    ("db.execute('select id from orders')", False)])
def test_a_statement_that_is_kept_elsewhere_is_noticed(call, hidden):
    assert bool(_data(f"def handler(db, role):\n    return {call}\n").unreadable) == hidden


def test_a_statement_in_a_variable_is_read_in_any_letters():
    data = _data("def handler(db, user):\n    mine = 'select id from orders where user_id = ?'\n    note = 'select one from the list'\n"
                 "    return db.execute(mine, (user.id,))\n")
    assert [(a.table, a.filters) for a in data.accesses] == [("orders", ["user_id"])] and not data.unreadable


@pytest.mark.parametrize("asked, filters", [
    ("Order.query.get_or_404(order_id)", []), ("Order.query.get(order_id)", []),
    ("Order.query.filter_by(id=order_id, user_id=user.id).first_or_404()", ["user_id"]),
    ("Order.query.filter(Order.id == order_id, Order.user_id == user.id).one()", ["user_id"])])
def test_a_model_asked_through_its_query_is_read(tmp_path, asked, filters):
    (tmp_path / "app.py").write_text(
        "class Order(db.Model):\n    __tablename__ = 'orders'\n    id = db.Column(db.Integer, primary_key=True)\n    user_id = db.Column(db.Integer)\n"
        f"@app.route('/orders/<int:order_id>')\n@login_required\ndef one(order_id):\n    return {asked}\n")
    model = app_audit.build_model(str(tmp_path))
    assert [(a.kind, a.table) for a in model.routes[0].data.accesses] == [("read", "orders")]
    owner = [f.title for f in app_audit.audit(model).findings if "who owns" in f.title]
    assert owner == ([] if filters else ["GET /orders/<int:order_id> reads `orders` without checking who owns the row"])


def test_ordinary_sentences_are_not_taken_for_sql():
    data = _data(
        "def handler(db):\n"
        "    message = 'Select a file from the list'\n"
        "    other = 'Update your profile set up and delete from the menu'\n"
        "    db.execute('select id from items where id = ?')\n"
    )
    assert [(a.kind, a.table) for a in data.accesses] == [("read", "items")]


def test_sql_built_from_values_is_marked_and_parameters_are_not():
    data = _data(
        "def handler(db, name, ident):\n"
        "    db.execute(f\"SELECT id FROM a WHERE name = '{name}'\")\n"
        "    db.execute('SELECT id FROM b WHERE name = %s' % name)\n"
        "    db.execute('SELECT id FROM c WHERE name = ' + name)\n"
        "    db.execute('SELECT id FROM d WHERE name = {}'.format(name))\n"
        "    db.execute('SELECT id FROM e ' 'WHERE id = ?', (ident,))\n"
        "    db.execute('SELECT id FROM f ' + 'WHERE id = ?', (ident,))\n"
        "    db.execute('SELECT id FROM g WHERE id = %s', (ident,))\n"
    )
    assert {a.table: a.built_from_values for a in data.accesses} == {
        "a": True, "b": True, "c": True, "d": True, "e": False, "f": False, "g": False}
    assert len(data.accesses) == 7, "each statement is counted once"


def test_calls_are_followed_into_project_functions_but_not_ambiguous_ones():
    data = _data(
        "def save(db, x):\n"
        "    db.execute('INSERT INTO items (name) VALUES (?)', (x,))\n"
        "class A:\n"
        "    def load(self): return self.db.execute('SELECT id FROM first')\n"
        "class B:\n"
        "    def load(self): return self.db.execute('SELECT id FROM second')\n"
        "def handler(db, repo, x):\n"
        "    save(db, x)\n"
        "    repo.load()\n"
        "    handler(db, repo, x)\n"
    )
    assert [(a.kind, a.table) for a in data.accesses] == [("write", "items")]
    assert data.functions_followed == 2


def _app(tmp_path, body, schema=None):
    (tmp_path / "app.py").write_text(body)
    (tmp_path / "schema.sql").write_text(schema or (
        "CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT);\n"
        "CREATE TABLE notes (id INTEGER PRIMARY KEY, user_id INTEGER REFERENCES users(id), body TEXT);\n"
    ))
    return app_audit.audit(app_audit.build_model(str(tmp_path)))


OWNERSHIP = "GET /notes/{note_id} reads `notes` without checking who owns the row"


def test_a_row_read_by_id_with_no_owner_check_is_reported(tmp_path):
    report = _app(tmp_path,
        "@app.get('/notes/{note_id}')\n"
        "def get_note(note_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    return db.execute('SELECT body FROM notes WHERE id = ?', (note_id,))\n")
    assert OWNERSHIP in _titles(report, "likely")
    assert report.ok, "a missing ownership check is a risk, not a proven fault"


def test_an_owner_check_in_the_query_or_in_code_or_an_admin_route_is_accepted(tmp_path):
    in_query = (
        "@app.get('/notes/{note_id}')\n"
        "def get_note(note_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    return db.execute('SELECT body FROM notes WHERE id = ? AND user_id = ?', (note_id, user.id))\n")
    in_code = (
        "@app.get('/notes/{note_id}')\n"
        "def get_note(note_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    note = db.execute('SELECT * FROM notes WHERE id = ?', (note_id,)).fetchone()\n"
        "    if note.user_id != user.id:\n"
        "        raise HTTPException(403)\n"
        "    return note\n")
    admin = (
        "@app.get('/notes/{note_id}')\n"
        "def get_note(note_id, db=Depends(get_db), user=Depends(require_admin)):\n"
        "    return db.execute('SELECT body FROM notes WHERE id = ?', (note_id,))\n")
    no_owner_column = (
        "@app.get('/users/{user_id}')\n"
        "def get_user(user_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    return db.execute('SELECT email FROM users WHERE id = ?', (user_id,))\n")
    for i, body in enumerate((in_query, in_code, admin, no_owner_column)):
        folder = tmp_path / str(i)
        folder.mkdir()
        report = _app(folder, body)
        assert not [t for t in _titles(report, "likely") if "who owns" in t], body


def test_missing_tables_and_columns_are_wrong_now_and_joins_are_left_alone(tmp_path):
    report = _app(tmp_path,
        "@app.post('/notes')\n"
        "def add(db=Depends(get_db), user=Depends(current_user)):\n"
        "    db.execute('INSERT INTO notes (user_id, title) VALUES (?, ?)')\n"
        "    db.execute('INSERT INTO drafts (body) VALUES (?)')\n"
        "    db.execute('SELECT n.body, u.email FROM notes n JOIN users u ON u.id = n.user_id WHERE u.email = ?')\n")
    assert _titles(report, "wrong_now") == [
        "The code uses column `notes.title`, which the table does not have",
        "The code uses table `drafts`, which the database does not define",
    ]


def test_a_get_that_changes_data_is_reported_except_for_log_like_tables(tmp_path):
    schema = ("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);\n"
              "CREATE TABLE view_log (id INTEGER PRIMARY KEY, note INTEGER);\n")
    report = _app(tmp_path,
        "@app.get('/notes/purge')\n"
        "def purge(db=Depends(get_db), user=Depends(current_user)):\n"
        "    db.execute('DELETE FROM notes WHERE body IS NULL')\n"
        "@app.get('/notes')\n"
        "def listing(db=Depends(get_db), user=Depends(current_user)):\n"
        "    db.execute('INSERT INTO view_log (note) VALUES (1)')\n"
        "    return db.execute('SELECT id FROM notes')\n", schema)
    assert [t for t in _titles(report, "likely") if "changes `" in t] == ["GET /notes/purge changes `notes`"]


def test_sqlalchemy_calls_are_linked_to_their_tables(tmp_path):
    (tmp_path / "app.py").write_text(
        "class Note(Base):\n"
        "    __tablename__ = 'notes'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "    owner_id = Column(Integer, ForeignKey('users.id'))\n"
        "class Tag(Base):\n"
        "    __tablename__ = 'tags'\n"
        "    id = Column(Integer, primary_key=True)\n"
        "@app.get('/notes/{note_id}')\n"
        "def get_note(note_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    return db.query(Note).filter(Note.id == note_id).first()\n"
        "@app.get('/mine/{note_id}')\n"
        "def mine(note_id, db=Depends(get_db), user=Depends(current_user)):\n"
        "    return db.query(Note).filter(Note.id == note_id, Note.owner_id == user.id).first()\n"
        "@app.post('/notes')\n"
        "def add(db=Depends(get_db), user=Depends(current_user)):\n"
        "    db.add(Note(owner_id=user.id))\n"
        "    db.add(HTTPException(500))\n")
    model = app_audit.build_model(str(tmp_path))
    accesses = {r.path: [(a.kind, a.table) for a in r.data.accesses] for r in model.routes}
    assert accesses == {"/notes/{note_id}": [("read", "notes")], "/mine/{note_id}": [("read", "notes")],
                        "/notes": [("write", "notes")]}
    report = app_audit.audit(model)
    assert [t for t in _titles(report, "likely") if "who owns" in t] == [
        "GET /notes/{note_id} reads `notes` without checking who owns the row"]
    assert "No route reads or writes table `tags`" in _titles(report, "unclear")


def test_inserted_arguments_are_likely_and_inserted_local_pieces_are_unclear(tmp_path):
    report = _app(tmp_path,
        "@app.get('/notes')\n"
        "def listing(order: str, db=Depends(get_db), user=Depends(current_user)):\n"
        "    where = 'WHERE user_id = ?'\n"
        "    db.execute(f'SELECT id FROM notes {where}', (user.id,))\n"
        "    return db.execute(f'SELECT id FROM notes WHERE user_id = ? ORDER BY {order}', (user.id,))\n")
    assert [t for t in _titles(report, "likely") if "SQL" in t] == [
        "SQL on `notes` is built by inserting a function argument into the text"]
    assert [t for t in _titles(report, "unclear") if "SQL" in t] == ["SQL on `notes` is assembled from pieces"]


@pytest.mark.parametrize("statement, unknown", [
    ("SELECT id FROM orders WHERE {}", True), ("SELECT {} FROM orders", True), ("SELECT id, {} FROM orders", True), ("UPDATE orders SET {} WHERE id = ?", True),
    ("INSERT INTO orders (id, {}) VALUES ({}, {})", True), ("SELECT id FROM orders ORDER BY {}", True), ("SELECT id FROM orders WHERE a = {} AND {}", True),
    ("SELECT id FROM orders", False), ("SELECT id FROM orders WHERE id = {}", False), ("SELECT id FROM orders WHERE id IN ({}) AND x = '{}'", False),
    ("INSERT INTO orders (id) VALUES ({}, {})", False), ("INSERT INTO orders (id, user, name) VALUES ({}, {}, COALESCE({}, 'none'), NOW())", False),
    ("INSERT INTO orders (id) VALUES ((SELECT {} FROM bills))", True), ("INSERT INTO orders (id) VALUES (LOWER(SELECT {} FROM bills))", True),
    ("SELECT id FROM orders LIMIT {} OFFSET {}", False), ("SELECT id FROM orders WHERE d BETWEEN {} AND {}", False),
    ("SELECT id FROM orders WHERE name LIKE '%{}%'", False), ("SELECT id FROM orders WHERE id = ${} OR x = :{}", False),
])
def test_a_piece_put_into_a_statement_can_name_a_column_or_be_a_value(statement, unknown):
    assert data_access.is_open(statement) is unknown


@pytest.mark.parametrize("row", [
    "db.exec(select(Note).where(Note.id == note_id)).first()", "db.exec(statement).first()",
    "db.query(Note).filter(Note.id == note_id).one_or_none()", "db.scalar(select(Note).where(Note.id == note_id))",
    "(await db.execute(select(Note).where(Note.id == note_id))).scalar_one_or_none()",
    "(await db.execute(statement)).scalars().first()", "await db.get(Note, note_id)",
    "Note.query.get_or_404(note_id)", "Note.query.filter_by(id=note_id).first()"])
@pytest.mark.parametrize("does", ["db.delete(note)", "await db.delete(note)", "db.add(note)", "db.merge(note)"])
def test_a_row_that_a_query_gave_is_known_when_it_is_written(row, does):
    data = _data("async def handler(note_id, db):\n    statement = select(Note).where(Note.id == note_id)\n"
                 f"    note = {row}\n    {does}\n")
    assert ("write", "Note") in {(a.kind, a.table) for a in data.accesses}


@pytest.mark.parametrize("row", [
    "db.exec(select(Note.title)).first()", "db.exec(select(Note, User)).first()", "db.exec(select(Note)).all()",
    "cache.first()", "pick(select(Note))", "db.exec(statement).first()"])
def test_what_is_not_one_row_of_a_table_is_not_taken_for_one(row):
    data = _data("def handler(db, mine):\n    statement = select(Note)\n    statement = select(User)\n"
                 f"    note = {row}\n    db.delete(note)\n")
    assert "write" not in {a.kind for a in data.accesses}


@pytest.mark.parametrize("check, reported", [
    ("", True), ("    if note.user_id != user.id:\n        raise HTTPException(403)\n", False)])
def test_a_row_deleted_by_id_needs_an_owner_check(tmp_path, check, reported):
    (tmp_path / "app.py").write_text(
        "from fastapi import Depends, FastAPI\nfrom sqlmodel import Field, SQLModel, select\n\napp = FastAPI()\n\n\n"
        "class Note(SQLModel, table=True):\n    __tablename__ = 'notes'\n    id: int = Field(primary_key=True)\n"
        "    user_id: int = Field(foreign_key='users.id')\n    title: str\n\n\n"
        "class User(SQLModel, table=True):\n    __tablename__ = 'users'\n    id: int = Field(primary_key=True)\n\n\n"
        "@app.delete('/notes/{note_id}')\ndef remove(note_id: int, db=Depends(get_db), user=Depends(current_user)):\n"
        f"    note = db.exec(select(Note).where(Note.id == note_id)).first()\n{check}    db.delete(note)\n    db.commit()\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert any("without checking who owns" in title for title in _titles(report, "likely")) == reported


@pytest.mark.parametrize("keys, reported", [(("id", "user_id"), True), (("user_id",), False), (("id",), True)])
def test_an_owner_that_is_part_of_the_key_still_says_whose_row_it_is(tmp_path, keys, reported):
    key = {True: " = Field(primary_key=True)", False: ""}
    (tmp_path / "app.py").write_text(
        "from fastapi import Depends, FastAPI\nfrom sqlmodel import Field, SQLModel, select\n\napp = FastAPI()\n\n\n"
        "class Mail(SQLModel, table=True):\n    __tablename__ = 'mails'\n"
        f"    id: str{key['id' in keys]}\n    user_id: str{key['user_id' in keys]}\n\n\n"
        "@app.delete('/mails/{mail_id}')\ndef remove(mail_id: str, db=Depends(get_db), user=Depends(current_user)):\n"
        "    mail = db.exec(select(Mail).where(Mail.id == mail_id)).first()\n    db.delete(mail)\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert any("without checking who owns" in title for title in _titles(report, "likely")) == reported


@pytest.mark.parametrize("path, reported", [
    ("/auth/google", False), ("/auth/google/callback", False), ("/author/visit", True), ("/notes/visit", True)])
def test_a_sign_in_through_another_service_may_change_data_with_a_get(tmp_path, path, reported):
    (tmp_path / "app.py").write_text(
        "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n"
        f"@app.get('{path}')\ndef come_back(db=Depends(get_db)):\n    db.execute('UPDATE users SET seen = 1')\n")
    (tmp_path / "schema.sql").write_text("CREATE TABLE users (id INTEGER PRIMARY KEY, seen INTEGER);\n")
    report = app_audit.audit(app_audit.build_model(str(tmp_path)))
    assert (f"GET {path} changes `users`" in _titles(report, "likely")) == reported


# ── Ordinary statements against a real schema ─────────────────────────────────

SHOP = ("CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, email TEXT);\n"
        "CREATE TABLE orders (id INTEGER PRIMARY KEY, user_id INTEGER, status TEXT, total REAL, created_at TIMESTAMP);\n")


def _asked(tmp_path, statement):
    (tmp_path / "schema.sql").write_text(SHOP)
    (tmp_path / "app.py").write_text("from fastapi import Depends, FastAPI\napp = FastAPI()\n@app.get('/orders')\ndef every(db=Depends(get_db), user=Depends(current_user)):\n"
                                     f"    return db.execute({statement!r})\n")
    return _titles(app_audit.audit(app_audit.build_model(str(tmp_path))), "wrong_now")


@pytest.mark.parametrize("statement", [
    "SELECT id FROM orders WHERE status = 'removed from cart' AND user_id = ?",
    "SELECT id FROM orders -- taken from the old list\nWHERE id = ?",
    "SELECT id FROM orders /* it's set by a job from outside */ WHERE id = ?",
    "SELECT o.id FROM orders o WHERE o.total > (SELECT AVG(p.total) FROM orders p WHERE p.user_id = o.user_id)",
    "SELECT EXTRACT(MONTH FROM created_at), TRIM(BOTH ' ' FROM status) FROM orders WHERE id = ?",
    "SELECT id FROM orders WHERE created_at::date >= ? AND total IS DISTINCT FROM ?",
    "SELECT lower(status) AS short FROM orders WHERE short = ?",
    'SELECT "id" FROM "public"."orders" WHERE "user_id" = ?',
    "SELECT orders.id FROM orders, users WHERE orders.user_id = users.id",
    "SELECT one FROM unnest(?) AS one",
    "SELECT mine.id FROM (SELECT id FROM orders) AS mine WHERE mine.id = ?",
    "SELECT id FROM auth.users WHERE id = ?",
    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'",
    "SELECT id FROM orders WHERE :most >= total AND status ILIKE ? AND rowid = ?",
    "UPDATE orders SET status = 'sent' FROM users u WHERE u.id = orders.user_id AND u.email = ?",
    "DELETE FROM orders USING users WHERE users.id = orders.user_id AND users.email = ?",
    "INSERT INTO orders (user_id, status) SELECT id, 'new' FROM users WHERE email = ? ON CONFLICT DO NOTHING",
    "SELECT CASE WHEN total > 10 THEN 'big' ELSE 'small' END FROM orders WHERE NOT status = ? AND created_at < CURRENT_TIMESTAMP",
    'UPDATE "orders" SET "status" = ? WHERE "id" = ? AND EXISTS (SELECT 1 FROM "users" u WHERE u."id" = ? AND u."email" IN (?))',
    'INSERT INTO "orders" ("user_id", "status") SELECT u."id", ? FROM "users" u WHERE lower(u."email") = ?',
    "DELETE FROM `orders` WHERE `user_id` IN (SELECT `id` FROM `users` WHERE `email` = ?)",
    "UPDATE [orders] SET [status] = ? WHERE [user_id] IN (SELECT [id] FROM [users] WHERE [email] = ?)",
    "UPDATE o SET status = ? FROM orders o JOIN users u ON u.id = o.user_id WHERE u.email = ?"])
def test_an_ordinary_statement_is_no_fault(tmp_path, statement):
    assert _asked(tmp_path, statement) == []


@pytest.mark.parametrize("statement, missing", [
    ("SELECT id FROM orders WHERE statuss = ?", "column `orders.statuss`"), ("UPDATE orders SET sent_at = ? WHERE id = ?", "column `orders.sent_at`"),
    ("DELETE FROM orders WHERE owner = ?", "column `orders.owner`"), ('UPDATE "orders" SET "sent_at" = ? WHERE "id" = ?', "column `orders.sent_at`"),
    ('UPDATE "orders" SET "status" = ? WHERE EXISTS (SELECT 1 FROM "parcels" p WHERE p."id" = ?)', "table `parcels`"), ("SELECT id FROM order_items WHERE id = ?", "table `order_items`"),
    ("SELECT orders.id FROM orders, carts WHERE orders.id = carts.id", "table `carts`"), ("SELECT id FROM orders WHERE id IN (SELECT order_id FROM parcels)", "table `parcels`")])
def test_a_name_that_the_database_does_not_know_is_still_found(tmp_path, statement, missing):
    assert len(_asked(tmp_path, statement)) == 1 and missing in _asked(tmp_path, statement)[0]


@pytest.mark.parametrize("check, looks", [
    ("if order.user != user:\n        raise HTTPException(403)", True), ("if order not in user.orders:\n        raise HTTPException(404)", True),
    ("if not user.can_access(order):\n        raise HTTPException(403)", True), ("if not user.canAccess(order):\n        raise HTTPException(403)", True),
    ("found = db.query(Order).join(User).filter(User.id == user.id).first()", True),
    ("if order.status != 'new':\n        raise HTTPException(409)", False), ("if order.user == 'nobody':\n        raise HTTPException(409)", False),
    ("if order.id == other.id:\n        raise HTTPException(409)", False)])
def test_ways_to_ask_whose_row_it_is(check, looks):
    data = _data(f"def handler(order_id, db, user):\n    order = db.get(Order, order_id)\n    {check}\n    db.delete(order)\n")
    assert (data_access.GUARD in data.checked) == looks
