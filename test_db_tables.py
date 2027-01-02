"""The tables of an application (db_tables.py): what its SQL, its migrations and its SQLAlchemy models make, change and rename.

Each case is a small application and the faults that it really has. "Wrong now" is said as a fact, so a column that a later file adds
must never be called missing, and a column that no file makes has to be found.
"""

import pytest

import app_audit
import db_tables


@pytest.fixture
def wrong_now(tmp_path):
    def run(files):
        for name, text in files.items():
            path = tmp_path / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        found = app_audit.audit(app_audit.build_model(str(tmp_path))).findings
        return sorted(f.title.split("`")[1] for f in found if f.group == "wrong_now")
    return run


# ── SQL ───────────────────────────────────────────────────────────────────────

ORDERS = "CREATE TABLE orders (id serial PRIMARY KEY, total int NOT NULL);\n"


def asks(sql):
    """An application of one route that runs a statement."""
    return ("import psycopg\nfrom fastapi import FastAPI\n\napp = FastAPI()\nconn = psycopg.connect('dbname=shop')\n\n\n"
            f"@app.get('/x')\ndef x(v: str = ''):\n    return conn.execute({sql!r}, (v,)).fetchall()\n")


@pytest.mark.parametrize("schema, sql, missing", [
    (ORDERS, "SELECT id FROM orders WHERE total = %s", []),
    (ORDERS, "SELECT id FROM orders WHERE colour = %s", ["orders.colour"]),
    (ORDERS, "SELECT id FROM invoices WHERE total = %s", ["invoices"]),
    # What stands between the brackets of MySQL is not always a column, and a comma may stand in a default.
    ("CREATE TABLE `orders` (\n `id` int NOT NULL AUTO_INCREMENT,\n `key` varchar(20) DEFAULT 'a,b(c',\n `index` int,\n PRIMARY KEY (`id`),\n UNIQUE KEY `uq` (`key`),\n"
     " KEY `idx` (`index`),\n CONSTRAINT `c` CHECK (`index` > 0)\n) ENGINE=InnoDB COMMENT='all (orders)';\n", "SELECT id FROM orders WHERE `key` = %s", []),
    ("CREATE TABLE `orders` (\n `id` int,\n PRIMARY KEY (`id`),\n KEY `status` (`id`)\n) ENGINE=InnoDB;\n", "SELECT id FROM orders WHERE status = %s", ["orders.status"]),
    ("CREATE TABLE [dbo].[orders] (\n [id] INT IDENTITY(1,1) PRIMARY KEY,\n [Total] DECIMAL(10,2)\n)\nGO\nALTER TABLE [dbo].[orders] ADD [note] NVARCHAR(MAX)\nGO\n"
     "ALTER TABLE [dbo].[orders] ADD [paid] BIT\nGO\n", "SELECT id FROM orders WHERE note = %s AND paid = 1 AND total > 3", []),
    ("CREATE TABLE orders (id serial PRIMARY KEY, \"Total\" int);\n", "SELECT id FROM orders WHERE \"Total\" = %s", []),
    # One statement may change several columns.
    (ORDERS + "ALTER TABLE orders ADD COLUMN a text, ADD COLUMN IF NOT EXISTS b text NOT NULL DEFAULT 'x;y', DROP COLUMN total;\n", "SELECT id FROM orders WHERE a = %s AND b = '1'", []),
    (ORDERS + "ALTER TABLE orders DROP COLUMN total;\n", "SELECT id FROM orders WHERE total = %s", ["orders.total"]),
    (ORDERS + "ALTER TABLE orders RENAME COLUMN total TO amount;\n", "SELECT id FROM orders WHERE amount = %s", []),
    (ORDERS + "ALTER TABLE orders RENAME total TO amount;\n", "SELECT id FROM orders WHERE total = %s", ["orders.total"]),
    (ORDERS + "ALTER TABLE `orders` CHANGE `total` `amount` INT NOT NULL;\n", "SELECT id FROM orders WHERE amount = %s", []),
    # A table may get another name, and another table its name.
    (ORDERS + "ALTER TABLE orders RENAME TO purchases;\n", "SELECT id FROM purchases WHERE total = %s", []),
    (ORDERS + "CREATE TABLE users (id serial PRIMARY KEY);\nALTER TABLE orders RENAME TO purchases;\n", "SELECT id FROM orders WHERE total = %s", ["orders"]),
    (ORDERS + "ALTER TABLE orders RENAME TO purchases;\nCREATE VIEW orders AS SELECT * FROM purchases;\n", "SELECT id FROM orders WHERE total = %s", []),
    (ORDERS + "CREATE TABLE new_orders (id serial PRIMARY KEY, total int, note text);\nINSERT INTO new_orders SELECT id, total, '' FROM orders;\nDROP TABLE orders;\n"
     "ALTER TABLE new_orders RENAME TO orders;\n", "SELECT id FROM orders WHERE note = %s", []),
    # Made from another table.
    ("CREATE TABLE orders (id int, day date) PARTITION BY RANGE (day);\nCREATE TABLE orders_2026 PARTITION OF orders FOR VALUES FROM ('2026-01-01') TO ('2027-01-01');\n",
     "SELECT id FROM orders_2026 WHERE day = %s", []),
    (ORDERS + "CREATE TABLE old_orders (LIKE orders INCLUDING ALL, note text);\n", "SELECT id FROM old_orders WHERE note = %s AND total = 1", []),
    (ORDERS + "CREATE TABLE old_orders (LIKE orders INCLUDING ALL, note text);\n", "SELECT id FROM old_orders WHERE colour = %s", ["old_orders.colour"]),
    (ORDERS + "CREATE TABLE big_orders AS SELECT id, total FROM orders WHERE total > 100;\n", "SELECT id FROM big_orders WHERE total = %s", []),
    # Nobody can tell what a loop over all tables adds to one of them.
    (ORDERS + "DO $$ DECLARE t text; BEGIN FOR t IN SELECT tablename FROM pg_tables LOOP EXECUTE format('ALTER TABLE %I ADD COLUMN tenant_id int', t); END LOOP; END $$;\n",
     "SELECT id FROM orders WHERE tenant_id = %s", []),
    (ORDERS + "DO $$ BEGIN IF NOT EXISTS (SELECT 1) THEN ALTER TABLE orders ADD COLUMN note text; END IF; END $$;\n", "SELECT id FROM orders WHERE note = %s", []),
])
def test_what_a_schema_makes_and_changes(wrong_now, schema, sql, missing):
    assert wrong_now({"schema.sql": schema, "app.py": asks(sql)}) == missing


@pytest.mark.parametrize("files, sql, missing", [
    # Two databases, each with a table of the same name.
    ({"a/schema.sql": "CREATE TABLE users (id serial PRIMARY KEY, nick text);\n", "b/schema.sql": "CREATE TABLE users (id serial PRIMARY KEY, mail text);\n"},
     "SELECT id FROM users WHERE mail = %s AND nick = 'a' AND phone = '1'", ["users.phone"]),
    # Files that take a change back are not run.
    ({"1.up.sql": ORDERS, "1.down.sql": "DROP TABLE orders;\n", "2.up.sql": "ALTER TABLE orders ADD COLUMN note text;\n", "2.down.sql": "ALTER TABLE orders DROP COLUMN note;\n"},
     "SELECT id FROM orders WHERE note = %s", []),
    ({"1.sql": ORDERS, "2.sql": "ALTER TABLE orders ADD COLUMN note text;\n", "2_rollback.sql": "ALTER TABLE orders DROP COLUMN note;\n"}, "SELECT id FROM orders WHERE note = %s", []),
    ({"V1__init.sql": ORDERS, "V2__note.sql": "ALTER TABLE orders ADD COLUMN note text;\n", "U2__note.sql": "ALTER TABLE orders DROP COLUMN note;\n"},
     "SELECT id FROM orders WHERE note = %s", []),
    ({"schema.sql": ORDERS, "zz_teardown.sql": "DROP TABLE IF EXISTS orders CASCADE;\n"}, "SELECT id FROM orders WHERE total = %s", []),
    # Changes that stand in code.
    ({"schema.sql": ORDERS, "up.py": "conn.execute('ALTER TABLE orders ADD COLUMN note text')\n"}, "SELECT id FROM orders WHERE note = %s", []),
    ({"schema.sql": ORDERS, "up.py": "for name, kind in COLUMNS:\n    conn.execute(f'ALTER TABLE orders ADD COLUMN {name} {kind}')\n"}, "SELECT id FROM orders WHERE note = %s", []),
    ({"schema.sql": ORDERS + "CREATE TABLE users (id serial PRIMARY KEY);\n", "up.py": "conn.execute('ALTER TABLE users ADD COLUMN note text')\n"},
     "SELECT id FROM orders WHERE note = %s", ["orders.note"]),
    ({"schema.sql": ORDERS, "versions/1.py": "def upgrade():\n    op.add_column('orders', sa.Column('note', sa.Text()))\n"}, "SELECT id FROM orders WHERE note = %s", []),
    ({"schema.sql": ORDERS, "versions/1.py": "def upgrade():\n    with op.batch_alter_table('orders') as b:\n        b.add_column(sa.Column('note', sa.Text()))\n"},
     "SELECT id FROM orders WHERE note = %s", []),
    ({"schema.sql": ORDERS, "migrations/1.js": "exports.up = (knex) => knex.schema.alterTable('orders', (t) => {\n  t.string('note');\n});\n"}, "SELECT id FROM orders WHERE note = %s", []),
    # A library whose tables are not read may have made the one that is missing.
    ({"schema.sql": ORDERS, "models.py": "from peewee import *\n\n\nclass Invoice(Model):\n    total = IntegerField()\n"}, "SELECT id FROM invoice WHERE total = %s", []),
])
def test_what_other_files_change(wrong_now, files, sql, missing):
    assert wrong_now({**files, "app.py": asks(sql)}) == missing


# ── SQLAlchemy ────────────────────────────────────────────────────────────────

ALCHEMY = "from sqlalchemy import *\nfrom sqlalchemy.orm import *\n\n\nclass Base(DeclarativeBase):\n    pass\n\n\n"
ORDER = "class Order(Base):\n    __tablename__ = 'orders'\n    id: Mapped[int] = mapped_column(primary_key=True)\n"
STAMPED = "class Stamped:\n    created_at = Column(DateTime)\n\n\n" + ORDER.replace("(Base)", "(Stamped, Base)")
NAMED = ("class Named:\n    @declared_attr.directive\n    def __tablename__(cls):\n        return cls.__name__.lower() + 's'\n\n    id: Mapped[int] = mapped_column(primary_key=True)\n\n\n"
         "class Order(Named, Base):\n    total: Mapped[int]\n")
TAGS = "tags = Table('tags', Base.metadata, Column('order_id', ForeignKey('orders.id'), primary_key=True), Column('name', String, primary_key=True))\n\n\n" + ORDER
GIFT = "    total: Mapped[int]\n\n\nclass Gift(Order):\n    __tablename__ = 'gifts'\n    id: Mapped[int] = mapped_column(ForeignKey('orders.id'), primary_key=True)\n    card: Mapped[str]\n"


@pytest.mark.parametrize("models, sql, missing", [
    (ORDER + "    title: Mapped[str]\n    note: Mapped[str | None] = mapped_column(Text)\n", "SELECT id FROM orders WHERE title = :v AND note = ''", []),
    (ORDER + "    title: Mapped[str]\n", "SELECT id FROM orders WHERE colour = :v", ["orders.colour"]),
    (ORDER + "    made: Mapped[int] = mapped_column('created', Integer)\n", "SELECT id FROM orders WHERE created = :v", []),
    (STAMPED, "SELECT id FROM orders WHERE created_at > :v", []),
    (STAMPED, "SELECT id FROM orders WHERE updated_at > :v", ["orders.updated_at"]),
    ("from fastapi_users.db import SQLAlchemyBaseUserTable\n\n\nclass User(SQLAlchemyBaseUserTable[int], Base):\n    __tablename__ = 'users'\n    id: Mapped[int] = mapped_column(primary_key=True)\n",
     "SELECT id FROM users WHERE email = :v", []),
    (NAMED, "SELECT id FROM orders WHERE total = :v", []),
    (NAMED, "SELECT id FROM order_items WHERE total = :v", ["order_items"]),
    (NAMED.replace("cls.__name__.lower() + 's'", "tableize(cls.__name__)").replace("Order(", "OrderItem(") + ORDER, "SELECT id FROM order_items WHERE total = :v", []),
    (ORDER + "    kind: Mapped[str]\n\n\nclass Gift(Order):\n    card: Mapped[str]\n", "SELECT id FROM orders WHERE card = :v", []),      # one table for both
    (ORDER + GIFT, "SELECT id FROM gifts WHERE card = :v", []),
    (ORDER + GIFT, "SELECT id FROM gifts WHERE total = :v", ["gifts.total"]),                                                       # a table for each
    (TAGS, "SELECT order_id FROM tags WHERE name = :v", []),
    (TAGS, "SELECT order_id FROM tags WHERE colour = :v", ["tags.colour"]),
    ("from typing import Annotated\nintpk = Annotated[int, mapped_column(primary_key=True)]\n\n\nclass Order(Base):\n    __tablename__ = 'orders'\n    id: Mapped[intpk]\n    total: Mapped[int]\n",
     "SELECT id FROM orders WHERE total = :v", []),
])
def test_what_the_models_of_sqlalchemy_make(wrong_now, models, sql, missing):
    assert wrong_now({
        "models.py": ALCHEMY + models,
        "db.py": "from sqlalchemy import create_engine\nfrom sqlalchemy.orm import Session\n\nengine = create_engine('sqlite:///x.db')\n\n\ndef get_db():\n    with Session(engine) as db:\n        yield db\n",
        "app.py": "from fastapi import Depends, FastAPI\nfrom sqlalchemy import text\nfrom db import get_db\n\napp = FastAPI()\n\n\n@app.get('/x')\ndef x(v: str = '', db=Depends(get_db)):\n"
                  f"    return db.execute(text({sql!r}), {{'v': v}}).all()\n"}) == missing


@pytest.mark.parametrize("models, sql, missing", [
    ("class UserAPIKey(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n", "SELECT id FROM user_api_key", []),
    ("class OrderItem(db.Model):\n    id = db.Column(db.Integer, primary_key=True)\n", "SELECT id FROM order_items", ["order_items"]),
    ("class Model(db.Model):\n    __abstract__ = True\n    id = db.Column(db.Integer, primary_key=True)\n\n\nclass Item(Model):\n    label = db.Column(db.String)\n",
     "SELECT id FROM item WHERE label = 'a'", []),
])
def test_the_names_that_flask_sqlalchemy_gives(wrong_now, models, sql, missing):
    assert wrong_now({"app.py": "from flask import Flask, jsonify\nfrom flask_sqlalchemy import SQLAlchemy\nfrom sqlalchemy import text\n\napp = Flask(__name__)\ndb = SQLAlchemy(app)\n\n\n"
                      f"{models}\n\n@app.get('/x')\ndef x():\n    return jsonify(list(db.session.execute(text({sql!r})).scalars()))\n"}) == missing


def test_sqlmodel_takes_the_fields_of_the_class_it_is_made_of(tmp_path):
    (tmp_path / "models.py").write_text("from sqlmodel import Field, SQLModel\n\n\nclass HeroBase(SQLModel):\n    power: str\n\n\n"
                                        "class Hero(HeroBase, table=True):\n    id: int | None = Field(default=None, primary_key=True)\n")
    (table,) = app_audit.build_model(str(tmp_path)).tables
    assert table.name == "hero" and {c.name for c in table.columns} == {"id", "power"}


@pytest.mark.parametrize("name, takes_back", [
    ("db/002_note.down.sql", True), ("down/002.sql", True), ("2_rollback.sql", True), ("db/U2__note.sql", True), ("undo-2.sql", True),
    ("db/002_note.up.sql", False), ("V2__note.sql", False), ("downloads.sql", False), ("USERS__1.sql", False), ("countdown.sql", False)])
def test_a_file_that_takes_a_change_back_says_so_in_its_name(name, takes_back):
    assert bool(db_tables.TAKES_BACK.search(name)) is takes_back
