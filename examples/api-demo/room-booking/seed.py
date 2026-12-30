"""
Make a fresh demonstration database: made-up people, rooms and bookings.

    python seed.py rooms.db

The passwords are written here because the application is a demonstration that runs on your own
machine. An application with real people in it must never do this.
"""

import sqlite3
import sys
from pathlib import Path

from app import hash_password

PEOPLE = [   # id, email, name, password, role
    (1, "pat@example.com", "Pat Example", "demo-patron-1", "patron"),
    (2, "lee@example.com", "Lee Example", "demo-patron-2", "patron"),
    (3, "desk@example.com", "Front Desk", "demo-staff-1", "staff"),
]
ROOMS = [(1, "Reading room", 8), (2, "Study room", 4)]
BOOKINGS = [   # id, room, person, starts, ends, purpose
    (1, 1, 1, "2027-03-01T10:00:00", "2027-03-01T12:00:00", "Book club"),
    (2, 1, 2, "2027-03-01T14:00:00", "2027-03-01T15:00:00", "Job interview"),
]


def seed(path: str) -> None:
    db = sqlite3.connect(path)
    db.executescript((Path(__file__).parent / "schema.sql").read_text(encoding="utf-8"))
    for number, email, name, password, role in PEOPLE:
        db.execute("INSERT INTO users (id, email, name, password_hash, role) VALUES (?, ?, ?, ?, ?)",
                   (number, email, name, hash_password(password), role))
    db.executemany("INSERT INTO rooms (id, name, seats) VALUES (?, ?, ?)", ROOMS)
    db.executemany("INSERT INTO bookings (id, room_id, user_id, starts_at, ends_at, purpose) VALUES (?, ?, ?, ?, ?, ?)",
                   BOOKINGS)
    db.commit()
    db.close()


if __name__ == "__main__":
    if len(sys.argv) != 2 or Path(sys.argv[1]).exists():
        raise SystemExit("usage: python seed.py NEW_FILE.db   (the file must not exist yet)")
    seed(sys.argv[1])
    print("Made " + sys.argv[1])
