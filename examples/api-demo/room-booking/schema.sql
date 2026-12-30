-- The database of the demonstration room booking API. The library is made up.

CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    email         TEXT NOT NULL,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL DEFAULT 'patron' CHECK (role IN ('patron', 'staff'))
);

CREATE TABLE sessions (
    token      TEXT PRIMARY KEY,
    user_id    INTEGER NOT NULL REFERENCES users(id),
    expires_at TEXT NOT NULL
);

CREATE TABLE rooms (
    id    INTEGER PRIMARY KEY,
    name  TEXT NOT NULL UNIQUE,
    seats INTEGER NOT NULL
);

CREATE TABLE bookings (
    id        INTEGER PRIMARY KEY,
    room_id   INTEGER NOT NULL REFERENCES rooms(id),
    user_id   INTEGER NOT NULL REFERENCES users(id),
    starts_at TEXT NOT NULL,
    ends_at   TEXT NOT NULL,
    purpose   TEXT NOT NULL,
    status    TEXT NOT NULL DEFAULT 'booked' CHECK (status IN ('booked', 'canceled'))
);
