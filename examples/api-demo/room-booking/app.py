"""
Room booking API for a made-up town library. A demonstration application to test, not to use.

It has faults on purpose. ../README.md lists them. Run it on your own machine only.
"""

import hashlib
import os
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from typing import List

from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, NaiveDatetime

DATABASE = os.environ.get("ROOMS_DB", "rooms.db")
LONGEST_BOOKING = timedelta(hours=4)
SIGN_IN_LASTS = timedelta(hours=8)

app = FastAPI(title="Room booking (demonstration)", openapi_url=None)   # the API spec is openapi.yaml


# ── What is sent and what comes back ──────────────────────────────────────────


class NewAccount(BaseModel):
    email: str = Field(pattern=r"^[^@\s]+@[^@\s]+$")
    name: str = Field(min_length=1)
    password: str = Field(min_length=8)


class Account(BaseModel):
    id: int
    email: str
    name: str


class SignIn(BaseModel):
    email: str
    password: str


class SignedIn(BaseModel):
    access_token: str


class NewRoom(BaseModel):
    name: str = Field(min_length=1)
    seats: int = Field(ge=1)


class Room(BaseModel):
    id: int
    name: str
    seats: int


class TakenTime(BaseModel):
    starts_at: str
    ends_at: str
    booked_by: str


class NewBooking(BaseModel):
    room_id: int
    starts_at: NaiveDatetime
    ends_at: NaiveDatetime
    purpose: str = Field(min_length=1)


class NewTime(BaseModel):
    starts_at: NaiveDatetime
    ends_at: NaiveDatetime


class Booking(BaseModel):
    id: int
    room_id: int
    starts_at: str
    ends_at: str
    purpose: str
    status: str
    booked_by: str


# ── The database, passwords and sign-in ───────────────────────────────────────


def get_db():
    db = sqlite3.connect(DATABASE, check_same_thread=False, isolation_level=None)   # each statement is saved at once
    db.row_factory = sqlite3.Row
    try:
        yield db
    finally:
        db.close()


def hash_password(password: str, salt: str = "") -> str:
    salt = salt or secrets.token_hex(8)
    return salt + "$" + hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 50_000).hex()


def same_password(password: str, stored: str) -> bool:
    return secrets.compare_digest(hash_password(password, stored.split("$")[0]), stored)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def current_user(authorization: str = Header(""), db=Depends(get_db)):
    """The person whose token came with the request."""
    row = db.execute("SELECT u.id, u.email, u.role FROM sessions s JOIN users u ON u.id = s.user_id "
                     "WHERE s.token = ? AND s.expires_at > ?", (authorization.partition(" ")[2], now())).fetchone()
    if row is None:
        raise HTTPException(401, "Sign in first")
    return row


def require_staff(user=Depends(current_user)):
    if user["role"] != "staff":
        raise HTTPException(403, "This is for library staff")
    return user


# ── Accounts ──────────────────────────────────────────────────────────────────


@app.post("/api/accounts", response_model=Account, status_code=201)
def open_account(body: NewAccount, db=Depends(get_db)):
    new = db.execute("INSERT INTO users (email, name, password_hash) VALUES (?, ?, ?)",
                     (body.email, body.name, hash_password(body.password)))
    return {"id": new.lastrowid, "email": body.email, "name": body.name}


@app.post("/api/sign-in", response_model=SignedIn)
def sign_in(body: SignIn, db=Depends(get_db)):
    user = db.execute("SELECT id, password_hash FROM users WHERE email = ?", (body.email,)).fetchone()
    if user is None or not same_password(body.password, user["password_hash"]):
        raise HTTPException(401, "That email address and password do not match an account")
    token = secrets.token_urlsafe(24)
    expires_at = (datetime.now(timezone.utc) + SIGN_IN_LASTS).isoformat(timespec="seconds")
    db.execute("INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)", (token, user["id"], expires_at))
    return {"access_token": token, "expires_at": expires_at}


# ── Rooms ─────────────────────────────────────────────────────────────────────


@app.get("/api/rooms", response_model=List[Room])
def list_rooms(db=Depends(get_db)):
    return [dict(row) for row in db.execute("SELECT id, name, seats FROM rooms ORDER BY id")]


@app.get("/api/rooms/{room_id}/calendar", response_model=List[TakenTime])
def room_calendar(room_id: int, db=Depends(get_db)):
    if db.execute("SELECT id FROM rooms WHERE id = ?", (room_id,)).fetchone() is None:
        raise HTTPException(404, "There is no room with that number")
    rows = db.execute("SELECT b.starts_at, b.ends_at, u.email AS booked_by FROM bookings b "
                      "JOIN users u ON u.id = b.user_id WHERE b.room_id = ? AND b.status = 'booked' "
                      "ORDER BY b.starts_at", (room_id,))
    return [dict(row) for row in rows]


# ── Bookings ──────────────────────────────────────────────────────────────────


def find_booking(db, booking_id: int):
    row = db.execute("SELECT b.id, b.room_id, b.user_id, b.starts_at, b.ends_at, b.purpose, b.status, "
                     "u.email AS booked_by FROM bookings b JOIN users u ON u.id = b.user_id WHERE b.id = ?",
                     (booking_id,)).fetchone()
    if row is None:
        raise HTTPException(404, "There is no booking with that number")
    return row


def check_times(starts_at: datetime, ends_at: datetime) -> None:
    if ends_at <= starts_at:
        raise HTTPException(422, "A booking must end after it starts")
    if ends_at - starts_at > LONGEST_BOOKING:
        raise HTTPException(422, "A booking can last four hours at most")


def check_room_is_free(db, room_id: int, starts_at: datetime, but_not: int = 0) -> None:
    taken = db.execute("SELECT id FROM bookings WHERE room_id = ? AND starts_at = ? AND status = 'booked' AND id != ?",
                       (room_id, starts_at.isoformat(), but_not)).fetchone()
    if taken is not None:
        raise HTTPException(409, "The room is already booked at that time")


@app.get("/api/bookings", response_model=List[Booking])
def my_bookings(user=Depends(current_user), db=Depends(get_db)):
    rows = db.execute("SELECT b.id, b.room_id, b.starts_at, b.ends_at, b.purpose, b.status, u.email AS booked_by "
                      "FROM bookings b JOIN users u ON u.id = b.user_id WHERE b.user_id = ? ORDER BY b.starts_at",
                      (user["id"],))
    return [dict(row) for row in rows]


@app.post("/api/bookings", response_model=Booking, status_code=201)
def book_room(body: NewBooking, user=Depends(current_user), db=Depends(get_db)):
    check_times(body.starts_at, body.ends_at)
    check_room_is_free(db, body.room_id, body.starts_at)
    new = db.execute("INSERT INTO bookings (room_id, user_id, starts_at, ends_at, purpose) VALUES (?, ?, ?, ?, ?)",
                     (body.room_id, user["id"], body.starts_at.isoformat(), body.ends_at.isoformat(), body.purpose))
    return dict(find_booking(db, new.lastrowid))


@app.get("/api/bookings/{booking_id}", response_model=Booking)
def read_booking(booking_id: int, user=Depends(current_user), db=Depends(get_db)):
    return dict(find_booking(db, booking_id))


@app.patch("/api/bookings/{booking_id}", response_model=Booking)
def move_booking(booking_id: int, body: NewTime, user=Depends(current_user), db=Depends(get_db)):
    booking = find_booking(db, booking_id)
    if booking["user_id"] != user["id"] and user["role"] != "staff":
        raise HTTPException(403, "This booking belongs to someone else")
    check_times(body.starts_at, body.ends_at)
    check_room_is_free(db, booking["room_id"], body.starts_at, but_not=booking_id)
    db.execute("UPDATE bookings SET starts_at = ?, ends_at = ?, updated_at = ? WHERE id = ?",
               (body.starts_at.isoformat(), body.ends_at.isoformat(), now(), booking_id))
    return dict(find_booking(db, booking_id))


@app.delete("/api/bookings/{booking_id}", response_model=Booking)
def cancel_booking(booking_id: int, db=Depends(get_db)):
    find_booking(db, booking_id)
    db.execute("UPDATE bookings SET status = 'canceled' WHERE id = ?", (booking_id,))
    return dict(find_booking(db, booking_id))


# ── Library staff ─────────────────────────────────────────────────────────────


@app.get("/api/staff/bookings", response_model=List[Booking])
def all_bookings(user=Depends(current_user), db=Depends(get_db)):
    rows = db.execute("SELECT b.id, b.room_id, b.starts_at, b.ends_at, b.purpose, b.status, u.email AS booked_by "
                      "FROM bookings b JOIN users u ON u.id = b.user_id ORDER BY b.starts_at")
    return [dict(row) for row in rows]


@app.post("/api/staff/rooms", response_model=Room, status_code=201)
def add_room(body: NewRoom, user=Depends(require_staff), db=Depends(get_db)):
    if db.execute("SELECT id FROM rooms WHERE name = ?", (body.name,)).fetchone() is not None:
        raise HTTPException(409, "There is already a room with that name")
    new = db.execute("INSERT INTO rooms (name, seats) VALUES (?, ?)", (body.name, body.seats))
    return {"id": new.lastrowid, "name": body.name, "seats": body.seats}
