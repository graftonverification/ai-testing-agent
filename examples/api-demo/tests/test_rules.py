"""Rule tests for the room booking demonstration API, written from its requirements."""
import os
import sqlite3
import uuid
from datetime import datetime
from functools import lru_cache

import pytest
import requests

URL = os.environ.get("ROOMS_URL", "").rstrip("/")
pytestmark = pytest.mark.skipif(not URL, reason="ROOMS_URL is not set, so there is no application to test")

PAT = ("pat@example.com", "DEMO_PATRON_PASSWORD")
STAFF = ("desk@example.com", "DEMO_STAFF_PASSWORD")
DAY = "2028-05-10T"  # every test uses its own new room, so the day never clashes


# ---- helpers ----

def call(method, path, token=None, body=None):
    headers = {"Authorization": "Bearer " + token} if token else {}
    return requests.request(method, URL + path, headers=headers, json=body, timeout=10)


def need(response, status, step):
    """A step that only prepares a test: failing here is a setup problem, not a finding."""
    if response.status_code != status:
        raise RuntimeError("setup: %s answered %s, expected %s" % (step, response.status_code, status))
    return response.json()


def sign_in(email, password):
    return need(call("POST", "/api/sign-in", body={"email": email, "password": password}),
                200, "signing in")["access_token"]


@lru_cache(maxsize=None)
def known(account):
    email, variable = account
    if not os.environ.get(variable):
        raise RuntimeError("setup: %s is not set" % variable)
    return sign_in(email, os.environ[variable])


def unique(word):
    return "%s-%s" % (word, uuid.uuid4().hex[:12])


def new_patron():
    email = unique("patron") + "@example.com"
    password = uuid.uuid4().hex
    need(call("POST", "/api/accounts", body={"email": email, "name": "Test Patron", "password": password}),
         201, "opening an account")
    return email, sign_in(email, password)


def new_room():
    body = {"name": unique("room"), "seats": 6}
    return need(call("POST", "/api/staff/rooms", known(STAFF), body), 201, "adding a room")["id"]


def times(start, end):
    return {"starts_at": DAY + start + ":00", "ends_at": DAY + end + ":00"}


def book(token, room, start, end, purpose="meeting"):
    body = dict(times(start, end), room_id=room, purpose=purpose)
    return call("POST", "/api/bookings", token, body)


def booked(token, room, start, end, purpose="meeting"):
    return need(book(token, room, start, end, purpose), 201, "booking a room")["id"]


def when(text):
    return datetime.fromisoformat(text.replace(" ", "T"))


def span(start, end):
    return (when(DAY + start), when(DAY + end))


def calendar(room):
    taken = need(call("GET", "/api/rooms/%s/calendar" % room), 200, "reading the calendar")
    return [(when(t["starts_at"]), when(t["ends_at"])) for t in taken]


@pytest.fixture
def db():
    path = os.environ.get("ROOMS_DB")
    if not path:
        pytest.skip("ROOMS_DB is not set, so the database cannot be read")

    def query(sql, *values):
        connection = sqlite3.connect("file:" + path + "?mode=ro", uri=True, timeout=10)
        try:
            return connection.execute(sql, values).fetchall()
        finally:
            connection.close()

    return query


def active_times(db, room):
    rows = db("SELECT starts_at, ends_at FROM bookings WHERE room_id = ? AND status = 'booked'", room)
    return sorted((when(s), when(e)) for s, e in rows)


def stored(db, booking):
    rows = db("SELECT starts_at, ends_at, status FROM bookings WHERE id = ?", booking)
    if not rows:
        return None
    return (when(rows[0][0]), when(rows[0][1]), rows[0][2])


# ---- tests ----

# Requirement: REQ-1
def test_anyone_can_see_the_rooms_without_signing_in():
    room = new_room()
    answer = call("GET", "/api/rooms")
    assert answer.status_code == 200, "asked for the rooms without signing in, and the API answered %s" % answer.status_code
    assert room in [r["id"] for r in answer.json()], "asked for the rooms, and room %s was missing from the list" % room


# Requirement: REQ-1
def test_anyone_can_see_when_a_room_is_taken_without_signing_in():
    room = new_room()
    booked(known(PAT), room, "10:00", "11:00")
    answer = call("GET", "/api/rooms/%s/calendar" % room)
    assert answer.status_code == 200, "asked for a calendar without signing in, and the API answered %s" % answer.status_code
    shown = [(when(t["starts_at"]), when(t["ends_at"])) for t in answer.json()]
    assert shown == [span("10:00", "11:00")], "booked 10:00 to 11:00, and the calendar listed %s entries that do not match it" % len(shown)


# Requirement: REQ-2
def test_the_calendar_never_shows_who_booked_or_what_for():
    room = new_room()
    email, token = new_patron()
    purpose = unique("private-purpose")
    booked(token, room, "10:00", "11:00", purpose)
    for who, viewer in (("nobody", None), ("staff", known(STAFF))):
        answer = call("GET", "/api/rooms/%s/calendar" % room, viewer)
        need(answer, 200, "reading the calendar")
        extra = sorted({key for entry in answer.json() for key in entry} - {"starts_at", "ends_at"})
        leaked = email in answer.text or purpose in answer.text or "Test Patron" in answer.text
        assert not leaked, "read the calendar signed in as %s, and it showed who booked or what for" % who
        assert not {"booked_by", "user_id", "purpose"} & set(extra), "read the calendar signed in as %s, and it had the fields %s" % (who, extra)


# Requirement: REQ-3
def test_a_new_person_can_open_an_account_and_sign_in():
    email = unique("new") + "@example.com"
    password = uuid.uuid4().hex
    opened = call("POST", "/api/accounts", body={"email": email, "name": "New Person", "password": password})
    assert opened.status_code == 201, "opened an account with a new email, and the API answered %s" % opened.status_code
    signed = call("POST", "/api/sign-in", body={"email": email, "password": password})
    assert signed.status_code == 200, "signed in to the new account, and the API answered %s" % signed.status_code


# Requirement: REQ-3
def test_a_second_account_with_the_same_email_is_turned_down(db):
    email = unique("twice") + "@example.com"
    body = {"email": email, "name": "First", "password": uuid.uuid4().hex}
    need(call("POST", "/api/accounts", body=body), 201, "opening the first account")
    again = call("POST", "/api/accounts", body=dict(body, name="Second", password=uuid.uuid4().hex))
    assert again.status_code == 409, "opened a second account with the same email, and the API answered %s" % again.status_code
    count = db("SELECT COUNT(*) FROM users WHERE email = ?", email)[0][0]
    assert count == 1, "opened an account twice with one email, and the database holds %s users with it" % count


# Requirement: REQ-4
def test_a_signed_in_user_can_book_a_room_and_it_is_stored(db):
    room = new_room()
    answer = book(known(PAT), room, "10:00", "11:00", "reading group")
    assert answer.status_code == 201, "booked a free room while signed in, and the API answered %s" % answer.status_code
    rows = db("SELECT room_id, user_id, purpose, status FROM bookings WHERE id = ?", answer.json()["id"])
    assert rows == [(room, 1, "reading group", "booked")], "booked room %s as Pat, and the database holds %s" % (room, rows)
    assert active_times(db, room) == [span("10:00", "11:00")], "booked 10:00 to 11:00, and the database holds other times"


# Requirement: REQ-4
def test_booking_without_signing_in_is_turned_down(db):
    room = new_room()
    answer = book(None, room, "10:00", "11:00")
    assert answer.status_code == 401, "booked a room without signing in, and the API answered %s" % answer.status_code
    assert active_times(db, room) == [], "booked without signing in, and a booking was stored anyway"


def check_overlap(db, start, end):
    room = new_room()
    booked(known(PAT), room, "10:00", "12:00")
    answer = book(new_patron()[1], room, start, end)
    assert answer.status_code == 409, "booked room %s from %s to %s while it was taken from 10:00 to 12:00, and the API answered %s" % (room, start, end, answer.status_code)
    assert active_times(db, room) == [span("10:00", "12:00")], "asked for %s to %s over a booking from 10:00 to 12:00, and the stored bookings changed" % (start, end)


# Requirement: REQ-5
def test_a_booking_that_overlaps_the_end_of_another_is_turned_down(db):
    check_overlap(db, "11:00", "13:00")


# Requirement: REQ-5
def test_a_booking_that_overlaps_the_start_of_another_is_turned_down(db):
    check_overlap(db, "09:00", "11:00")


# Requirement: REQ-5
def test_a_booking_that_surrounds_another_is_turned_down(db):
    check_overlap(db, "09:30", "12:30")


# Requirement: REQ-5
def test_a_booking_may_start_the_moment_another_ends():
    room = new_room()
    booked(known(PAT), room, "10:00", "11:00")
    answer = book(known(PAT), room, "11:00", "12:00")
    assert answer.status_code == 201, "booked 11:00 to 12:00 after a booking from 10:00 to 11:00, and the API answered %s" % answer.status_code


def check_bad_times(db, start, end):
    room = new_room()
    answer = book(known(PAT), room, start, end)
    assert answer.status_code == 422, "booked from %s to %s, and the API answered %s" % (start, end, answer.status_code)
    assert active_times(db, room) == [], "booked from %s to %s, and it was stored anyway" % (start, end)


# Requirement: REQ-6
def test_a_booking_that_ends_the_moment_it_starts_is_turned_down(db):
    check_bad_times(db, "11:00", "11:00")


# Requirement: REQ-6
def test_a_booking_of_exactly_four_hours_is_accepted():
    answer = book(known(PAT), new_room(), "10:00", "14:00")
    assert answer.status_code == 201, "booked exactly four hours, and the API answered %s" % answer.status_code


# Requirement: REQ-6
def test_a_booking_one_minute_over_four_hours_is_turned_down(db):
    check_bad_times(db, "10:00", "14:01")


# Requirement: REQ-7
def test_a_patron_listing_bookings_sees_only_their_own():
    room = new_room()
    mine, theirs = new_patron()[1], new_patron()[1]
    my_booking = booked(mine, room, "10:00", "11:00")
    booked(theirs, room, "11:00", "12:00")
    answer = call("GET", "/api/bookings", mine)
    assert answer.status_code == 200, "listed own bookings, and the API answered %s" % answer.status_code
    seen = [b["id"] for b in answer.json()]
    assert seen == [my_booking], "a patron with only booking %s listed bookings and got %s" % (my_booking, seen)


# Requirement: REQ-7
def test_a_patron_cannot_open_someone_elses_booking():
    purpose = unique("private-purpose")
    booking = booked(new_patron()[1], new_room(), "10:00", "11:00", purpose)
    answer = call("GET", "/api/bookings/%s" % booking, new_patron()[1])
    assert answer.status_code in (403, 404), "a patron asked for another patron's booking %s, and the API answered %s" % (booking, answer.status_code)
    assert purpose not in answer.text, "the refusal for another patron's booking %s still showed what it is for" % booking


# Requirement: REQ-8
def test_a_patron_can_move_their_own_booking_to_a_free_time(db):
    token = new_patron()[1]
    booking = booked(token, new_room(), "10:00", "11:00")
    answer = call("PATCH", "/api/bookings/%s" % booking, token, times("14:00", "15:00"))
    assert answer.status_code == 200, "moved own booking to a free time, and the API answered %s" % answer.status_code
    expected = span("14:00", "15:00") + ("booked",)
    assert stored(db, booking) == expected, "moved booking %s to 14:00 to 15:00, and the database does not show that" % booking


# Requirement: REQ-8, REQ-5
def test_moving_a_booking_onto_a_taken_time_is_turned_down(db):
    room = new_room()
    token = new_patron()[1]
    booked(known(PAT), room, "10:00", "12:00")
    booking = booked(token, room, "14:00", "15:00")
    answer = call("PATCH", "/api/bookings/%s" % booking, token, times("11:00", "13:00"))
    assert answer.status_code == 409, "moved a booking to 11:00 to 13:00 while the room was taken from 10:00 to 12:00, and the API answered %s" % answer.status_code
    expected = span("14:00", "15:00") + ("booked",)
    assert stored(db, booking) == expected, "a move onto a taken time was refused, but booking %s changed anyway" % booking


# Requirement: REQ-8, REQ-6
def test_moving_a_booking_cannot_make_it_longer_than_four_hours(db):
    token = new_patron()[1]
    booking = booked(token, new_room(), "10:00", "11:00")
    answer = call("PATCH", "/api/bookings/%s" % booking, token, times("10:00", "15:00"))
    assert answer.status_code == 422, "moved a booking to 10:00 to 15:00, five hours, and the API answered %s" % answer.status_code
    expected = span("10:00", "11:00") + ("booked",)
    assert stored(db, booking) == expected, "a five hour move was refused, but booking %s changed anyway" % booking


# Requirement: REQ-8
def test_a_patron_cannot_move_someone_elses_booking(db):
    booking = booked(new_patron()[1], new_room(), "10:00", "11:00")
    answer = call("PATCH", "/api/bookings/%s" % booking, new_patron()[1], times("14:00", "15:00"))
    assert answer.status_code in (403, 404), "a patron moved another patron's booking %s, and the API answered %s" % (booking, answer.status_code)
    expected = span("10:00", "11:00") + ("booked",)
    assert stored(db, booking) == expected, "booking %s was changed by a patron who does not own it" % booking


# Requirement: REQ-9
def test_canceling_without_signing_in_is_turned_down(db):
    booking = booked(new_patron()[1], new_room(), "10:00", "11:00")
    answer = call("DELETE", "/api/bookings/%s" % booking)
    assert answer.status_code == 401, "canceled booking %s without signing in, and the API answered %s" % (booking, answer.status_code)
    assert stored(db, booking)[2] == "booked", "booking %s was canceled by someone who was not signed in" % booking


# Requirement: REQ-9
def test_a_patron_cannot_cancel_someone_elses_booking(db):
    booking = booked(new_patron()[1], new_room(), "10:00", "11:00")
    answer = call("DELETE", "/api/bookings/%s" % booking, new_patron()[1])
    assert answer.status_code in (403, 404), "a patron canceled another patron's booking %s, and the API answered %s" % (booking, answer.status_code)
    assert stored(db, booking)[2] == "booked", "booking %s was canceled by a patron who does not own it" % booking


# Requirement: REQ-9
def test_a_patron_can_cancel_their_own_booking_and_it_stays_on_record(db):
    token = new_patron()[1]
    booking = booked(token, new_room(), "10:00", "11:00")
    answer = call("DELETE", "/api/bookings/%s" % booking, token)
    assert answer.status_code == 200, "canceled own booking, and the API answered %s" % answer.status_code
    row = stored(db, booking)
    assert row is not None and row[2] == "canceled", "canceled booking %s, and the database does not keep it as canceled" % booking


# Requirement: REQ-10
def test_a_canceled_booking_frees_the_room_for_that_time():
    room = new_room()
    token = new_patron()[1]
    booking = booked(token, room, "10:00", "11:00")
    need(call("DELETE", "/api/bookings/%s" % booking, token), 200, "canceling the booking")
    shown = calendar(room)
    assert shown == [], "canceled the only booking of room %s, and its calendar still lists %s taken times" % (room, len(shown))
    answer = book(new_patron()[1], room, "10:00", "11:00")
    assert answer.status_code == 201, "booked a time that had been canceled, and the API answered %s" % answer.status_code


# Requirement: REQ-11
def test_a_patron_cannot_list_every_booking():
    answer = call("GET", "/api/staff/bookings", known(PAT))
    assert answer.status_code == 403, "a patron asked for every booking, and the API answered %s" % answer.status_code


# Requirement: REQ-11
def test_the_list_of_every_booking_needs_signing_in():
    answer = call("GET", "/api/staff/bookings")
    assert answer.status_code == 401, "asked for every booking without signing in, and the API answered %s" % answer.status_code


# Requirement: REQ-11
def test_staff_can_list_every_patrons_bookings():
    room = new_room()
    first = booked(new_patron()[1], room, "10:00", "11:00")
    second = booked(new_patron()[1], room, "11:00", "12:00")
    answer = call("GET", "/api/staff/bookings", known(STAFF))
    assert answer.status_code == 200, "staff asked for every booking, and the API answered %s" % answer.status_code
    seen = {b["id"] for b in answer.json()}
    assert {first, second} <= seen, "staff listed every booking, and booking %s or %s was missing" % (first, second)


# Requirement: REQ-12
def test_staff_can_add_a_room_and_it_is_stored(db):
    name = unique("room")
    answer = call("POST", "/api/staff/rooms", known(STAFF), {"name": name, "seats": 8})
    assert answer.status_code == 201, "staff added a room, and the API answered %s" % answer.status_code
    rows = db("SELECT id, seats FROM rooms WHERE name = ?", name)
    assert rows == [(answer.json()["id"], 8)], "staff added a room with 8 seats, and the database holds %s" % rows


# Requirement: REQ-12
def test_a_patron_cannot_add_a_room(db):
    name = unique("room")
    answer = call("POST", "/api/staff/rooms", known(PAT), {"name": name, "seats": 8})
    assert answer.status_code == 403, "a patron added a room, and the API answered %s" % answer.status_code
    assert db("SELECT id FROM rooms WHERE name = ?", name) == [], "a patron was refused a new room, but it was stored anyway"


# Requirement: REQ-12
def test_a_second_room_with_the_same_name_is_turned_down(db):
    body = {"name": unique("room"), "seats": 8}
    need(call("POST", "/api/staff/rooms", known(STAFF), body), 201, "adding the first room")
    answer = call("POST", "/api/staff/rooms", known(STAFF), body)
    assert answer.status_code == 409, "added a second room with the same name, and the API answered %s" % answer.status_code
    count = db("SELECT COUNT(*) FROM rooms WHERE name = ?", body["name"])[0][0]
    assert count == 1, "added one room name twice, and the database holds %s rooms with it" % count
