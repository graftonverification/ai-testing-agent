# Room booking: requirements (demonstration)

A made-up town library lets people book its meeting rooms through an API. A user is anyone with
an account. Most users are patrons; a few are library staff. Staff can see, move and cancel any
booking.

- REQ-1 Anyone can see the rooms, and the times each room is taken, without signing in (GET /api/rooms, GET /api/rooms/{room_id}/calendar).
- REQ-2 The calendar of a room never shows who made a booking or what it is for (GET /api/rooms/{room_id}/calendar).
- REQ-3 A person opens an account (POST /api/accounts), then signs in (POST /api/sign-in), with an email address and a password. The email address of a user must be unique.
- REQ-4 A signed-in user can book a room (POST /api/bookings).
- REQ-5 A room is never booked twice for the same time. A booking that overlaps another one in that room, even in part, is turned down (POST /api/bookings).
- REQ-6 A booking ends after it starts and lasts four hours at most (POST /api/bookings).
- REQ-7 A patron can see only their own bookings (GET /api/bookings, GET /api/bookings/{booking_id}).
- REQ-8 A signed-in patron can move their own booking to another free time (PATCH /api/bookings/{booking_id}).
- REQ-9 A patron must be signed in to cancel a booking, and can cancel only their own (DELETE /api/bookings/{booking_id}).
- REQ-10 A canceled booking frees the room for that time (DELETE /api/bookings/{booking_id}).
- REQ-11 The list of every booking is for staff only (GET /api/staff/bookings).
- REQ-12 Only staff can add a room, and the name of a room must be unique (POST /api/staff/rooms).
