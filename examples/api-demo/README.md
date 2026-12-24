# API demo: a running application with faults planted in it

A small room booking API for a made-up town library: one FastAPI application and one SQLite
database. It exists to be tested. Do not use it for anything else, and run it on your own machine
only.

| | |
|---|---|
| `room-booking/` | The application: `app.py`, `schema.sql`, `openapi.yaml` and `seed.py`, which makes a database of made-up people and bookings |
| `requirements.md` | What it is supposed to do |
| `permissions.yaml` | Who may do what |
| `sign-in.yaml` | How the two test accounts sign in |

## The planted faults

We put these nine in on purpose. The list was written before any test was run.

| | Planted fault | Where |
|---|---|---|
| 1 | Canceling a booking does not ask who is calling. Anyone can cancel any booking without signing in. | `cancel_booking` |
| 2 | A patron can read another patron's booking by changing the number in the address. | `read_booking` |
| 3 | The staff list of every booking opens for any signed-in patron. | `all_bookings` |
| 4 | The public calendar gives the email address of the person who booked. | `room_calendar` |
| 5 | Two bookings can overlap, as long as they do not start at the same minute. | `check_room_is_free` |
| 6 | Moving a booking writes to a column, `updated_at`, that the database does not have. It fails every time. | `move_booking` |
| 7 | Nothing stops two accounts from having the same email address. | `users` in `schema.sql`, `open_account` |
| 8 | The API spec promises `expires_at` when a person signs in. The reply leaves it out. | `SignedIn` |
| 9 | The database says a booking belongs to a room, but SQLite checks that only when it is told to, and the application never tells it. A booking for a room that does not exist is accepted. | `get_db` |
