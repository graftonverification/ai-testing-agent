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
| `tests/` | Rule tests: does the running application keep each requirement? |
| `run_demo.py` | Starts the application and runs everything on it |
| `results/` | What happened in the recorded run: `results.json`, and the tool's own report |
| `report/` | The report for a reader (PDF), the findings behind it, and the script that builds it |

## Run it

```bash
pip install -r examples/api-demo/requirements.txt
python examples/api-demo/run_demo.py            # run everything and write results/
python examples/api-demo/run_demo.py --check    # run everything and compare with results/
python examples/api-demo/run_demo.py --serve    # only start the application, to try it by hand
```

It takes about a minute. It uses no AI model and sends requests only to this machine, on a free
port. To build the report again (this needs `pip install playwright` and Google Chrome):

```bash
python examples/api-demo/report/build_report.py --pdf report.pdf
```

The evidence in the report is not typed by hand: `run_demo.py` sends the requests of each finding in
`report/findings.yaml` and records the answers. The report is not built if the tool or a test
raised something that no finding explains.

## What the run found

The tests found eight of the nine planted faults and raised no false alarms. The tool raised seven by
itself. Only the rule tests found the overlap (5). Nothing found fault 9. The report says what was
tested, what happened, how to fix it, and what was not tested:
[sample-software-test-report.pdf](report/sample-software-test-report.pdf).

- An AI assistant drafted the rule tests from `requirements.md`, `openapi.yaml` and `schema.sql`. It
  was not shown the code or the list of faults.
- Another AI assistant helped write the application, the faults, and the wording, severity and fixes
  in the report. That one knew the faults.
- A person confirmed all eight findings on December 28, 2026.

We wrote the application and chose the faults, so this does not show how many faults the tool would
find in another application.

## The planted faults

We put these nine in on purpose. The list was written before any test was run. Afterwards we only made
the wording of fault 5 more exact.

| | Planted fault | Where |
|---|---|---|
| 1 | Canceling a booking does not ask who is calling. Anyone can cancel any booking without signing in. | `cancel_booking` |
| 2 | A patron can read another patron's booking by changing the number in the address. | `read_booking` |
| 3 | The staff list of every booking opens for any signed-in patron. | `all_bookings` |
| 4 | The public calendar gives the email address of the person who booked. | `room_calendar` |
| 5 | Two bookings can overlap, as long as they do not start at exactly the same time. | `check_room_is_free` |
| 6 | Moving a booking writes to a column, `updated_at`, that the database does not have. It fails every time. | `move_booking` |
| 7 | Nothing stops two accounts from having the same email address. | `users` in `schema.sql`, `open_account` |
| 8 | The API spec promises `expires_at` when a person signs in. The reply leaves it out. | `SignedIn` |
| 9 | The database says a booking belongs to a room, but SQLite checks that only when it is told to, and the application never tells it. A booking for a room that does not exist is accepted. | `get_db` |
