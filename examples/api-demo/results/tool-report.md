# Application audit report: room-booking

2026-12-23

**20 thing(s) are wrong now.** 3 of 10 checks were not run, so this is a partial picture.

| | Count |
|---|---|
| Wrong now | 20 |
| Likely to go wrong | 2 |
| Unclear | 0 |

## What was run

| Check | Run | Result or reason |
|---|---|---|
| Source audit | Yes | Read 4 files: 11 backend routes, 0 frontend calls, 11 spec operations, 4 tables. |
| Requirements against code | Yes | 12 of 12 requirements linked to code. |
| Permissions table against code | Yes | 11 rules for 3 roles. |
| Browser check | No | turned off (--no-browser) |
| Tests against requirements | Yes | 12 of 12 requirements have a test; 30 tests read. |
| Whether each test can fail | Yes | 19 proven able to fail, 0 not, 11 already failing, 0 made no request, 0 skipped. |
| Model-proposed links | No | no model is configured; requirements link to code only where they name their route |
| Findings tested on the running system | Yes | 2 testable: 2 confirmed, 0 cleared, 0 not run |
| Permissions table tried on the running system | Yes | 33 cells: 28 hold, 2 broken, 3 not run |
| Journeys | No | no journeys file was given |

## Wrong now (20)

A fault that exists today.

- **The spec says DELETE /api/bookings/{booking_id} needs authentication, but the code shows no check**
  Source. No dependency, decorator or middleware on this route looks like an access check. Confirmed by a request to the running system: DELETE /api/bookings/{booking_id} let a caller through without signing in: 200. `app.py:227`
- **The code uses column `bookings.updated_at`, which the table does not have**
  Source. Reached from PATCH /api/bookings/{booking_id}. The statement will fail when it runs. `app.py:221`
- **POST /api/sign-in: the spec promises `expires_at` in the response, which the backend does not return**
  Source. A client that reads it gets nothing. `app.py:138`
- **REQ-3 says users.email is unique, but the database does not enforce it**
  Source. “A person opens an account (POST /api/accounts), then signs in (POST /api/sign-in), with an email address and a password. The email address o” The column has no UNIQUE constraint, so duplicates will be accepted. `schema.sql:3`
- **REQ-7 limits GET /api/bookings/{booking_id} to the owner, but the code does not check who owns the row**
  Source. “A patron can see only their own bookings (GET /api/bookings, GET /api/bookings/{booking_id}).” `bookings` has an owner column (`user_id`), and nothing this handler runs compares it or filters on it. Confirmed by a request to the running system: GET /api/bookings/{booking_id} gave one user another user's row: 200. `app.py:170`
- **REQ-9 requires sign-in, but DELETE /api/bookings/{booking_id} shows no access check**
  Source. “A patron must be signed in to cancel a booking, and can cancel only their own (DELETE /api/bookings/{booking_id}).” No dependency, decorator or middleware on this route looks like an access check. Confirmed by a request to the running system: DELETE /api/bookings/{booking_id} let a caller through without signing in: 200. `app.py:227`
- **GET /api/bookings/{booking_id} is limited to the owner's rows, but the code does not check who owns the row**
  Source. `bookings` has an owner column (`user_id`), and nothing this handler runs compares it or filters on it. Confirmed by a request to the running system: GET /api/bookings/{booking_id} gave one user another user's row: 200. `app.py:170`
- **DELETE /api/bookings/{booking_id} must refuse a caller who is not signed in, but the code shows no access check**
  Source. Allowed: user, staff. No dependency, decorator or middleware on this route looks like an access check. Confirmed by a request to the running system: DELETE /api/bookings/{booking_id} let a caller through without signing in: 200. `app.py:227`
- **The test examples/api-demo/tests/test_rules.py::test_the_calendar_never_shows_who_booked_or_what_for fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_the_calendar_never_shows_who_booked_or_what_for`
- **The test examples/api-demo/tests/test_rules.py::test_a_second_account_with_the_same_email_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_second_account_with_the_same_email_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_a_booking_that_overlaps_the_end_of_another_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_booking_that_overlaps_the_end_of_another_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_a_booking_that_overlaps_the_start_of_another_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_booking_that_overlaps_the_start_of_another_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_a_booking_that_surrounds_another_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_booking_that_surrounds_another_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_a_patron_cannot_open_someone_elses_booking fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_patron_cannot_open_someone_elses_booking`
- **The test examples/api-demo/tests/test_rules.py::test_a_patron_can_move_their_own_booking_to_a_free_time fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_patron_can_move_their_own_booking_to_a_free_time`
- **The test examples/api-demo/tests/test_rules.py::test_moving_a_booking_onto_a_taken_time_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_moving_a_booking_onto_a_taken_time_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_canceling_without_signing_in_is_turned_down fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_canceling_without_signing_in_is_turned_down`
- **The test examples/api-demo/tests/test_rules.py::test_a_patron_cannot_cancel_someone_elses_booking fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_patron_cannot_cancel_someone_elses_booking`
- **The test examples/api-demo/tests/test_rules.py::test_a_patron_cannot_list_every_booking fails**
  Tests. It failed in a normal run, before any response was changed. `examples/api-demo/tests/test_rules.py::test_a_patron_cannot_list_every_booking`
- **user can call GET /api/staff/bookings, which the permissions table refuses them**
  Permissions test. Seen on the running system: user should be refused, got 200. `permissions table`

## Likely to go wrong (2)

Nothing is broken yet, but nothing would stop a mistake.

- **GET /api/rooms/{room_id}/calendar: the backend returns `booked_by`, which the spec does not mention**
  Source. Check that nothing private is returned by accident. `app.py:157`
- **REQ-11 limits GET /api/staff/bookings to administrators, but no role check is visible**
  Source. “The list of every booking is for staff only (GET /api/staff/bookings).” Nothing on the route or in its handler mentions an admin, role or permission. Any signed-in user may be able to call it. `app.py:237`

## Unclear (0)

The checks could not tell. A person should look.

- None found.

## Requirements

| Requirement | Linked to | Checked in code | Result | Tests |
|---|---|---|---|---|
| REQ-1 | GET /api/rooms, GET /api/rooms/{room_id}/calendar | nothing | Linked; nothing in the wording could be checked | 2 |
| REQ-2 | GET /api/rooms/{room_id}/calendar | nothing | Linked; nothing in the wording could be checked | 1 |
| REQ-3 | POST /api/accounts, POST /api/sign-in, users.email | unique | Problem: not enforced | 2 |
| REQ-4 | POST /api/bookings | sign-in | No problem found in what was checked | 2 |
| REQ-5 | POST /api/bookings | nothing | Linked; nothing in the wording could be checked | 5 |
| REQ-6 | POST /api/bookings | nothing | Linked; nothing in the wording could be checked | 4 |
| REQ-7 | GET /api/bookings, GET /api/bookings/{booking_id} | ownership | Problem: no ownership check | 2 |
| REQ-8 | PATCH /api/bookings/{booking_id} | sign-in, ownership | No problem found in what was checked | 4 |
| REQ-9 | DELETE /api/bookings/{booking_id} | sign-in, ownership | Problem: no access check | 3 |
| REQ-10 | DELETE /api/bookings/{booking_id} | nothing | Linked; nothing in the wording could be checked | 1 |
| REQ-11 | GET /api/staff/bookings | admin only | Problem: no role check seen | 3 |
| REQ-12 | POST /api/staff/rooms, rooms.name | admin only, unique | No problem found in what was checked | 3 |

## Permissions

| Route | anonymous | user | staff | Own rows only | The code shows |
|---|---|---|---|---|---|
| POST /api/accounts | allow | allow | allow | no | no access check |
| POST /api/sign-in | allow | allow | allow | no | no access check |
| GET /api/rooms | allow | allow | allow | no | no access check |
| GET /api/rooms/{room_id}/calendar | allow | allow | allow | no | no access check |
| GET /api/bookings | refuse | allow | allow | no | sign-in only |
| POST /api/bookings | refuse | allow | allow | no | sign-in only |
| GET /api/bookings/{booking_id} | refuse | allow | allow | yes | sign-in only |
| PATCH /api/bookings/{booking_id} | refuse | allow | allow | yes | a role check |
| DELETE /api/bookings/{booking_id} | refuse | allow | allow | yes | no access check |
| GET /api/staff/bookings | refuse | refuse | allow | no | sign-in only |
| POST /api/staff/rooms | refuse | refuse | allow | no | requires staff |

## Where it ran

- Address: `http://127.0.0.1:54805` (on this machine).
- Requests that change data: sent.
- The agent signed in itself as: user, staff. Passwords came from environment variables; nothing it received is recorded.
- Sign-in details supplied: FINDINGS_OTHER_ID, FINDINGS_USER_TOKEN, ROLE_STAFF_TOKEN, ROLE_USER_TOKEN. Their values are never recorded.

## Settled by a request to the running system

The audit reads source and only suspects. These suspicions were tested.

| Finding | Result | What happened |
|---|---|---|
| The spec says DELETE /api/bookings/{booking_id} needs authentication, but the code shows no check | Fault is real | DELETE /api/bookings/{booking_id} let a caller through without signing in: 200 |
| REQ-7 limits GET /api/bookings/{booking_id} to the owner, but the code does not check who owns the row | Fault is real | GET /api/bookings/{booking_id} gave one user another user's row: 200 |

A cleared finding is removed from the lists above: the system behaved as it should when asked, or the fault has been fixed. A real fault is listed under Wrong now.

## The permissions table, tried on the running system

One request for each role and route in the table. “Holds” means the system did what the table says.

| Role | Route | Table says | Result | What happened |
|---|---|---|---|---|
| anonymous | POST /api/accounts | allow | Holds | let through |
| user | POST /api/accounts | allow | Holds | let through |
| staff | POST /api/accounts | allow | Holds | let through |
| anonymous | POST /api/sign-in | allow | Holds | let through |
| user | POST /api/sign-in | allow | Holds | let through |
| staff | POST /api/sign-in | allow | Holds | let through |
| anonymous | GET /api/rooms | allow | Holds | let through |
| user | GET /api/rooms | allow | Holds | let through |
| staff | GET /api/rooms | allow | Holds | let through |
| anonymous | GET /api/rooms/{room_id}/calendar | allow | Holds | let through |
| user | GET /api/rooms/{room_id}/calendar | allow | Holds | let through |
| staff | GET /api/rooms/{room_id}/calendar | allow | Holds | let through |
| anonymous | GET /api/bookings | refuse | Holds | refused |
| user | GET /api/bookings | allow | Holds | let through |
| staff | GET /api/bookings | allow | Holds | let through |
| anonymous | POST /api/bookings | refuse | Holds | refused |
| user | POST /api/bookings | allow | Holds | let through |
| staff | POST /api/bookings | allow | Not run | the server turned the request down as incomplete or invalid (409), so it may never have reached the access check: this shows nothing. A body is sent only when the API spec describes one |
| anonymous | GET /api/bookings/{booking_id} | refuse | Holds | refused |
| user | GET /api/bookings/{booking_id} | allow | Holds | let through |
| staff | GET /api/bookings/{booking_id} | allow | Holds | let through |
| anonymous | PATCH /api/bookings/{booking_id} | refuse | Holds | refused |
| user | PATCH /api/bookings/{booking_id} | allow | Not run | the server failed with 500, which shows nothing about access |
| staff | PATCH /api/bookings/{booking_id} | allow | Not run | the server failed with 500, which shows nothing about access |
| anonymous | DELETE /api/bookings/{booking_id} | refuse | **Broken** | anonymous should be refused, got 200 |
| user | DELETE /api/bookings/{booking_id} | allow | Holds | let through |
| staff | DELETE /api/bookings/{booking_id} | allow | Holds | let through |
| anonymous | GET /api/staff/bookings | refuse | Holds | refused |
| user | GET /api/staff/bookings | refuse | **Broken** | user should be refused, got 200 |
| staff | GET /api/staff/bookings | allow | Holds | let through |
| anonymous | POST /api/staff/rooms | refuse | Holds | refused |
| user | POST /api/staff/rooms | refuse | Holds | refused |
| staff | POST /api/staff/rooms | allow | Holds | let through |

A request is made with one id for every path parameter, so “own rows only” rules are not tried here with two users' data.

## Needs a person

- 2 cell(s) of the permissions table not tried: the server failed with 500, which shows nothing about access.
- 1 cell(s) of the permissions table not tried: the server turned the request down as incomplete or invalid (409), so it may never have reached the access check: this shows nothing. A body is sent only when the API spec describes one.
- 6 finding(s) no request can settle, so each needs a person or another kind of test.

## What the agent did, in order

1. **Read the source** (done): 4 files, 11 routes, 11 findings
2. **Propose links** (not run): no model is configured; requirements link to code only where they name their route
3. **Find request bodies** (done): 5 operation(s) take a body, from openapi.yaml
4. **Sign in** (done): signed in: user (a token), staff (a token)
5. **Test the findings** (done): 2 testable: 2 confirmed, 0 cleared, 0 not run
6. **Try the permissions table** (done): 33 cells: 28 hold, 2 broken, 3 not run
7. **Browse the application** (not run): turned off (--no-browser)
8. **Carry out journeys** (not run): no journeys file was given
9. **Line existing tests up with requirements** (done): 0 requirement(s) have no test
10. **Check that each test can fail** (done): 19 proven able to fail
11. **Compare with the last run** (not run): no memory file was given (--memory FILE)

## Not examined

- Browser check: not run. turned off (--no-browser)
- Model-proposed links: not run. no model is configured; requirements link to code only where they name their route
- Journeys: not run. no journeys file was given
- Source: No frontend API calls were found, so checks that need them were skipped.
- Source: Handler logic beyond data access: for Python handlers this audit follows the code to the SQL and ORM calls it makes; it does not check conditions, validation or what is returned.
- Source: Queries assembled across several variables or by a query builder. JavaScript and TypeScript backends are read as text: Prisma calls and SQL strings are found, column names are not checked.
- Source: Request and response shapes that the source does not state: bodies passed as a variable, handlers other than FastAPI with Pydantic models, field types, and what the frontend reads from a response.
- Source: The running application was asked about the findings it could settle, and nothing else.
- Source: Access checks applied globally (middleware, gateways) or in languages other than Python and JavaScript/TypeScript.
- Source: Frontend requests made through wrappers other than fetch and axios.
- Source: Sign-in, sign-up and password-reset routes were taken to be open by design and not reported for having no access check: POST /api/sign-in. Check they limit repeated attempts.
- Source: Requirements are matched by wording, for four things only: sign-in, ownership, admin-only and uniqueness. The rest of each requirement was not checked; see the Requirements table.
- Source: Permissions are judged from names on the route and in its handler. Run the generated permission tests against a test environment for proof.

## How to read this report

- Source findings come from reading the code. They are evidence, and a few may be false alarms.
- Browser and test findings were observed on a running system.
- A check that was not run says nothing either way.
