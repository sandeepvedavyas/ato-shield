# Audit log

`src/main/kotlin/com/atoshield/audit/AuditChain.kt` is the pure hash. `AuditService.kt` locks, inserts, and verifies. The tables are `audit_log` and `chain_head` in `V1__init.sql`.

## Append

`append` runs in a transaction:

1. `SELECT last_seq FROM chain_head WHERE id = 1 FOR UPDATE`.
2. Next seq is that value plus 1. The first row uses prev hash `AuditChain.GENESIS`, which is 64 `0` characters. Later rows use the previous row's `hash`.
3. Payload is JSON from a Jackson mapper with map keys ordered. If that string is longer than 4000 characters it is replaced with `{"truncated":true}`.
4. `hash` is hex SHA-256 of `seq|prevHash|epochMilli|actorId|action|resourceType|resourceId|payload`. Null actor id and null resource id are empty strings.
5. The row is inserted and `chain_head.last_seq` is updated.
6. `ato.audit.appended` increments.

Callers and the action strings they write:

| Action | Writer |
| --- | --- |
| `USER_REGISTERED` | `AuthService.register` |
| `LOGIN_BLOCKED` | `AuthService.login` on 429. `actor_id` is null |
| `LOGIN_FAILED` | bad password. `actor_id` set when the email exists |
| `LOGIN_SUCCEEDED` | low-risk success |
| `LOGIN_STEP_UP_REQUIRED` | password matched and decision was not `ALLOW` |
| `STEP_UP_FAILED` | `StepUpService.verifyOtp` |
| `STEP_UP_SUCCEEDED` | OTP or passkey |
| `SESSION_REVOKED` | logout |
| `SESSIONS_REVOKED_NOT_ME` | `AuthService.notMe` |
| `EMAIL_CHANGED` | hashes of the addresses, not the addresses |
| `PASSWORD_CHANGED` | |
| `PASSKEY_ENROLLED` | credential id prefix of 16 characters |
| `LISTING_BURST_BLOCKED` | |
| `LISTING_CREATED` or `LISTING_QUARANTINED` | |
| `PRICE_CHANGE_BLOCKED` | |
| `PRICES_UPDATED` | |
| `PAYOUT_CHANGE_HELD` | `effectiveAt`, `ibanLast4` |
| `PAYOUT_CHANGE_APPLIED` | `ibanLast4` |

## Verify

`GET /api/v1/audit/verify` requires a dealer session. It loads every row ordered by `seq` and checks:

- seq values are 1, 2, 3, ... with no gap
- each `prev_hash` equals the previous row's `hash` (or genesis for seq 1)
- recomputed hash equals the stored `hash`

The JSON is `valid`, `records`, `headHash`, `brokenAt`. An empty table is `valid: true`, `records: 0`, `headHash: null`. On mismatch `valid` is false and `brokenAt` is that seq. Payloads are not included.

`GET /api/v1/audit` returns at most 100 rows for the caller's `actor_id`, newest first: `seq`, `occurredAt`, `action`, `resourceType`, `resourceId`, `payload`. Rows with a null actor, including stuffing blocks, do not appear on a dealer's list. They are still part of the chain verify walks.

## What the demo measured

Before the revoke link was opened, verify reported `valid` true, `records` 28, and a head hash whose first 12 hex characters were `e42dea54a4c8`. The script prints only that prefix. After the revoke, `ato_audit_appended_total` was 32, because more rows were appended, including `SESSIONS_REVOKED_NOT_ME`.

## Limits

The lock is one row in one database. Two writers on one primary queue on that row. A writer who can update a payload and recompute every later hash, and `chain_head`, produces a chain that still verifies. The head hash is not copied anywhere else.

There is no config knob for the hash algorithm or the genesis value.
