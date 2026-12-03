# ADR 0005: Hash-chain the audit log in Postgres

## Status

Accepted.

## Context

Support needs an ordered record of registrations, logins, step-up, listing decisions, and payout changes. A table an admin can update without detection is not enough for a portfolio claim of tamper evidence.

## Decision

`AuditService.append` locks `chain_head` with `SELECT ... FOR UPDATE`, inserts the next `seq`, and sets `hash` to SHA-256 of `seq|prev|epochMilli|actor|action|type|id|payload`. The genesis prev hash is 64 zeroes. `GET /api/v1/audit/verify` recomputes the chain and returns validity without payloads. `GET /api/v1/audit` returns only the caller's `actor_id`.

## Consequences

Two app instances on one primary serialize appends on that row. They do not need a separate consensus log. A database owner who rewrites a row and every following hash, including `chain_head`, still verifies. The head hash is not shipped to another system. Payload over 4000 characters is replaced with `{"truncated":true}` before hashing, so the stored text and the hash stay aligned.
