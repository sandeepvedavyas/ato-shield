# ADR 0001: Do not lock the account on bad passwords

## Status

Accepted.

## Context

A dealer email is public on a marketplace. If N failures disable the account, an attacker who never learns the password can still lock the dealer out. The credential-stuffing-to-payout-fraud attack scenario includes credential stuffing before any successful sign-in.

## Decision

`RateLimitPolicy` returns `429` for the IP and for the IP+account pair. The per-account counter returns `429` only at `account-failure-ceiling` (200 in a 15-minute window), as a load shed. Below that, account failures add risk signal `ACCOUNT_FAILURE_PRESSURE` at `account-soft-failures` (12) and do not reject a correct password from a different IP.

`ProgressiveDelay` uses prior failures of the pair only. `MANY_IPS_ON_ACCOUNT` forces step-up and does not block.

## Consequences

The demo could spray the dealer four times from `198.51.100.60` and the home laptop still received `AUTHENTICATED` with score 0. A large botnet can still hit the ceiling of 200 and produce `RATE_LIMIT_ACCOUNT` for the dealer as well. That ceiling is deliberate and documented in the threat model.
