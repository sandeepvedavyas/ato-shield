# ADR 0002: Argon2id for new hashes, bcrypt still verifies

## Status

Accepted.

## Context

New dealer passwords should use a memory-hard hash. An imported `{bcrypt}` hash should still match so a migration does not force a reset.

## Decision

`PasswordService` uses Spring Security `DelegatingPasswordEncoder` with default id `argon2` and a second id `bcrypt`. Parameters come from `ato.password`: memory 16384 KiB, iterations 2, parallelism 1, salt 16 bytes, hash 32 bytes. Unknown users run `matches` against a dummy Argon2 hash so the handler does not skip the slow work.

## Consequences

`encode` writes `{argon2}...`. `{bcrypt}...` still verifies. Tests lower memory to 4096 KiB and iterations to 1. Production defaults are asserted in `PasswordTests`. Registration and password change both refuse HIBP hits. Login does not, because locking a dealer out of a breached password prevents them from signing in to change it. The hit becomes signal `PWNED_PASSWORD`.
