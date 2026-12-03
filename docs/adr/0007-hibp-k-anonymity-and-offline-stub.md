# ADR 0007: HIBP k-anonymity, offline by default

## Status

Accepted.

## Context

Sending a full password to a breach API is the wrong shape. The demo and the tests also have to run without that network.

## Decision

Both modes hash with SHA-1 and compare a suffix locally via `HibpRangeParser`. Remote mode requests only the 5-character prefix and sends `Add-Padding: true`. Padding lines have count 0 and are not treated as hits. Default `ato.hibp.mode` is `offline`, which builds the same line format from a fixed corpus of 13 passwords. A remote error uses that corpus and marks the result `unavailable`.

Registration fails closed: `503` when unavailable, `422` when the count is positive. Login does not fail the password. A hit adds `PWNED_PASSWORD` and therefore step-up.

## Consequences

The offline corpus will not see a password that is breached in the real HIBP set and absent from the 13. Operators set `ato.hibp.mode=remote` when they want the live range API. The demo leaves it offline.
