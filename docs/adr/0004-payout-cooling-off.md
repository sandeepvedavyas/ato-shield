# ADR 0004: Payout IBAN changes wait 24 hours

## Status

Accepted.

## Context

A phished OTP or a stolen mailbox defeats email step-up. The payout account is the asset that turns a session into stolen funds. The dealer needs time to see the mail and open "this wasn't me".

## Decision

`MarketplaceService.changeIban` writes `pending_iban` and `pending_iban_effective_at`, not `payout_iban`. The delay is `ato.payout.cooling-off`, default and demo value 24 hours. `applyDue` runs every 60 seconds and copies the pending value only after that time. A replacement IBAN overwrites the pending value and restarts the clock. The IBAN must pass `Iban.isValid` first.

## Consequences

The demo received HTTP 202, status `HELD`, `effectiveAt` `2026-12-03T22:55:33.133040827Z`. The live `payout_iban` stayed empty until the scheduler runs, which the script does not wait for. There is no manual "release now" endpoint.
