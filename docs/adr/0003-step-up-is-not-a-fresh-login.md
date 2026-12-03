# ADR 0003: A low-risk login is not a fresh step-up

## Status

Accepted.

## Context

Sensitive actions need a second check. Treating "signed in during the last ten minutes" as that check would let a stolen low-risk session change an IBAN immediately.

## Decision

`SessionActivation.establish` marks a low-risk session `ACTIVE` and does not set `step_up_until`. `activate`, used after OTP or passkey success, sets `step_up_until` to now plus `ato.step-up.fresh-window` (10 minutes). `requireFresh` only looks at that timestamp.

Passkey enrollment calls `requireFresh`, so a brand-new low-risk session cannot add a passkey until an OTP (or an existing passkey assertion) has completed.

## Consequences

The demo's home session received `403 STEP_UP_REQUIRED` on IBAN and on email change until Mailpit's code was submitted. The pending takeover session never reached those methods. The window is not bound to every action: an OTP issued for `PAYOUT_IBAN` still satisfies a price edit until it expires. Email and password changes are the exception. They call `requirePurpose`, so a login or payout step-up does not satisfy them.
