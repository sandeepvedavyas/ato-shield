# Step-up

Step-up is how a correct password becomes a dealer session when the risk decision is not `ALLOW`, and how an already-active dealer session unlocks a sensitive action. The code is `src/main/kotlin/com/atoshield/stepup/StepUpService.kt`, `auth/SessionSupport.kt`, and `webauthn/WebAuthnService.kt`.

## Two different timestamps

`sessions.status`:

- `PENDING_STEP_UP` after a risky password match. `SessionAuthFilter` grants `ROLE_PENDING`.
- `ACTIVE` after a low-risk login or after a successful OTP or passkey. The filter grants `ROLE_DEALER`.

`sessions.step_up_until` is set only by `SessionActivation.activate`, which runs after OTP or passkey success. A low-risk login calls `establish` and leaves `step_up_until` null. Sensitive routes call `StepUpService.requireFresh`, which demands `step_up_until` strictly after now.

So a dealer who just signed in from Home City with score 0 still gets `403 STEP_UP_REQUIRED` on an IBAN change until they complete a challenge.

## Email OTP

`issueOtp` stores a row in `step_up_challenges`:

- `method` `EMAIL_OTP`
- `purpose` from the caller (`LOGIN` from `AuthService`, or the body of `POST /api/v1/step-up/challenges`)
- `code_hash` hex HMAC-SHA256 of the six-digit code with `ato.otp-pepper`
- `expires_at` now plus `ato.step-up.otp-ttl`
- `attempts` starts at 0

The mail subject is `ato-shield sign-in code`. The body contains the line `code: ` plus six digits, and a revoke link. The HTTP response contains `challengeId`, `methods`, and `expiresAt`. It does not contain the code.

`verifyOtp` rejects a challenge for another session with `401 OTP_NOT_BOUND`, an already consumed challenge with `401 OTP_REPLAY`, and an expired challenge or a challenge already at `max-attempts` with `401 OTP_LOCKED`. A wrong code increments `attempts`, writes audit `STEP_UP_FAILED`, and returns `401 STEP_UP_FAILED` until the attempt limit, which locks the challenge and mails the dealer. A match sets `consumed_at` and `succeeded`, calls `activate` (which rotates the bearer), writes `STEP_UP_SUCCEEDED`, and returns `stepUpUntil` plus the new `sessionToken`. Issuing more than `ato.step-up.fatigue-max` codes in the fatigue window returns `429 MFA_FATIGUE`. Email and password changes call `requirePurpose` and ignore a step-up that was issued for a different purpose.

Comparison uses `MessageDigest.isEqual` on the raw HMAC bytes.

## Passkeys

Ceremony details and the browser steps are in [../webauthn.md](../webauthn.md).

- `POST /api/v1/webauthn/register/options` and `.../finish` require `ROLE_DEALER` and a fresh step-up.
- `POST /api/v1/webauthn/assertion/options` and `.../finish` allow `ROLE_DEALER` or `ROLE_PENDING`.
- Challenges in `webauthn_challenges` expire after five minutes. Ceremonies are `REGISTRATION` and `ASSERTION`.
- `finishAssertion` calls `markPasskey`, which activates the session the same way OTP does.
- No enrolled credential returns `409 NO_PASSKEY`. A duplicate credential id returns `409 PASSKEY_EXISTS`. A bad payload returns `400 WEBAUTHN_INVALID`.

`StepUpMethods.available`:

| Passkey enrolled | Decision strong and `require-passkey-when-enrolled` | Methods |
| --- | --- | --- |
| no | either | `EMAIL_OTP` |
| yes | false | `PASSKEY`, `EMAIL_OTP` |
| yes | true | `PASSKEY` |

The flag is read only when choosing methods for `issueOtp`. It does not remove the assertion endpoints.

## Config

| Property | Default |
| --- | --- |
| `ato.step-up.otp-ttl` | 10m |
| `ato.step-up.fresh-window` | 10m |
| `ato.step-up.max-attempts` | 5 |
| `ato.step-up.require-passkey-when-enrolled` | false |
| `ato.otp-pepper` | `dev-pepper-change-me`, overridable with `ATO_OTP_PEPPER` |
| `ato.webauthn.rp-id` | `localhost` |
| `ato.webauthn.rp-name` | `ato-shield` |
| `ato.webauthn.origin` | `http://localhost:18088` |
| `ato.session-ttl` | 12h |

## HTTP

| Method and path | Who | Success |
| --- | --- | --- |
| `POST /api/v1/step-up/challenges` | dealer or pending | `200` `challengeId`, `methods`, `expiresAt`. Body `purpose` is required, max 64 characters. |
| `POST /api/v1/step-up/otp` | dealer or pending | `200` `status` `VERIFIED`, `stepUpUntil` |
| `POST /api/v1/webauthn/register/options` | dealer with fresh step-up | options map including `challenge` |
| `POST /api/v1/webauthn/register/finish` | dealer with fresh step-up | `{"status":"ENROLLED"}` |
| `POST /api/v1/webauthn/assertion/options` | dealer or pending | options map |
| `POST /api/v1/webauthn/assertion/finish` | dealer or pending | `{"status":"VERIFIED"}` |

## Metrics

| Name | Tags |
| --- | --- |
| `ato.stepup.issued` | `method=EMAIL_OTP` |
| `ato.stepup.verified` | `method` `EMAIL_OTP` or `PASSKEY`, `result` `success` or `failed` |
| `ato.sensitive.blocked` | `action=FRESH_STEP_UP` when `requireFresh` fails |

The demo issued two OTPs (`ato_stepup_issued_total` 2): one for the remote-region login and one the owner started with purpose `PAYOUT_IBAN`. The attacker's verify was the wrong code `000000` and returned `401 STEP_UP_FAILED`.
