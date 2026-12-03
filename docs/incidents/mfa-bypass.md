# MFA bypass on a dealer account

An attacker who already has the password still should not get a dealer session. The ways that show up in practice are guessing the email code, replaying a code, calling a sensitive route before step-up, fixing a session id across the password check, turning recovery into a weaker factor, and requesting codes until a person gets tired and approves one.

## Attack tree

See the MFA tree in [../threat-model.md](../threat-model.md). STRIDE: spoofing of the second factor, and elevation when a pending session is treated as a dealer.

## What the service does

| Attack | Control | Code |
| --- | --- | --- |
| OTP brute force | Five wrong codes lock that challenge. Further submits return `401 OTP_LOCKED`. The dealer is mailed. | `StepUpService.verifyOtp`, `ato.step-up.max-attempts` |
| OTP replay | A consumed challenge returns `401 OTP_REPLAY` and writes audit `OTP_REPLAY`. | `step_up_challenges.consumed_at` |
| Code used on another session | `401 OTP_NOT_BOUND` | `challenge.session_id` must equal the caller |
| Step-up skipped by a direct call | Pending sessions are `ROLE_PENDING`. Dealer routes return `403 STEP_UP_REQUIRED` in `SecurityConfig` before the handler. Sensitive methods also call `requireFresh`. | `SecurityConfig`, `StepUpService.requireFresh` |
| Session fixation | Login ignores `X-Proposed-Session` and always mints a server token. A successful OTP or passkey rotates that bearer, so the pre-step-up token dies. | `AuthService.login`, `SessionActivation.activate` |
| Recovery downgrade | `POST /api/v1/auth/recovery/complete` never sets a password. It returns `403 RECOVERY_DOWNGRADE_BLOCKED`. A passkey is not removed by recovery. | `AccountProtectionService.rejectDowngrade` |
| MFA fatigue | More than `ato.step-up.fatigue-max` codes in the fatigue window return `429 MFA_FATIGUE` and mail the dealer once when the line is crossed. | `RateGuard.hit("otp:user:...")` |
| Risk-based re-challenge | Email and password changes need a step-up whose purpose is `EMAIL_CHANGE` or `PASSWORD_CHANGE`. A login or payout code does not carry over. | `StepUpService.requirePurpose` |
| MFA change alert | Passkey enrollment, a locked code, and fatigue each send mail. | `NotificationService.mfaChanged`, `mfaLocked`, `mfaFatigue` |

## Detection and response

Wrong codes and replays are audit rows (`STEP_UP_FAILED`, `OTP_LOCKED`, `OTP_REPLAY`, `OTP_NOT_BOUND`, `MFA_FATIGUE`). Metrics: `ato.otp.locked`, `ato.otp.replay`, `ato.mfa.fatigue`, `ato.stepup.verified`. The lock and fatigue mails include the "this wasn't me" link, which revokes open sessions and sets `recovery_required` so the next sign-in is stepped up.

## What this does not do

The email code is still only as strong as the mailbox. A passkey can be required once one is enrolled (`ato.step-up.require-passkey-when-enrolled`, default false). Push approval is not implemented, so fatigue here is a cap on email codes rather than a push prompt.
