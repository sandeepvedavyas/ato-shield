# Alerts

Mail is sent by `NotificationService` in `src/main/kotlin/com/atoshield/notify/Alerts.kt`. The SMTP implementation is `SmtpAlertSink`, active when the Spring profile is not `test`. Tests use `InMemoryAlertSink` so they can read the OTP without Mailpit.

A send that throws is logged with the subject and the exception class. It is not rethrown, so a down mailbox does not roll back the login or the IBAN hold. The OTP row is already stored before the send, which means a lost email leaves a challenge the dealer cannot read. The demo depends on Mailpit being up.

`RecoveryLinks.issue` creates a 32-byte URL-safe token, stores its SHA-256, and sets expiry to now plus 24 hours. The link is `{ato.public-base-url}/api/v1/auth/not-me?token={token}`. Each email that needs a link calls `issue` again, so each mail has its own token.

## Messages

| When | Subject | Body includes |
| --- | --- | --- |
| Risky login (`decision` is not `ALLOW`) | `ato-shield sign-in needs review` | country, IP, risk score, decision, revoke link |
| OTP issued | `ato-shield sign-in code` | purpose, line `code: ` and six digits, revoke link |
| IBAN held or applied, price anomaly, listing quarantine, listing burst blocked, email change, password change | `ato-shield sensitive action on your dealer account` | action name, a one-line detail, revoke link |
| Revoke link consumed | `ato-shield sessions revoked` | how many sessions were revoked. No new link |

From address is `ato.mail-from`, default `ato-shield@localhost`.

Email and password changes notify the current mailbox, which is still the owner's address while an email change is on hold. The mail contains a revert link from `AccountProtectionService`. See [../incidents/credential-lockout.md](../incidents/credential-lockout.md).

## This wasn't me

`GET /api/v1/auth/not-me?token=` is public.

- Unknown, consumed, or expired token: `400 RECOVERY_INVALID`.
- Otherwise the token is consumed, every session with `revoked_at` null for that user is revoked, `users.recovery_required` is set true, audit action `SESSIONS_REVOKED_NOT_ME` records the count, and the confirmation mail is sent.
- Response: `status` `SESSIONS_REVOKED`, `sessionsRevoked` the count.
- Metric `ato.sessions.revoked` with `reason=not_me`.

The next correct password still signs in, and `RECOVERY_REQUIRED` (weight 50) forces at least `STEP_UP`. It does not by itself reach `strong-at` (60). Combined with another signal it can.

The demo opened the link from the "needs review" mail. The response was `sessionsRevoked` 3. The pending attacker token then received `401` code `UNAUTHENTICATED` on `GET /api/v1/listings`.

## Config

| Property | Default | Compose |
| --- | --- | --- |
| `ato.mail-from` | `ato-shield@localhost` | unchanged |
| `ato.public-base-url` | `http://localhost:18088` | `http://localhost:18088` |
| `spring.mail.host` | `localhost` | `mailpit` |
| `spring.mail.port` | `11025` | `1025` inside the compose network |

Host ports for Mailpit are `18025` (UI and API) and `11025` (SMTP). The demo script reads `http://127.0.0.1:18025/api/v1/messages` and then `/api/v1/message/{id}`.

There is no preference flag to turn a given alert off.
