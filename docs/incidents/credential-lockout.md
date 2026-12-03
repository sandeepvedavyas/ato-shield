# Password or email no longer works

The attacker, already in a stepped-up session, changes the password or the sign-in email. The dealer can no longer get in. Locking the account on bad passwords is the wrong fix for this, because the attacker is the one who wants the lock.

## Attack tree

See the credential-lockout tree in [../threat-model.md](../threat-model.md). STRIDE: tampering with the account record, and denial of service against the owner.

## What the service does

| Change | Gate | Effect | Owner path back |
| --- | --- | --- | --- |
| Email | Fresh step-up whose purpose is `EMAIL_CHANGE` | `pending_email` until `ato.account.email-cooling-off` (48 hours). Sign-in still uses the old address. | Revert link in the mail to the current address, valid for `ato.account.revert-window` (7 days). `GET /api/v1/account/revert` clears the pending address. |
| Password | Fresh step-up whose purpose is `PASSWORD_CHANGE` | New hash is stored. Other sessions are revoked. | The same revert link restores the previous hash and revokes sessions. It does not by itself set `recovery_required`, because the mailbox link is the proof. |
| Support recovery | `POST /api/v1/auth/recovery` always returns `202` | A support code and a token go only to the current mailbox. | `POST /api/v1/auth/recovery/verify` checks both, clears a pending email, revokes sessions, sets `recovery_required`, and does not issue an active session. A passkey stays enrolled. |
| Downgrade | `POST /api/v1/auth/recovery/complete` | Always `403 RECOVERY_DOWNGRADE_BLOCKED`. | The dealer still has to sign in and step up. |

Audit actions: `EMAIL_CHANGE_HELD`, `EMAIL_CHANGE_APPLIED`, `PASSWORD_CHANGED`, `ACCOUNT_REVERTED`, `RECOVERY_STARTED`, `RECOVERY_SUPPORT_VERIFIED`, `RECOVERY_DOWNGRADE_BLOCKED`.

## Detection and response

The change mail is the detection. The revert link is the response that does not need the new password. Support verification is the path when the dealer cannot use the revert link and a second check of the known mailbox is required. After support verification the next password login is scored with `RECOVERY_REQUIRED`.

A scheduled job applies a pending email after the cooling-off, the same way a pending IBAN is applied. Reverting before that time cancels it.

## Residual risk

If the attacker can read the current mailbox, they can also read the revert link. The passkey path and the payout cooling-off still apply. Support verification in this service is a single-use code to the last known-good mailbox plus an audit row. A production desk would confirm identity out of band before an agent called an equivalent of verify.
