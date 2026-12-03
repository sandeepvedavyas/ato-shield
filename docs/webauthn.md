# WebAuthn passkeys

Email OTP is phishing-resistant only if the attacker does not have the mailbox. A passkey is the strong step-up. The server implements both ceremonies with [webauthn4j](https://github.com/webauthn4j/webauthn4j) 0.29.7. The demo script uses OTP because it has no browser authenticator. The endpoints are still real.

## Bootstrap

1. The dealer signs in.
2. They complete an email OTP step-up. A low-risk session cannot enroll a passkey by itself.
3. `POST /api/v1/webauthn/register/options` returns `PublicKeyCredentialCreationOptions` (rp, user handle, challenge, ES256 and RS256, attestation none, resident key preferred).
4. The browser calls `navigator.credentials.create` and posts the result to `POST /api/v1/webauthn/register/finish`.
5. The server checks the stored challenge, origin (`ato.webauthn.origin`), and rpId, then stores the attestation object and sign count.

Attestation is non-strict so a platform passkey can enroll. A production allow-list of AAGUIDs is a roadmap item.

## Assertion

1. A login that scores at or above the step-up threshold returns a pending session. If a passkey is enrolled, `methods` includes `PASSKEY`.
2. `POST /api/v1/webauthn/assertion/options` returns a challenge and `allowCredentials`.
3. `POST /api/v1/webauthn/assertion/finish` verifies the signature and sign count, then marks the session active and sets `step_up_until`.

Set `ato.step-up.require-passkey-when-enrolled=true` to stop offering OTP on strong step-up once a passkey exists. The demo leaves this false.

Challenges are single use and expire after five minutes. A garbage ceremony returns `400 WEBAUTHN_INVALID`.
