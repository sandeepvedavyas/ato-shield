# HTTP API

Base path `/api/v1`. JSON in and out. Errors are `{"code","message","details"}` from `ApiException` or from `SecurityConfig`. Validation errors are `400` code `VALIDATION` with `details.fields`.

Authentication for API clients is `Authorization: Bearer {sessionToken}`. Login also sets `ato_session` (`HttpOnly`, `SameSite=Strict`) and `ato_csrf` (`SameSite=Strict`). A state-changing request that sends the session cookie must also send `X-CSRF-Token`. Bearer requests that do not send the cookie are unchanged.

| Route family | Authority |
| --- | --- |
| `POST /api/v1/auth/register`, `POST /api/v1/auth/login` | none |
| `GET /api/v1/auth/not-me`, `GET /api/v1/catalog` | none |
| `GET /actuator/health`, `/actuator/health/**`, `/actuator/info`, `/actuator/prometheus` | none |
| `POST /api/v1/auth/logout`, `/api/v1/step-up/**` | `ROLE_DEALER` or `ROLE_PENDING` |
| `/api/v1/webauthn/assertion/**` | `ROLE_DEALER` or `ROLE_PENDING` |
| `/api/v1/webauthn/register/**` | `ROLE_DEALER` |
| any other `/api/v1/**` | `ROLE_DEALER` |

Missing credentials on a protected route: `401` code `UNAUTHENTICATED`, message `Sign in required.` A pending session on a dealer route: `403` code `STEP_UP_REQUIRED`, message `Finish step-up before using the dealer session.` Any other denial: `403` code `FORBIDDEN`.

Client IP for risk and Redis keys: header `X-Client-Ip` when `ato.trust-client-ip-header` is true. The first comma-separated token is used. It must match `^[0-9a-fA-F:.]+$` and be at most 64 characters.

## Auth

### `POST /api/v1/auth/register`

```json
{
  "email": "example-dealer@example.com",
  "password": "Market-Stable-Horse-92",
  "displayName": "Example Dealer",
  "city": "Home City",
  "country": "XX",
  "deviceFingerprint": "dealer-laptop-home"
}
```

`country` must match `[A-Za-z]{2}` and is stored uppercased. Password length 12 to 200.

`201` `{"userId","email"}`.

`400 WEAK_PASSWORD` or `VALIDATION`. `409 EMAIL_IN_USE`. `422 PWNED_PASSWORD`. `429 RATE_LIMIT_IP`. `503 HIBP_UNAVAILABLE` when mode is remote and the range call failed.

### `POST /api/v1/auth/login`

```json
{
  "email": "example-dealer@example.com",
  "password": "Market-Stable-Horse-92",
  "deviceFingerprint": "dealer-laptop-home"
}
```

`200`:

```json
{
  "status": "AUTHENTICATED",
  "sessionToken": "...",
  "expiresAt": "2026-12-03T06:00:00Z",
  "risk": {
    "score": 0,
    "decision": "ALLOW",
    "flagged": false,
    "signals": []
  },
  "stepUp": null,
  "delayMs": 0
}
```

`status` is `AUTHENTICATED` or `STEP_UP_REQUIRED`. On step-up, `stepUp` is `{"challengeId","methods","expiresAt"}` and the token is a pending session. `signals[]` items are `{"code","weight"}`. `decision` is `ALLOW`, `STEP_UP`, or `STEP_UP_STRONG`.

`401` code `BAD_CREDENTIALS`. `details.delayMs` is present. `429` codes `RATE_LIMIT_IP`, `RATE_LIMIT_PAIR`, `RATE_LIMIT_ACCOUNT`, `STUFFING_BLOCKED`, also with `details.delayMs`.

### `POST /api/v1/auth/logout`

Dealer or pending. `200` `{"status":"REVOKED"}`. Sets `revoked_at` on that session only.

### `GET /api/v1/auth/not-me?token=`

Public. `200` `{"status":"SESSIONS_REVOKED","sessionsRevoked":3}`. `400 RECOVERY_INVALID` when the token is unknown, used, or expired. Tokens last 24 hours.

## Step-up

### `POST /api/v1/step-up/challenges`

Dealer or pending.

```json
{"purpose": "PAYOUT_IBAN"}
```

`purpose` is required, at most 64 characters. `200` `{"challengeId","methods","expiresAt"}`. The numeric code is emailed, not returned.

### `POST /api/v1/step-up/otp`

```json
{"challengeId": "uuid", "code": "048213"}
```

`200` `{"status":"VERIFIED","stepUpUntil":"..."}`. `401 STEP_UP_FAILED` for a wrong, expired, consumed, or mismatched challenge.

## Account

Both require a dealer session with `step_up_until` in the future. Otherwise `403 STEP_UP_REQUIRED`.

### `POST /api/v1/account/email`

```json
{"email": "other-dealer@example.com"}
```

`200` `{"status":"UPDATED"}`. `400 VALIDATION`. `409 EMAIL_IN_USE`.

### `POST /api/v1/account/password`

```json
{"currentPassword": "Market-Stable-Horse-92", "newPassword": "Another-Horse-92"}
```

`newPassword` length 12 to 200. `200` `{"status":"UPDATED"}`. `401 BAD_CREDENTIALS` when the current password does not match. `400 WEAK_PASSWORD`. `422 PWNED_PASSWORD`. `503 HIBP_UNAVAILABLE` in remote mode when the range call fails.

## Listings and payouts

Dealer session unless noted.

### `POST /api/v1/listings`

```json
{
  "title": "Blue wagon 2019",
  "description": "Registered 2019, 98000 km.",
  "priceCents": 1890000,
  "currency": "EUR"
}
```

`currency` must be the string `EUR`. `priceCents` from 1 to 100000000. Title max 160. Description max 4000.

`201`:

```json
{
  "id": "uuid",
  "title": "Blue wagon 2019",
  "description": "...",
  "priceCents": 1890000,
  "currency": "EUR",
  "status": "PUBLISHED",
  "scam": false,
  "reasons": [],
  "burstFlagged": false
}
```

`status` `QUARANTINED` and `scam` true when the detector says so. `403 LISTING_BURST` when the burst counter is over the threshold and the session has no fresh step-up. The listing is not saved in that case.

### `GET /api/v1/listings`

The caller's listings, newest first, including quarantined ones. Same object shape, with `burstFlagged` false on this read.

### `GET /api/v1/catalog`

Public. Array of `{"id","title","priceCents","currency","city"}` for `PUBLISHED` only.

### `POST /api/v1/listings/bulk-price`

Fresh step-up required.

```json
{"updates": [{"listingId": "uuid", "priceCents": 10000}]}
```

1 to 20 updates. `200` `{"status":"APPLIED","count":1}` when every price is allowed. `409 PRICE_ANOMALY` with `details.flagged` true and `details.blocked` set when any price drops too far. Nothing is written in that case. `404 NOT_FOUND` for an id the caller does not own. `400 VALIDATION` for an empty or oversized batch.

### `POST /api/v1/payouts/iban`

Fresh step-up required.

```json
{"iban": "XX52 EXAMPLE 0000001"}
```

`202`:

```json
{
  "status": "HELD",
  "currentIban": null,
  "pendingIban": "XX52EXAMPLE0000001",
  "effectiveAt": "2026-12-03T22:55:33.133040827Z"
}
```

`400 IBAN_INVALID` when the checksum fails. `403 STEP_UP_REQUIRED` without a fresh step-up.

### `GET /api/v1/payouts`

Same object. `status` is `HELD` when `pendingIban` is set, otherwise `ACTIVE`. No fresh step-up required.

## Audit

### `GET /api/v1/audit`

Up to 100 rows for the caller, newest first:

```json
[{
  "seq": 1,
  "occurredAt": "2026-12-02T18:00:39Z",
  "action": "USER_REGISTERED",
  "resourceType": "user",
  "resourceId": "uuid",
  "payload": "{\"city\":\"Home City\",\"country\":\"XX\"}"
}]
```

`payload` is the stored string, not a nested object.

### `GET /api/v1/audit/verify`

```json
{"valid": true, "records": 28, "headHash": "8a5b0b56dde3...", "brokenAt": null}
```

`headHash` is the full 64-character hex digest. The demo script prints the first 12 characters only.

## AI

### `POST /api/v1/ai/summary`

No body. Dealer session. Response fields: `summary`, `severity` (`low`, `medium`, or `high`), `recommendedActions`, `indicators`, `source` (`fallback` or `model`).

### `POST /api/v1/ai/listings/scan`

Same body as create. Does not persist. `duplicate` is always false on this route, so `COPIED_TEXT` is not produced here. Response: `scam`, `confidence`, `reasons`, `evidence`, `source`.

## WebAuthn

### `POST /api/v1/webauthn/register/options`

Dealer plus fresh step-up. No body. JSON options: `rp`, `user`, `challenge`, `pubKeyCredParams` (alg `-7` and `-257`), `timeout` 60000, `attestation` `none`, `authenticatorSelection`.

### `POST /api/v1/webauthn/register/finish`

Dealer plus fresh step-up. Body is the registration response JSON from the browser. `200` `{"status":"ENROLLED"}`. `400 WEBAUTHN_INVALID`. `409 PASSKEY_EXISTS`.

### `POST /api/v1/webauthn/assertion/options`

Dealer or pending. `409 NO_PASSKEY` when the user has no credential. Otherwise `challenge`, `timeout`, `rpId`, `userVerification` `preferred`, `allowCredentials`.

### `POST /api/v1/webauthn/assertion/finish`

Dealer or pending. Browser assertion JSON. `200` `{"status":"VERIFIED"}`. `400 WEBAUTHN_INVALID`.

## Actuator

`GET /actuator/health` and `GET /actuator/health/readiness`. `GET /actuator/info`. `GET /actuator/prometheus`. Health details are not shown (`show-details: never`).
