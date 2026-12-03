# Sensitive actions

`src/main/kotlin/com/atoshield/market/MarketplaceService.kt` owns listings, prices, and the IBAN. Email and password changes are on `AuthService` and use the same fresh-step-up gate.

A pending session never reaches these methods. `SecurityConfig` requires `ROLE_DEALER` for `/api/v1/**` other than step-up, logout, and WebAuthn assertion. The access-denied handler returns code `STEP_UP_REQUIRED` when the principal is `ROLE_PENDING`.

## Fresh step-up

`StepUpService.requireFresh` loads the session and checks `step_up_until` is after now. Failure increments `ato.sensitive.blocked` with `action=FRESH_STEP_UP` and throws `403 STEP_UP_REQUIRED`.

Actions that call it:

- `POST /api/v1/payouts/iban`
- `POST /api/v1/listings/bulk-price`
- `POST /api/v1/account/email`
- `POST /api/v1/account/password`
- `POST /api/v1/webauthn/register/options` and `.../finish`

`POST /api/v1/listings` does not always call `requireFresh`. It calls `isFresh` only when the burst counter is already over the threshold.

The window is not tied to the challenge `purpose`. An OTP whose purpose was `PAYOUT_IBAN` satisfies a price edit until `step_up_until`.

## IBAN

`POST /api/v1/payouts/iban` with `{"iban":"..."}` (max 42 characters in the JSON, spaces allowed).

1. Fresh step-up.
2. `Iban.isValid`: strip spaces, uppercase, match `^[A-Z]{2}[0-9]{2}[A-Z0-9]{10,30}$`, rearrange, convert letters, mod 97 equals 1. Failure is `400 IBAN_INVALID`.
3. Set `pending_iban` and `pending_iban_effective_at` to now plus `ato.payout.cooling-off`. A second change replaces both and restarts the clock. `payout_iban` is unchanged.
4. Audit `PAYOUT_CHANGE_HELD` with `effectiveAt` and `ibanLast4`.
5. Kafka `risk.flagged` source `PAYOUT_IBAN`, reasons `PAYOUT_HELD`.
6. Metric `ato.sensitive.held` action `PAYOUT_IBAN`.
7. Email subject `ato-shield sensitive action on your dealer account`.
8. HTTP `202` body `status` `HELD`, `currentIban`, `pendingIban`, `effectiveAt`.

`applyDue` is `@Scheduled(fixedDelay = 60_000)`. It selects users with a pending IBAN whose effective time is before now, copies it to `payout_iban`, clears the pending columns, audits `PAYOUT_CHANGE_APPLIED`, increments `ato.payout.applied`, and emails the dealer.

`GET /api/v1/payouts` returns the same view. `status` is `HELD` when `pending_iban` is set, otherwise `ACTIVE`. It does not require a fresh step-up.

The demo posted `XX52EXAMPLE0000001` and received `effectiveAt` `2026-12-03T22:55:33.133040827Z`.

## Prices

`POST /api/v1/listings/bulk-price` body:

```json
{"updates": [{"listingId": "...", "priceCents": 10000}]}
```

Between 1 and 20 updates. Each `priceCents` must be from 1 to 100000000. A listing owned by someone else, or missing, is `404 NOT_FOUND`.

If any update keeps strictly less than `1 - ato.market.max-price-drop-ratio` of the current price, or the next price is not positive, the batch is not applied. Default ratio 0.5 means a new price below half the current price is refused. Response `409` code `PRICE_ANOMALY`, `details.flagged` true, `details.blocked` the count. Audit `PRICE_CHANGE_BLOCKED`. Kafka source `PRICE_ANOMALY`. Metric `ato.sensitive.blocked` action `PRICE_ANOMALY`.

Otherwise each price is updated and the audit action is `PRICES_UPDATED`. Response `{"status":"APPLIED","count":N}`.

The demo sent the wagon from `1890000` cents to `10000` cents. That is below half, so the response was `409` and a following `GET /api/v1/listings` still showed `1890000`.

## Listings and bursts

`POST /api/v1/listings` increments `burst:listings:{userId}` in the `listing-burst-window`. If the count is greater than `listing-burst-threshold` and the session is not freshly stepped up, the listing is not saved. Response `403 LISTING_BURST`. Audit `LISTING_BURST_BLOCKED`. Kafka source `LISTING_BURST`.

If the session is fresh, the create continues and `burstFlagged` on the response is true. Metric `ato.risk.flagged` source `listing_burst`.

The listing is then scanned. `QUARANTINED` or `PUBLISHED` is stored. HTTP status is `201` either way. Currency must be `EUR`. Title max 160, description max 4000, price from 1 to 100000000 cents.

Default threshold is 10. Compose sets `ATO_MARKET_LISTING_BURST_THRESHOLD=2`. The demo published two listings, and the third returned `403 LISTING_BURST`.

`GET /api/v1/listings` returns the caller's rows, any status. `GET /api/v1/catalog` is public and returns `id`, `title`, `priceCents`, `currency`, and the dealer's `city` for `PUBLISHED` only.

## Email and password

Both require a fresh step-up.

Email: normalized by trim and lowercase. The caller needs a fresh step-up whose purpose is `EMAIL_CHANGE`. Invalid shape is `400 VALIDATION`. Taken address is `409 EMAIL_IN_USE`. The new address is stored as `pending_email` until `ato.account.email-cooling-off`. Sign-in keeps using the old address until then. Audit `EMAIL_CHANGE_HELD` stores SHA-256 of the addresses, not the addresses. The notification, including a revert link, is sent to the current address. Response `{"status":"HELD","pendingEmail","effectiveAt"}`.

Password: current password must match or the response is `401 BAD_CREDENTIALS`. The new password runs `PasswordPolicy` and HIBP. Other sessions for the user are revoked. The current session stays. Audit `PASSWORD_CHANGED`. Metric `ato.sensitive.held` action `PASSWORD_CHANGED`.

## Config

| Property | Default | Compose demo |
| --- | --- | --- |
| `ato.payout.cooling-off` | 24h | 24h |
| `ato.market.listing-burst-threshold` | 10 | 2 |
| `ato.market.listing-burst-window` | 15m | unchanged |
| `ato.market.max-price-drop-ratio` | 0.5 | unchanged |
| `ato.market.vehicle-floor-cents` | 500000 | unchanged |
| `ato.step-up.fresh-window` | 10m | unchanged |
