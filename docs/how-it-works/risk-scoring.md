# Risk scoring

`RiskScorer.score` in `src/main/kotlin/com/atoshield/policy/Policies.kt` is a pure function. `RiskService.assess` fills the input from the user row, the device table, `StubGeoIp`, and `StubIpReputation`, then stores a `risk_assessments` row when `AuthService` accepts the password.

The score is the sum of the signal weights that fired. It is not capped.

## Signals

| Code | Weight | When |
| --- | --- | --- |
| `NEW_DEVICE` | 30 | The account already has a device and this fingerprint is not one of them. The first device, enrolled at registration, does not add this. |
| `NEW_COUNTRY` | 35 | Stub country is not the account's `users.country`. |
| `IMPOSSIBLE_TRAVEL` | 40 | Both points are known, previous country is not `ZZ`, distance is at least 50 km, and speed is above `ato.risk.impossible-travel-kmh`. A non-positive duration with distance at least 50 km also fires. |
| `IP_REPUTATION_HIGH` | 20 | Reputation at least 70. |
| `IP_REPUTATION_MED` | 10 | Reputation at least 40 and below 70. |
| `DISTRIBUTED_IPS` | 20 | Stuffing returned `forceStepUp` (`MANY_IPS_ON_ACCOUNT`). |
| `ACCOUNT_FAILURE_PRESSURE` | 15 | Account failures in the window are at least `ato.rate-limit.account-soft-failures`. |
| `SUBNET_STUFFING` | 15 | Redis key `ato:stuff:subnet:{a.b.c}` is set. |
| `PWNED_PASSWORD` | 30 | HIBP count for the password is greater than 0. |
| `RECOVERY_REQUIRED` | 50 | `users.recovery_required` is true after a "this wasn't me" click. |

## Decision

`step-up-at` default 30. `strong-at` default 60.

| Decision | When |
| --- | --- |
| `STEP_UP_STRONG` | Score `>= strong-at`, or `IMPOSSIBLE_TRAVEL` is present |
| `STEP_UP` | Otherwise score `>= step-up-at`, or `PWNED_PASSWORD`, `RECOVERY_REQUIRED`, or `DISTRIBUTED_IPS` is present |
| `ALLOW` | None of the above |

`flagged` is true when the score is at least `strong-at`, or `IMPOSSIBLE_TRAVEL` or `RECOVERY_REQUIRED` is present. A flagged login publishes `risk.flagged` with source `LOGIN` and increments `ato.risk.flagged` with `source=login`.

`STEP_UP` and `STEP_UP_STRONG` both create a `PENDING_STEP_UP` session. The strong decision only changes passkey policy: if a passkey is enrolled and `ato.step-up.require-passkey-when-enrolled` is true, email OTP is not offered. The demo leaves that flag false, so both decisions offer OTP.

## Stub locations

`StubGeoIp.lookup`:

| Prefix | Country | City | Latitude | Longitude | Known |
| --- | --- | --- | --- | --- | --- |
| `203.0.113.` | XX | Home City | 15.25 | 15.25 | true |
| `198.51.100.` | YY | Remote Region | -55.75 | -140.25 | true |
| `192.0.2.` | QQ | Other Region | 45.5 | -20.5 | true |
| `10.` or `127.0.0.1` or `::1` | XX | Home City | 15.25 | 15.25 | true |
| anything else | ZZ | Unknown | 0.0 | 0.0 | false |

`StubIpReputation.score`: `198.51.100.` is 85, `192.0.2.` is 45, every other address is 5. 85 maps to `IP_REPUTATION_HIGH`. 45 maps to `IP_REPUTATION_MED`. 5 adds no reputation signal.

Distance uses a haversine with earth radius 6371 km.

## The demo score

The measured remote-region login returned score 140 and the five signals `NEW_DEVICE`, `NEW_COUNTRY`, `IMPOSSIBLE_TRAVEL`, `IP_REPUTATION_HIGH`, `SUBNET_STUFFING`. Those weights are 30 + 35 + 40 + 20 + 15. The home login on `203.0.113.10` with the enrolled fingerprint returned score 0 and `AUTHENTICATED`.

## Config

| Property | Default |
| --- | --- |
| `ato.risk.step-up-at` | 30 |
| `ato.risk.strong-at` | 60 |
| `ato.risk.impossible-travel-kmh` | 900 |

There is no HTTP endpoint that scores an arbitrary IP. The score is returned on `POST /api/v1/auth/login` in `risk`.

## Metrics

| Name | Tags |
| --- | --- |
| `ato.risk.score` | distribution summary, percentile histogram enabled |
| `ato.risk.decisions` | `decision` = `ALLOW`, `STEP_UP`, or `STEP_UP_STRONG` |
| `ato.risk.flagged` | `source` = `login` for a flagged login. Marketplace code also uses `listing_burst` and `price` |
