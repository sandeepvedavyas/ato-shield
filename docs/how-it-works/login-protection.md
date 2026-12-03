# Login protection

Registration and login live in `src/main/kotlin/com/atoshield/auth/AuthService.kt`. Counters live in `guard/RateGuard.kt`. The pure rules live in `policy/Policies.kt`. Breach checks live in `hibp/Hibp.kt`.

## What a request goes through

1. The client IP is `X-Client-Ip` when `ato.trust-client-ip-header` is true and the header matches the character check in `common/Support.kt`. Otherwise it is the socket address.
2. `RateGuard.beginLogin` increments the IP counter and reads the pair and account failure counters.
3. `RateLimitPolicy.blockCode` returns `RATE_LIMIT_IP`, `RATE_LIMIT_PAIR`, or `RATE_LIMIT_ACCOUNT`, in that order, or null.
4. If nothing blocked, the IP's username set and the account's IP set are updated and `StuffingHeuristics.evaluate` runs. A block sets `STUFFING_BLOCKED` and writes `ato:stuff:subnet:{a.b.c}`.
5. `ProgressiveDelay` computes `delayMs` from prior failures of this IP and email. The call sleeps that long.
6. The password is checked with Argon2id, or bcrypt if the stored hash id is `{bcrypt}`. A missing user still runs Argon2 against a dummy hash and returns `BAD_CREDENTIALS`.
7. A match checks HIBP, then `RiskService.assess`.

Registration is separate. It checks the password policy, a per-IP register counter, HIBP, and email uniqueness, then inserts the user, enrolls the fingerprint as a device, and sets `last_auth_*` from the stub GeoIP so the next login has a travel baseline.

## Passwords

`PasswordService` builds a `DelegatingPasswordEncoder` whose default id is `argon2`. `Argon2PasswordEncoder` is constructed with salt length, hash length, parallelism, memory in KiB, and iterations from `ato.password`. `bcrypt` is the other id, so `{bcrypt}...` hashes still match. New hashes from `encode` use Argon2.

`PasswordPolicy.violation` rejects passwords shorter than 12, longer than 200, missing a letter or a digit, or equal to the email ignoring case.

## Rate limits

Windows are fixed. The key suffix is `epochSecond / windowSeconds`.

| Code | When | Who is blocked |
| --- | --- | --- |
| `RATE_LIMIT_IP` | IP attempts in the window are greater than `ip-limit` | That IP, every email |
| `RATE_LIMIT_PAIR` | Prior failures for this IP and email are at least `pair-failure-limit` | That pair |
| `RATE_LIMIT_ACCOUNT` | Account failures are at least `account-failure-ceiling` | Every IP for that email |

Pair and account failure counters increment only in `recordFailure`, after a bad password. The IP counter increments on every `beginLogin`, including successes.

Below the ceiling, account failures are only a risk input. `AuthService` sets `accountFailurePressure` when they are at least `account-soft-failures`.

Registration uses a different counter, `rl:register:{ip}`, and returns `429 RATE_LIMIT_IP` when it passes `register-ip-limit`.

## Stuffing

| Reason | Threshold | Effect |
| --- | --- | --- |
| `MANY_USERNAMES_PER_IP` | distinct emails on the IP `>= distinct-usernames` | `429 STUFFING_BLOCKED` and the `/24` flag |
| `HIGH_FAILURE_RATIO` | IP attempts `>= min-attempts-for-ratio` and failures/attempts `>= failure-ratio` | same |
| `MANY_IPS_ON_ACCOUNT` | distinct IPs on the email `>= distinct-ips` | `forceStepUp` only. The login is not rejected here |

The `/24` flag is read on later logins from that prefix and becomes risk signal `SUBNET_STUFFING` (weight 15).

## HIBP

`ato.hibp.mode` is `offline` or `remote`.

Offline builds a HIBP-shaped body for the SHA-1 prefix of the password from this corpus, plus two padding lines with count 0: `password`, `123456`, `123456789`, `qwerty`, `password123`, `letmein`, `admin`, `welcome`, `iloveyou`, `dealer123`, `111111`, `abc123`, `qwertyuiop12`. `HibpRangeParser.matchCount` finds the suffix. Count 0 is not a hit, which is how padding lines are ignored.

Remote sends `GET {remote-base-url}/range/{5-char prefix}` with headers `Add-Padding: true` and `User-Agent: ato-shield`. The same parser reads the body. A transport error falls back to the offline corpus and sets `unavailable`.

Registration with `unavailable` returns `503 HIBP_UNAVAILABLE`. Registration with a hit returns `422 PWNED_PASSWORD`. Login with a hit adds risk signal `PWNED_PASSWORD` (weight 30) and still creates a session, which will be step-up because that weight meets `step-up-at`.

## Delay formula

`priorPairFailures` is the count before this attempt.

- 0 prior failures, or `base-ms` 0, or `cap-ms` 0: 0 ms.
- Otherwise `min(cap, base << min(prior-1, 5))`.

With the defaults `base-ms=150` and `cap-ms=2000`, the sequence is 0, 150, 300, 600, 1200, 2000. The demo measured 0, 150, 300, 600 and then `429`, because compose sets `ATO_RATE_LIMIT_PAIR_FAILURE_LIMIT=4`, so the fifth attempt is blocked before another delay sample is returned as a `401`. The blocked response still includes `delayMs` in `details`.

## Config

| Property | Default | Compose demo |
| --- | --- | --- |
| `ato.password.memory-kib` | 16384 | unchanged |
| `ato.password.iterations` | 2 | unchanged |
| `ato.password.parallelism` | 1 | unchanged |
| `ato.password.salt-bytes` | 16 | unchanged |
| `ato.password.hash-bytes` | 32 | unchanged |
| `ato.delay.base-ms` | 150 | 150 |
| `ato.delay.cap-ms` | 2000 | 2000 |
| `ato.rate-limit.window` | 15m | unchanged |
| `ato.rate-limit.ip-limit` | 40 | unchanged |
| `ato.rate-limit.pair-failure-limit` | 8 | 4 |
| `ato.rate-limit.account-failure-ceiling` | 200 | unchanged |
| `ato.rate-limit.account-soft-failures` | 12 | unchanged |
| `ato.rate-limit.register-ip-limit` | 10 | unchanged |
| `ato.stuffing.distinct-usernames` | 8 | 8 |
| `ato.stuffing.failure-ratio` | 0.85 | unchanged |
| `ato.stuffing.min-attempts-for-ratio` | 12 | unchanged |
| `ato.stuffing.distinct-ips` | 6 | unchanged |
| `ato.hibp.mode` | offline | offline |
| `ato.hibp.remote-base-url` | `https://api.pwnedpasswords.com` | unchanged |
| `ato.trust-client-ip-header` | false | true |
| `ato.client-ip-header` | `X-Client-Ip` | unchanged |
| `ato.session-ttl` | 12h | unchanged |

Tests set `ato.password.memory-kib` to 4096 and `iterations` to 1, and `ato.delay.base-ms` to 0, in `src/test/resources/application-test.yml`.

## HTTP

| Method and path | Auth | Success | Failure codes |
| --- | --- | --- | --- |
| `POST /api/v1/auth/register` | none | `201` body `userId`, `email` | `400 WEAK_PASSWORD` or `VALIDATION`, `409 EMAIL_IN_USE`, `422 PWNED_PASSWORD`, `429 RATE_LIMIT_IP`, `503 HIBP_UNAVAILABLE` |
| `POST /api/v1/auth/login` | none | `200` `AUTHENTICATED` or `STEP_UP_REQUIRED` | `401 BAD_CREDENTIALS`, `429` with `RATE_LIMIT_IP`, `RATE_LIMIT_PAIR`, `RATE_LIMIT_ACCOUNT`, or `STUFFING_BLOCKED` |

Login `200` body: `status`, `sessionToken`, `expiresAt`, `risk` (`score`, `decision`, `flagged`, `signals`), `stepUp` or null, `delayMs`. Error bodies are `code`, `message`, `details`. Bad passwords and blocks put `delayMs` in `details`.

## Metrics

| Name | Tags |
| --- | --- |
| `ato.login.attempts` | `result` = `blocked`, `failed`, `allowed`, `step_up` |
| `ato.ratelimit.blocks` | `scope` = `ip`, `pair`, `account`, or `register` |
| `ato.stuffing.detected` | `heuristic` = `MANY_USERNAMES_PER_IP` or `HIGH_FAILURE_RATIO` |
| `ato.delay.applied` | none |
| `ato.registration.created` | none |
| `ato.hibp.checked` | `result` = `pwned`, `clear`, or `fallback`; `source` = `offline`, `remote`, or `fallback` |

Prometheus renames dots to underscores and appends `_total` for counters, so `ato.login.attempts` is scraped as `ato_login_attempts_total`.
