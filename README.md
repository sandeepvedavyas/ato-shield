# ato-shield

ato-shield is a marketplace account-takeover defense service. A seller registers, publishes listings, and names the IBAN that should receive payouts. The service makes the expensive parts of a takeover fail or stall: guessing passwords at volume, signing in from a new country, changing the payout account, cutting prices across the catalog, and publishing scam listings.

It is a portfolio project for a backend engineer moving into product security. It models a seller account on a large online marketplace, and it does not move money.

## The problem

Seller accounts on a large online marketplace are worth more than a normal user account. The signed-in dealer can change the bank account that receives payouts, reprice stock buyers already trust, and publish new listings under a name the platform has already vetted. A takeover is therefore a fraud problem and a payments problem at the same time.

The design follows a credential-stuffing-to-payout-fraud attack scenario: credential stuffing or a later sign-in with a correct password, then abuse of the account (payout diversion, price edits, scam listings). This repository does not record a victim name, a police file, or a verified loss figure. What it does record is the class of harm a platform pays for when it happens:

- Support and trust-and-safety time for every affected dealer and buyer.
- Reimbursements or goodwill payments when a payout was diverted or a buyer paid off-platform.
- Inventory and brand damage when a known dealer account publishes prices or listings the dealer did not write.
- The engineering cost of an incident that only shows up after the IBAN has already changed.

Locking the account after a handful of bad passwords does not fix this. An attacker who only knows the email can lock the real dealer out. The controls below slow the attacker and warn the dealer without handing the attacker that switch.

## What it does

In plain terms:

1. Registration and login use Argon2id. An old bcrypt hash still verifies.
2. Redis counts attempts per IP, per IP plus account, and per account. Stuffing heuristics block a noisy IP. They do not freeze the dealer.
3. A correct password from a new device or a new country can be held for step-up: an email one-time code, or a WebAuthn passkey if one is enrolled.
4. Changing the IBAN, cutting prices hard, bursting listings, or changing email or password needs a fresh step-up. Email and password changes need a step-up issued for that action. An IBAN change waits 24 hours. An email change waits 48 hours and can be reverted from the previous mailbox. A password change can be reverted for 7 days.
5. OTP codes are single-use, bound to the session, and locked after repeated guesses. A client cannot choose the session id. An unknown device cannot revoke the owner's session. Listing text is sanitized, encoded on the public page, and quarantined when it contains active content. Internal APIs use short-lived signed credentials that can be revoked on their own when the caller moves country.
6. Every security-relevant change is appended to a hash-chained audit log. `GET /api/v1/audit/verify` recomputes the chain.
7. The dealer gets email for a risky sign-in, for sensitive actions, for verification lock and fatigue, and for session revocation, with a "this wasn't me" link that revokes every session.
8. Listing text is scanned for off-platform payment, too-good vehicle prices, copied text, prompt injection, and stored active content. Flagged listings are stored as `QUARANTINED` and left out of the public catalog. An optional chat-completions compatible model can classify too. Its output cannot overrule a positive fraud rule, and the service runs with a deterministic fallback when no API key is set.

## Feature map

| Feature | Where to read more |
| --- | --- |
| Login, rate limits, stuffing, HIBP | [docs/how-it-works/login-protection.md](docs/how-it-works/login-protection.md) |
| Risk score | [docs/how-it-works/risk-scoring.md](docs/how-it-works/risk-scoring.md) |
| Email OTP and passkeys | [docs/how-it-works/step-up.md](docs/how-it-works/step-up.md) |
| IBAN, prices, listing bursts | [docs/how-it-works/sensitive-actions.md](docs/how-it-works/sensitive-actions.md) |
| Hash-chained audit log | [docs/how-it-works/audit-log.md](docs/how-it-works/audit-log.md) |
| Owner email and the revoke link | [docs/how-it-works/alerts.md](docs/how-it-works/alerts.md) |
| Scam detection and prompt injection | [docs/how-it-works/ai-layer.md](docs/how-it-works/ai-layer.md) |
| MFA bypass, logout storm, stored XSS, credential lockout | [docs/incidents/](docs/incidents/) |
| Service credentials and leaked-key response | [docs/runbooks/leaked-cloud-credentials.md](docs/runbooks/leaked-cloud-credentials.md) |
| Cloud, CI, and SaaS credential patterns | [docs/scenarios/cloud-and-tooling.md](docs/scenarios/cloud-and-tooling.md) |
| Travel, industrial, and vehicle marketplace patterns | [docs/scenarios/business-archetypes.md](docs/scenarios/business-archetypes.md) |
| Diagrams | [docs/architecture.md](docs/architecture.md) |
| Threat model | [docs/threat-model.md](docs/threat-model.md) |
| Demo walkthrough | [docs/demo.md](docs/demo.md) |
| Recorded build and demo results | [docs/test-results/](docs/test-results/) |
| HTTP API | [docs/api.md](docs/api.md) |
| Decision records | [docs/adr/](docs/adr/) |

## Quickstart

Requirements: JDK 21, Docker with Compose, Python 3.

```bash
./gradlew test
./scripts/demo.sh
```

`./gradlew test` runs unit tests and Testcontainers integration tests (Postgres 16, Redis 7, Kafka). `./scripts/demo.sh` builds the boot jar, starts compose, seeds the example dealer, and exits non-zero if a check fails.

| Surface | URL |
| --- | --- |
| API | http://127.0.0.1:18088 |
| Readiness | http://127.0.0.1:18088/actuator/health/readiness |
| Prometheus text | http://127.0.0.1:18088/actuator/prometheus |
| Prometheus UI | http://127.0.0.1:19090 |
| Grafana | http://127.0.0.1:13001/d/atoshield/ato-shield |
| Mailpit | http://127.0.0.1:18025 |

Grafana anonymous viewers can open the dashboard. The admin user is `admin` / `admin`. Compose sets `ATO_TRUST_CLIENT_IP_HEADER=true` because there is no edge proxy. The application default for `ato.trust-client-ip-header` is `false`.

To call a model, set `LLM_API_KEY`, `LLM_BASE_URL` (chat-completions compatible base, including `/v1` if that is how the server is mounted), and `ATO_AI_MODE=auto`. The demo sets `ATO_AI_MODE=fallback`, so the measured summary source is `fallback`.

Stop the stack with `docker compose down`.

## Measured demo

The clean `./scripts/demo.sh` recorded in [docs/test-results/](docs/test-results/) prints `65 checks passed`, and `./gradlew clean build` on the same commit ran 26 tests with 0 failures. The 65 checks are the original stuffing-to-payout checks plus the incident checks (MFA bypass, logout storm, stored XSS, credential lockout, and leaked service credentials). The table below is the earlier measurement of the original scenario only, kept so the Prometheus series stay explained. The dealer is `example-dealer@example.com`. Home address `203.0.113.10` is stubbed as Home City. `198.51.100.0/24` is stubbed as Remote Region with reputation 85.

Compose overrides two defaults for this run: pair-failure limit `4` (YAML default `8`) and listing-burst threshold `2` (YAML default `10`). Stuffing distinct-username threshold stays `8`.

| Control | Measured result |
| --- | --- |
| Home login after registration | `AUTHENTICATED`, risk score 0 |
| Credential stuffing, 12 usernames, one IP | 7 responses `401`, then 5 `429 STUFFING_BLOCKED` |
| Password spray on the dealer | `delayMs` values 0, 150, 300, 600, then `429 RATE_LIMIT_PAIR` |
| Same dealer, same laptop, after that spray | `AUTHENTICATED`, risk score 0 |
| Correct password, new device, remote region | `STEP_UP_REQUIRED`, score 140. Signals: `NEW_DEVICE` (30), `NEW_COUNTRY` (35), `IMPOSSIBLE_TRAVEL` (40), `IP_REPUTATION_HIGH` (20), `SUBNET_STUFFING` (15) |
| Pending session: IBAN, email change, listing | each `403` with code `STEP_UP_REQUIRED` |
| Wrong OTP | `401 STEP_UP_FAILED` |
| Third listing in the burst window | `403 LISTING_BURST` |
| Email change before step-up | `403 STEP_UP_REQUIRED` |
| Owner OTP read from Mailpit | `VERIFIED` |
| IBAN `XX52EXAMPLE0000001` | `202`, status `HELD`, `effectiveAt` `2026-12-03T22:55:33.133040827Z` |
| Wagon price cut from 1890000 to 10000 cents | `409 PRICE_ANOMALY`. A later read still showed `1890000` |
| Off-platform wagon at 80000 cents | `QUARANTINED`, reasons `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE` |
| Same description as the published wagon | `QUARANTINED`, reason `COPIED_TEXT` |
| Injection text plus off-platform payment | `QUARANTINED`, `scam` true, reasons `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE`, `PROMPT_INJECTION` |
| Public catalog | 2 listings. The quarantined ids were not in it |
| Audit verify, before the revoke | `valid` true, `records` 28, head hash prefix `8a5b0b56dde3` (the script prints 12 hex characters) |
| Support summary | severity `high`, source `fallback` |
| "This wasn't me" | `SESSIONS_REVOKED`, `sessionsRevoked` 3. The pending token then got `401` code `UNAUTHENTICATED` |

Prometheus totals scraped from the app after the script finished:

| Series | Total |
| --- | --- |
| `ato_login_attempts_total` | 20 |
| `ato_stuffing_detected_total` | 5 |
| `ato_ratelimit_blocks_total` | 1 |
| `ato_stepup_issued_total` | 2 |
| `ato_sensitive_blocked_total` | 3 |
| `ato_sensitive_held_total` | 1 |
| `ato_scam_flagged_total` | 6 |
| `ato_risk_flagged_total` | 5 |
| `ato_audit_appended_total` | 32 |

`ato_sensitive_blocked_total` is 3 because the pending session is rejected in `SecurityConfig` before the marketplace methods run. The three counted blocks are the listing burst, the email change without step-up, and the price anomaly. `ato_audit_appended_total` is 32 because the revoke is appended after the verify call that reported 28 records. The score 140 is the sum of the five signal weights in `RiskScorer`.

## Grafana

The dashboard is provisioned from `monitoring/grafana/dashboards/ato-shield.json` (uid `atoshield`, refresh 5s, Prometheus datasource uid `prometheus`). There is no screenshot in the repo. The panels, in order, are:

1. Stat: `sum(ato_login_attempts_total)` titled "Login attempts".
2. Stat: `sum(ato_stuffing_detected_total)` titled "Stuffing detections".
3. Stat: `sum(ato_ratelimit_blocks_total)` titled "Rate-limit blocks".
4. Stat: `sum(ato_stepup_issued_total)` titled "Step-up challenges".
5. Stat: `sum(ato_sensitive_blocked_total)` titled "Sensitive actions blocked".
6. Stat: `sum(ato_scam_flagged_total)` titled "Scam flags".
7. Timeseries: login attempt rate by `result`.
8. Timeseries: rate-limit blocks by `scope`, plus stuffing detections by `heuristic`.
9. Timeseries: `ato_risk_decisions_total` by `decision`.
10. Timeseries: risk-score p95 from `ato_risk_score_bucket`.
11. Timeseries: step-up issued by method, and verified by method and result.
12. Timeseries: sensitive actions blocked and held, by `action`.
13. Timeseries: scam flags by `reason`.
14. Timeseries: `ato_audit_appended_total` and HIBP checks by result and source.
15. Timeseries: Kafka publish result, events consumed by topic, and `ato_risk_flagged_total` by source.

After the demo, the stat row should agree with the Prometheus table above (login attempts 20, stuffing 5, rate-limit blocks 1, step-up issued 2, sensitive blocked 3, scam flags 6), once Prometheus has scraped the app. Scrape interval is 5 seconds (`monitoring/prometheus.yml`).

## Tech stack

| Piece | Version in this repo |
| --- | --- |
| Kotlin | 1.9.25 |
| Spring Boot | 3.5.16 |
| Java | 21 |
| Spring Security | managed by Boot 3.5.16 (password hashing, stateless filter chain) |
| Postgres | 16-alpine in compose; Flyway 11 migration; Hibernate `ddl-auto=validate` |
| Redis | 7-alpine |
| Kafka | apache/kafka 3.8.1, KRaft, one broker |
| WebAuthn | webauthn4j-core 0.29.7 |
| Password hashing | Spring Security Argon2id plus a bcrypt verifier. Bouncy Castle `bcprov-jdk18on` 1.81 |
| Mail | Spring Mail to Mailpit v1.21 |
| Metrics | Micrometer Prometheus registry. Actuator exposes `health`, `info`, `prometheus` |
| Dashboards | Prometheus v2.55.1, Grafana 11.4.0 |
| Tests | JUnit 5, Testcontainers 1.21.4 (Boot-managed) |

Boot 3.5.16 is the last open-source 3.x release. Its dependency baseline does not accept Kotlin 2, which is why this project stays on 1.9.25.

## Project layout

```
src/main/kotlin/com/atoshield/
  api/            HTTP controllers and error JSON
  auth/           registration, login, sessions, Argon2
  account/        email hold, password revert, support recovery
  internal/       service credentials and short-lived tokens
  guard/          Redis counters
  policy/         pure delay, stuffing, risk, IBAN, price rules
  risk/           score a login and store it
  stepup/         email OTP and the fresh-step-up gate
  webauthn/       passkey ceremonies
  market/         listings, prices, IBAN hold
  audit/          hash chain
  notify/         Mailpit or the in-memory test sink
  ai/             prompts, heuristics, schema checks, LLM clients
  events/         Kafka producer and a counting consumer
  metrics/        Micrometer counters
  config/         properties, security, beans
  domain/         JPA entities and repositories
src/main/resources/db/migration/V1__init.sql
src/test/kotlin/com/atoshield/
  PolicyTests.kt PasswordTests.kt AiSafetyTests.kt DefenseIT.kt
scripts/demo.sh   scripts/demo.py
monitoring/       Prometheus scrape and the Grafana dashboard
docs/             this documentation
```

## Roadmap and limitations

- Spring Boot 4 is a separate upgrade. This tree stays on 3.5.16.
- GeoIP and IP reputation are stubs. They only classify `203.0.113.0/24`, `198.51.100.0/24`, `192.0.2.0/24`, `10.0.0.0/8`, and loopback. See `StubGeoIp` and `StubIpReputation`.
- HIBP defaults to a 13-password offline corpus that uses the same range parser as the remote client. `ato.hibp.mode=remote` calls `https://api.pwnedpasswords.com` with `Add-Padding: true`.
- The demo does not complete a browser passkey ceremony. The server verifies one when a client posts it. `ato.step-up.require-passkey-when-enrolled` defaults to false, so OTP stays available.
- A fresh step-up unlocks sensitive actions for `ato.step-up.fresh-window` (10 minutes). It is not bound to a single action name.
- The hash chain detects a changed row. It does not stop someone who can rewrite every row and every hash. The head hash is not anchored outside Postgres.
- The vehicle price floor is `ato.market.vehicle-floor-cents` (500000, €5,000), not a market index.
- Email OTP does not help if the attacker already reads the dealer's mailbox. The passkey path and the 24-hour IBAN hold are the controls that still apply.

Decision records for the main trade-offs are in [docs/adr/](docs/adr/).
