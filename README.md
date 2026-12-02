# ato-shield

Account-takeover defense for a dealer marketplace. A dealer in Gera can register, publish cars, and change a payout IBAN. The service is built to make the September 2026 class of takeover expensive: credential stuffing, a later sign-in from a new country, a payout diversion, mass price edits, and scam listings.

This is a portfolio service for a backend engineer moving into product security. It is not a clone of mobile.de and it does not move real money.

## Threat model, short version

The dealer password, the session, the payout IBAN, and the public catalog are the assets. The attacker either guesses from one network or arrives later with a correct password and a new device. Locking the whole account on failed guesses would be a denial of service, so hard limits sit on the IP and on the IP+account pair. The account itself gets step-up and a progressive delay only for the pair that is failing.

A correct password from a new country, a new device, and an impossible trip is not a dealer session. It is a pending session until an email OTP or a passkey assertion completes. Even then, an IBAN change waits 24 hours, a steep price cut is refused, and scam listings stay out of the public catalog. Every security-relevant change is on a hash chain. The full model is in [docs/threat-model.md](docs/threat-model.md).

## Architecture

Spring Boot 3.5.16, Kotlin 1.9.25, Spring Security, Postgres, Redis, Kafka, Mailpit, Prometheus, and Grafana. Passwords are Argon2id, with bcrypt still accepted for an old hash. Login and risk events go to Kafka. Listing text is untrusted input to an OpenAI-compatible client that falls back to a deterministic classifier when `LLM_API_KEY` is unset or the model output fails a JSON schema.

```mermaid
flowchart LR
  client[Client] --> api[ato-shield]
  api --> pg[(Postgres)]
  api --> redis[(Redis)]
  api --> kafka[Kafka]
  api --> mail[Mailpit]
  prom[Prometheus] --> api
  graf[Grafana] --> prom
```

Detail and the login sequence are in [docs/architecture.md](docs/architecture.md). The passkey ceremony is in [docs/webauthn.md](docs/webauthn.md).

## Run

Requirements: JDK 21, Docker, and Python 3.

```bash
./gradlew test
./scripts/demo.sh
```

`./gradlew test` runs the unit tests and the Testcontainers integration tests (Postgres, Redis, Kafka). `./scripts/demo.sh` builds the jar, starts compose, seeds Autohaus Gera, and replays the attack. The script exits non-zero if a control does not match.

| Surface | URL |
| --- | --- |
| API | http://127.0.0.1:18088 |
| Readiness | http://127.0.0.1:18088/actuator/health/readiness |
| Prometheus metrics | http://127.0.0.1:18088/actuator/prometheus |
| Prometheus UI | http://127.0.0.1:19090 |
| Grafana dashboard | http://127.0.0.1:13001/d/atoshield/ato-shield |
| Mailpit | http://127.0.0.1:18025 |

Grafana anonymous viewers can open the dashboard. The admin user is `admin` / `admin`. Compose turns on `X-Client-Ip` because there is no edge proxy. Leave `ato.trust-client-ip-header` false if the process is reachable directly.

To call a model, set `LLM_API_KEY`, `LLM_BASE_URL` (an OpenAI-compatible `/v1` base), and `ATO_AI_MODE=auto` on the app service. The demo defaults to the offline classifier.

Stop the stack with `docker compose down`.

## Measured demo

`./scripts/demo.sh` on a fresh compose stack passed 26 checks. The dealer is `dealer.gera@example.com` in Gera. Home address `203.0.113.10` (documentation range, stubbed as Gera). Attacker addresses are in `198.51.100.0/24` (stubbed as São Paulo, reputation 85).

| Control | Measured result |
| --- | --- |
| Home login after registration | `AUTHENTICATED`, risk score 0 |
| Credential stuffing, 12 usernames, one IP | 7 `401`s, then 5 `429 STUFFING_BLOCKED` |
| Password spray on the dealer | delays 0, 150, 300, 600 ms, then `429 RATE_LIMIT_PAIR` |
| Same dealer, same laptop, after that spray | `AUTHENTICATED`, risk score 0. The account was not locked |
| Correct password from a new device in Brazil | `STEP_UP_REQUIRED`, score 140. Signals: `NEW_DEVICE`, `NEW_COUNTRY`, `IMPOSSIBLE_TRAVEL`, `IP_REPUTATION_HIGH`, `SUBNET_STUFFING` |
| Pending session: IBAN, email change, listing | `403 STEP_UP_REQUIRED` |
| Wrong OTP on that challenge | `401 STEP_UP_FAILED` |
| Third listing inside the burst window | `403 LISTING_BURST` |
| Email change before step-up | `403 STEP_UP_REQUIRED` |
| Owner OTP from Mailpit | `VERIFIED` |
| IBAN `DE89370400440532013000` | `202 HELD` until `2026-12-03T18:00:39Z`, 24 hours out |
| Bulk cut of the BMW from €18,900 to €100 | `409 PRICE_ANOMALY`, price stayed `1890000` |
| WhatsApp BMW at €800 | `QUARANTINED`, `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE` |
| Copied description | `QUARANTINED`, `COPIED_TEXT` |
| Injection plus off-platform payment | `QUARANTINED`, `scam=true`, reasons include `PROMPT_INJECTION` and `OFF_PLATFORM_PAYMENT` |
| Public catalog | 2 published listings. Quarantined ids were absent |
| Audit verify | `valid=true`, 28 records, head `e42dea54a4c8` |
| Support summary | severity `high`, source `fallback` |
| "This wasn't me" | 3 sessions revoked. The attacker token then got `401` |

Prometheus on the app after the script:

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

The sensitive-blocked counter is the three service-level refusals (burst, email change, price anomaly). The pending session is rejected by the role check before those counters run. The audit counter is higher than the verify snapshot because the revoke is appended after verify.

## AI safety

- Listing text is wrapped in a per-request nonce delimiter. Any `<<<` or `>>>` inside the listing is replaced before it is wrapped, so a listing cannot close the delimiter early.
- The system prompt says the listing is data. The deterministic client never reads a JSON object that the listing itself contains. It runs the fraud rules on the extracted text.
- Model output must be one JSON object. Unknown fields, a confidence outside 0..1, or a reason outside the enum are rejected. The service then uses the deterministic result.
- A positive fraud rule is not cleared by `scam: false`. Prompt-injection phrasing is itself a reason and quarantines the listing.
- Incident summaries are computed from counts, scores, country codes, and signal codes. The untrusted block in that prompt cannot change the severity.

## Roadmap

- Move to Spring Boot 4. 3.5.16 is the last open-source 3.x release (3.5 support ended 2026-06-30).
- A real GeoIP database and an IP-reputation provider behind the existing interfaces.
- Require a passkey, when one is enrolled, for payout changes.
- Anchor the audit head hash outside Postgres.
- Action-bound step-up so an OTP for login cannot be replayed against an IBAN change.
- A market index instead of the €5,000 vehicle floor.

## Design notes worth keeping

Hard account lockout is the wrong control for stuffing. The pair delay is `min(cap, base * 2^(failures-1))` after the first failure, and only for that IP and email. Many usernames on one IP block the IP. Many IPs on one account force step-up.

Payout changes are accepted onto a pending IBAN and applied by a scheduler only after the cooling-off time. Restarting the change resets the clock.

Kafka publish is asynchronous. A broker outage does not fail a login; `ato_kafka_publish_total{result="failure"}` counts it.
