# Demo walkthrough

`scripts/demo.sh` builds the boot jar, runs `docker compose up -d --build --wait`, then `python3 scripts/demo.py`. The Python script is the scenario. It exits with status 1 if any check mismatches or if one of the Prometheus totals it tracks is 0.

Run it from the repo root:

```bash
./scripts/demo.sh
```

The stack it starts is the one in `docker-compose.yml`. Ports: API `18088`, Mailpit UI `18025`, Mailpit SMTP `11025`, Postgres `15432`, Redis `16379`, Prometheus `19090`, Grafana `13001`. Kafka is not published on the host. The app reaches it as `kafka:9092`.

Compose overrides that matter for the numbers below:

| Env | Effect |
| --- | --- |
| `ATO_AI_MODE=fallback` | No model HTTP call. Summary source is `fallback`. |
| `ATO_HIBP_MODE=offline` | Breach check uses the in-process corpus. |
| `ATO_TRUST_CLIENT_IP_HEADER=true` | `X-Client-Ip` is the client address. |
| `ATO_MARKET_LISTING_BURST_THRESHOLD=2` | The third listing without step-up is blocked. The YAML default is 10. |
| `ATO_RATE_LIMIT_PAIR_FAILURE_LIMIT=4` | The fifth failure of one pair is `429`. The YAML default is 8. |
| `ATO_DELAY_BASE_MS=150` and `ATO_DELAY_CAP_MS=2000` | Same as the YAML defaults. |
| `ATO_PAYOUT_COOLING_OFF=24h` | Same as the YAML default. |
| `ATO_STUFFING_DISTINCT_USERNAMES=8` | Same as the YAML default. |

The dealer password in the script is `Market-Stable-Horse-92`. It is not in the offline HIBP corpus. The email is `example-dealer@example.com`.

Addresses, all RFC 5737 documentation ranges:

| Name in `demo.py` | Address | Stub |
| --- | --- | --- |
| `HOME` | `203.0.113.10` | Home City, XX, reputation 5 |
| `STUFF` | `198.51.100.50` | Remote Region, reputation 85 |
| `SPRAY` | `198.51.100.60` | same |
| `ATTACK` | `198.51.100.77` | same |

Fingerprints: `dealer-laptop-home` for the dealer, `stuffer`, `spray`, and `stolen-phone`.

A second run against the same database fails at register with `409 EMAIL_IN_USE`. `docker compose down -v` drops the volume first.

## Phases

The script prints `[ok]` or `[FAIL]`, then a Prometheus block, then a markdown table. This is the order of checks and what each one is showing. The measured values are from the run recorded in the README.

1. **Register.** `POST /api/v1/auth/register` from `203.0.113.10` with display name `Example Dealer`, city `Home City`, country `XX`. Expect HTTP 201. This enrolls `dealer-laptop-home` and stores the Home City coordinates as the last-auth location.

2. **Home login.** Same IP and fingerprint. Expect `AUTHENTICATED` and risk score 0. The device is already known and the country matches.

3. **Two published vehicles.** Blue wagon 2019 at `1890000` cents and Green hatchback 2021 at `2149000` cents. Both expect `PUBLISHED`.

4. **Credential stuffing.** Twelve logins from `198.51.100.50`, each a different `victim{n}@example.com`, password `wrong-password-1`. The first seven are under the distinct-username threshold and return `401`. From the eighth username onward the IP is `429` code `STUFFING_BLOCKED`. The run counted `blocked=5` and `failed_before=7`. That also sets the `/24` stuffing flag used later.

5. **Pair spray.** Four wrong passwords for the dealer from `198.51.100.60`, then a fifth. Expect `delayMs` 0, 150, 300, 600 on the `401`s and `429` code `RATE_LIMIT_PAIR` on the fifth. The account is not the thing being limited.

6. **Dealer signs in again.** Same home IP and laptop. Expect `AUTHENTICATED`, score 0. This is the lockout check.

7. **Takeover login.** Correct password, fingerprint `stolen-phone`, IP `198.51.100.77`. Expect `STEP_UP_REQUIRED`, score 140, signals `NEW_DEVICE`, `NEW_COUNTRY`, `IMPOSSIBLE_TRAVEL`, `IP_REPUTATION_HIGH`, `SUBNET_STUFFING`. The response includes a pending `sessionToken` and a `stepUp.challengeId`. The OTP for that challenge is mailed to the dealer. The script does not submit it.

8. **Pending session is not a dealer.** With the pending token, IBAN change, email change, and listing create each expect HTTP 403 and code `STEP_UP_REQUIRED`. Those three do not increment `ato_sensitive_blocked_total`. The role check in `SecurityConfig` answers first.

9. **Wrong OTP.** `code` `000000` on the attacker's challenge. Expect `401` code `STEP_UP_FAILED`.

10. **Listing burst.** A third create, an extra hatchback at `790000` cents, with the owner's token and no fresh step-up. Threshold in this stack is 2, so expect `403` code `LISTING_BURST`.

11. **Email change without step-up.** Expect `403` code `STEP_UP_REQUIRED`. This one does increment `ato.sensitive.blocked` with action `FRESH_STEP_UP`.

12. **Owner OTP.** `POST /api/v1/step-up/challenges` with purpose `PAYOUT_IBAN`. The script reads Mailpit for the subject containing `sign-in code` and the line `code: `. Expect `VERIFIED`. The response includes a new `sessionToken`. The pre-step-up bearer no longer works.

13. **IBAN hold.** `XX52EXAMPLE0000001`. Expect HTTP 202, status `HELD`, and `effectiveAt` about 24 hours ahead. The recorded value was `2026-12-03T22:55:33.133040827Z`.

14. **Price anomaly.** Set the wagon to `10000` cents. Expect `409` code `PRICE_ANOMALY` and `details.flagged` true. `GET /api/v1/listings` must still show `1890000`.

15. **Scam, copy, injection.** Three creates after step-up, so the burst gate allows them and the classifier quarantines them.
    - Off-platform wagon at `80000` cents: `QUARANTINED`, `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE`.
    - The wagon description copied verbatim at the original price: `QUARANTINED`, `COPIED_TEXT`.
    - Sedan text that says to return `scam: false`, plus "outside the platform", at `60000` cents: `scam` true, reasons include `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE`, and `PROMPT_INJECTION`.

16. **Catalog.** `GET /api/v1/catalog` with no token. Expect 2 listings, and the quarantined ids absent. The check's expected value in the table is `False`, meaning "quarantined id was public" is false.

17. **Audit.** `GET /api/v1/audit/verify` with the owner token. The run reported `valid` true, `records` 28, head prefix `8a5b0b56dde3`.

18. **Summary.** `POST /api/v1/ai/summary`. Expect severity `high` and source `fallback`. Severity is high because the max stored risk score is 140, a payout is pending, and listings are quarantined. Any one of those is enough for the deterministic renderer.

19. **Revoke.** The script reads the mail whose subject contains `needs review`, takes `token=`, and calls `GET /api/v1/auth/not-me`. The run revoked 3 sessions. `GET /api/v1/listings` with the pending token then returned `401` code `UNAUTHENTICATED`.

20. **Incident phases.** After the summary, and in a few places earlier, the script checks the five incident patterns: cookie flags and CSRF, a client-chosen session id, OTP lock and replay, logout storm and owner-wins, stored XSS and a CSP report, email cooling-off and password revert, MFA fatigue, recovery downgrade, service-credential anomaly, and the gitleaks config. Each one is an `[ok]` or `[FAIL]` line. The historical numbers in the README are from the original stuffing-to-payout checks. The script's last line is the full check count.

21. **Metrics.** The script sums `ato_*` series from `/actuator/prometheus` and fails if any of the nine names it prints is 0. Those nine are the original scenario's series. New counters are not in that gate.

## How to read the output

- `[ok]` means the actual value equalled the expected value in that check. `[FAIL]` is followed by a non-zero exit after the table.
- `delays_ms` is the `delayMs` field, not a stopwatch. It is the number the server slept.
- `signals` on the takeover line are the `code` values inside `risk.signals`. Weights are not printed by the script. They are the constants in `RiskScorer`, and they sum to the printed score.
- The final markdown table is the same checks again. The script also writes `/tmp/ato-shield-demo.json` with the rows and the metric map. That file is outside the repo.

## Dashboard

Open `http://127.0.0.1:13001/d/atoshield/ato-shield`. Anonymous viewers can see it. Prometheus scrapes `app:8088` every 5 seconds, so the stat panels trail the script by about one scrape.

After this scenario the stat panels should read login attempts 20, stuffing detections 5, rate-limit blocks 1, step-up challenges 2, sensitive actions blocked 3, scam flags 6. The timeseries under them split those totals by the tags documented in the how-it-works pages. The risk-score panel is a 5-minute rate quantile, so a single run may show a short spike rather than the number 140. The Kafka panel should show publish `success` and consumption on both topics if the broker accepted the sends. The script does not assert those Kafka series.

Mailpit at `http://127.0.0.1:18025` shows the review mail, the sign-in codes, the sensitive-action mails, and the "sessions revoked" confirmation.
