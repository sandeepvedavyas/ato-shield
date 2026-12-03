# Test results

Recorded from the commit that added the incident controls, `5e364f347ce424a4fa4ab10e48fecc309e26797d`, on branch `cursor/incident-scenarios-bbd9`.

| | |
| --- | --- |
| Date | 2026-12-03, host clock starting `00:21:00Z` for the build and `00:22:41Z` for the demo |
| Host | Ubuntu 24.04.5 LTS, kernel 6.12.113+ |
| JDK | OpenJDK 21.0.13.0.3 (21.0.13+1-1-24.04.1-Ubuntu) |
| Gradle | 8.14.3 (`./gradlew`) |
| Kotlin / Spring Boot | 1.9.25 / 3.5.16, as pinned in `build.gradle.kts` |
| Docker | 29.1.3 |
| Compose | 2.40.3 |
| Python | 3.12.3 |
| Testcontainers | 1.21.4, images `postgres:16-alpine`, `redis:7-alpine`, `apache/kafka-native:3.8.1` |

The service clock inside the demo log is a few minutes ahead of the host clock above. The pass/fail lines are from the host run; the timestamps inside API bodies are whatever that JVM returned.

## Totals

| Run | Result |
| --- | --- |
| `./gradlew clean build` | Exit 0. Wall clock 41 seconds. 9 tasks executed, none skipped as up to date. |
| JUnit | **26 tests, 0 failed, 0 errors, 0 skipped.** No retries. |
| `./scripts/demo.sh` | Exit 0. **65 checks passed, 0 failed.** Wall clock about 34 seconds after a `docker compose down -v`. |

Nothing was flaky on these runs. One earlier `./scripts/demo.sh` against a Postgres volume left by a previous demo returned `409 EMAIL_IN_USE` on register and was not kept. The file [demo-output.txt](demo-output.txt) is the clean run only.

## JUnit by class

| Class | Tests | Failed | Skipped | Time (s) |
| --- | ---: | ---: | ---: | ---: |
| `AiSafetyTests` | 4 | 0 | 0 | 0.356 |
| `DefenseIT` | 5 | 0 | 0 | 4.129 |
| `IncidentPolicyTests` | 5 | 0 | 0 | 0.004 |
| `PasswordTests` | 2 | 0 | 0 | 0.158 |
| `PolicyTests` | 10 | 0 | 0 | 0.029 |
| **Total** | **26** | **0** | **0** | **4.676** |

Every test name and its JUnit time is in [junit-summary.md](junit-summary.md). Raw XML is in [junit-xml/](junit-xml/). The HTML report is [junit-html/index.html](junit-html/index.html). The Gradle console is [gradle-build.txt](gradle-build.txt).

The archived `DefenseIT` log includes the line Spring Security prints at startup, `Using generated security password`, followed by a random value for the unused default account. This service never uses that account. `.gitleaks.toml` allowlists `docs/test-results/junit-xml/` and `docs/test-results/junit-html/` so that log line does not fail the secret scan. `demo-output.txt` and the rest of the tree stay in the scan.

`DefenseIT` is the only class that starts Postgres, Redis, and Kafka. Its suite time does not include most of the container boot, which is in the Gradle log.

## Demo checks by scenario

All 65 lines in [demo-output.txt](demo-output.txt) are `[ok]`. Grouped:

| Scenario | Checks | Result |
| --- | ---: | --- |
| Register, home login, publish two listings | 4 | pass |
| Credential stuffing, pair spray, dealer still signs in | 3 | pass |
| New-country login held at step-up (IBAN, email, listing) | 4 | pass |
| MFA bypass: wrong OTP, lock, replay, lock mail, fatigue, fatigue mail, cookie flags, CSRF, client session ignored | 9 | pass |
| Logout storm and owner-wins | 4 | pass |
| Listing burst and email change before step-up | 2 | pass |
| Owner OTP, IBAN hold, price anomaly, price unchanged | 4 | pass |
| Scam, copied text, prompt injection, catalog | 4 | pass |
| Stored XSS, CSP nonce, CSP report quarantine | 4 | pass |
| Audit chain and incident summary | 2 | pass |
| Credential lockout: purpose re-challenge, email hold, pending address rejected, email revert, password change, old password rejected, password revert, password works again, recovery accepted, downgrade blocked, support verification | 11 | pass |
| "This wasn't me" and attacker session dead | 2 | pass |
| Leaked service credential: token, scope denial, audit verify, secret scan, IP deny, bound key still works, anomaly, revoke, gitleaks config | 9 | pass |

The stat row on Grafana after that demo, scraped from the same stack, read login attempts 25, stuffing detections 5, rate-limit blocks 1, step-up challenges 8, sensitive actions blocked 4, scam flags 8. The risk-score panel had no buckets in the short window, so it rendered "No data". Screenshot: [grafana-dashboard.png](grafana-dashboard.png).

![Grafana after the demo](grafana-dashboard.png)
