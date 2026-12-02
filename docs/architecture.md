# Architecture

ato-shield is one Spring Boot 3.5.16 process. Kotlin 1.9.25 is the last line Spring Boot 3.5 will manage. Postgres holds dealers, sessions, listings, and the audit chain. Redis holds rate, stuffing, and listing-burst counters. Kafka carries login and risk events. Mailpit receives owner mail. Prometheus scrapes Micrometer and Grafana reads Prometheus.

```mermaid
flowchart LR
  dealer[Dealer or attacker]
  app[ato-shield API]
  pg[(Postgres)]
  redis[(Redis)]
  kafka[Kafka]
  mail[Mailpit]
  prom[Prometheus]
  graf[Grafana]
  llm[OpenAI-compatible API]

  dealer -->|HTTPS JSON| app
  app --> pg
  app --> redis
  app --> kafka
  app --> mail
  app -.->|only if LLM_API_KEY is set| llm
  prom --> app
  graf --> prom
```

## Login path

```mermaid
sequenceDiagram
  participant C as Client
  participant A as AuthService
  participant R as Redis
  participant P as Postgres
  participant K as Kafka
  participant M as Mail

  C->>A: POST /api/v1/auth/login
  A->>R: IP, pair, and account counters
  alt IP or pair over limit, or stuffing heuristic
    A->>K: login.failed
    A-->>C: 429, account not locked
  else password mismatch
    A->>R: record pair failure
    A->>P: audit LOGIN_FAILED
    A-->>C: 401 plus delayMs
  else password matches
    A->>A: risk score
    A->>P: session and audit
    alt score under 30
      A->>K: login.succeeded
      A-->>C: AUTHENTICATED
    else step-up
      A->>M: OTP and review mail
      A->>K: login.step_up_required and maybe risk.flagged
      A-->>C: STEP_UP_REQUIRED, pending token
    end
  end
```

A pending session is `ROLE_PENDING`. Payout, listings, email, and password routes require `ROLE_DEALER`. A dealer session still needs `step_up_until` in the future before an IBAN change, a bulk price edit, a password change, or passkey enrollment. An ordinary low-risk login does not set that timestamp. Only a completed OTP or passkey assertion does.

## Modules

| Package | Responsibility |
| --- | --- |
| `guard` | Redis counters and stuffing snapshot. |
| `policy` | Pure delay, rate, stuffing, risk, IBAN, and price rules. |
| `hibp` | k-anonymity parser, remote client, offline corpus. |
| `risk` | Stub GeoIP, stub reputation, score persistence. |
| `stepup` | OTP issue and verify, fresh-step-up gate. |
| `webauthn` | Registration and assertion options, webauthn4j verify. |
| `market` | Listings, quarantine, payout hold, burst gate. |
| `audit` | Locked append and chain verify. |
| `ai` | Prompt builder, schema validator, deterministic fallback, optional remote client. |
| `events` | Kafka producer and a consumer that only counts deliveries. |

## Data

Flyway migration `V1__init.sql` creates the tables. Hibernate validates the schema and does not alter it.

The audit payload is the exact string that was hashed. `GET /api/v1/audit` returns the caller's rows. `GET /api/v1/audit/verify` walks the global chain and returns `valid`, `records`, `headHash`, and `brokenAt`. It does not return other dealers' payloads.

## Trust boundaries

- The browser is untrusted. Session tokens are bearer tokens, so cookie CSRF is disabled on purpose.
- `X-Client-Ip` is untrusted unless `ato.trust-client-ip-header` is true. Compose sets it for the demo. A real deployment should set the header at the edge and then turn the flag on, or leave the flag off and use the socket address.
- Listing text, and any free text that might reach a model, is untrusted. Facts for incident summaries are codes and counts produced by the service.
- Kafka is an availability dependency, not a security boundary. Publish failures are logged and counted.

## Demo topology

Compose publishes the API on `18088`, Mailpit on `18025`, Prometheus on `19090`, and Grafana on `13001`. Kafka is only reachable as `kafka:9092` inside the network, which is the advertised listener the app uses.
