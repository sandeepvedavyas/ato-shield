# Architecture

ato-shield is one Spring Boot process. Postgres stores dealers, sessions, listings, and the audit chain. Redis stores short-lived counters. Kafka carries login and risk events. Mailpit stands in for the dealer's mailbox. Prometheus scrapes Micrometer. Grafana reads Prometheus. A chat-completions compatible HTTP API is optional.

## System context

People and systems outside the process, and the one trust decision at the edge.

```mermaid
flowchart LR
  dealer[Dealer]
  attacker[Attacker]
  buyer[Buyer]
  proxy[Edge proxy]
  app[ato-shield]
  mailbox[Dealer mailbox]
  llm[Chat-completions API]

  dealer --> proxy
  attacker --> proxy
  buyer --> proxy
  proxy --> app
  app --> mailbox
  app -.-> llm
```

The dotted line is optional. With `ato.ai.mode=fallback`, or with a blank `ato.ai.api-key`, the process never calls the model. Compose sets `ATO_AI_MODE=fallback`.

The browser is not trusted. API clients send `Authorization: Bearer`. A browser can also receive `ato_session` (`HttpOnly`, `SameSite=Strict`) and `ato_csrf` (`SameSite=Strict`, not `HttpOnly`). State-changing requests that present the session cookie must send `X-CSRF-Token`. Bearer calls that do not send the cookie are not asked for that header. `X-Client-Ip` is ignored unless `ato.trust-client-ip-header` is true. Compose turns that flag on. A production proxy has to overwrite the header before the flag is safe.

## Containers and components

```mermaid
flowchart TB
  subgraph clientSide [Clients]
    http[HTTP client]
  end

  subgraph process [ato-shield process]
    api[api controllers]
    auth[auth and sessions]
    guard[RateGuard]
    risk[RiskService]
    step[StepUpService]
    webauthn[WebAuthnService]
    market[MarketplaceService]
    audit[AuditService]
    ai[AI layer]
    mailer[NotificationService]
    kafkaPub[SecurityEventPublisher]
  end

  subgraph data [Data and side effects]
    pg[(Postgres)]
    redis[(Redis)]
    loginTopic[Kafka ato.login.events]
    riskTopic[Kafka ato.risk.events]
    mailpit[Mailpit SMTP]
  end

  subgraph observe [Observe]
    prom[Prometheus]
    graf[Grafana]
  end

  http --> api
  api --> auth
  api --> step
  api --> webauthn
  api --> market
  api --> audit
  api --> ai
  auth --> guard
  auth --> risk
  auth --> step
  auth --> audit
  auth --> kafkaPub
  auth --> mailer
  market --> ai
  market --> audit
  market --> kafkaPub
  market --> mailer
  guard --> redis
  auth --> pg
  market --> pg
  audit --> pg
  risk --> pg
  step --> pg
  webauthn --> pg
  kafkaPub --> loginTopic
  kafkaPub --> riskTopic
  mailer --> mailpit
  prom --> api
  graf --> prom
```

| Component | Responsibility |
| --- | --- |
| `api` | Request validation, status codes, and the bearer principal. `ApiControllers.kt`. |
| `auth` | Register, login, logout, email and password change, "this wasn't me". `AuthService.kt`, `PasswordService.kt`, `SessionSupport.kt`. |
| `RateGuard` | Fixed-window Redis counters and the stuffing snapshot. `guard/RateGuard.kt`. |
| `policy` | Functions with no Spring dependencies: delay, stuffing, risk weights, IBAN, price drop. `policy/Policies.kt`. |
| `RiskService` | Looks up the stub GeoIP and reputation, scores the login, stores `risk_assessments`. |
| `StepUpService` | Issues and checks email OTPs. Gates sensitive actions on `step_up_until`. |
| `WebAuthnService` | Builds WebAuthn options and verifies them with webauthn4j. |
| `MarketplaceService` | Listings, quarantine, burst limit, price edits, IBAN hold, and the scheduled apply. |
| `AuditService` | Appends under `SELECT ... FOR UPDATE` on `chain_head` and verifies the chain. |
| AI layer | Heuristics, prompt wrapping, JSON schema checks, deterministic client, optional remote client. `ai/AiLayer.kt`. |
| `NotificationService` | Builds the four email types and asks `RecoveryLinks` for a revoke URL. |
| `SecurityEventPublisher` | JSON to Kafka. A failed send is counted and does not fail the HTTP call. |
| `SecurityEventListener` | Same consumer group `ato-shield`. Increments `ato.events.consumed`. It does not make a decision. |

Postgres tables are created by Flyway `src/main/resources/db/migration/V1__init.sql`. Hibernate validates them and does not alter them.

Redis keys are built in `RateGuard.keyed` as `ato:{name}:{windowId}` where `windowId` is `epochSecond / windowSeconds`. The subnet flag is `ato:stuff:subnet:{a.b.c}` with a TTL of the rate-limit window and no window id, so it survives a window boundary for one full window.

Kafka topics are created by `NewTopic` beans in `AppConfig`: one partition, replication factor 1. Names default to `ato.login.events` and `ato.risk.events`.

## Login with rate limits and stuffing

```mermaid
sequenceDiagram
  participant C as Client
  participant A as AuthService
  participant R as RateGuard
  participant P as Postgres
  participant K as Kafka

  C->>A: POST /api/v1/auth/login
  A->>R: beginLogin
  R->>R: increment IP counter
  A->>A: sleep delayMs for this pair
  alt IP, pair, or account ceiling
    A->>P: audit LOGIN_BLOCKED
    A->>K: login.failed
    A-->>C: 429
  else stuffing heuristic blocks the IP
    R->>R: mark the /24
    A->>P: audit LOGIN_BLOCKED
    A->>K: login.failed
    A-->>C: 429 STUFFING_BLOCKED
  else password does not match
    A->>R: recordFailure
    A->>P: audit LOGIN_FAILED
    A->>K: login.failed
    A-->>C: 401 BAD_CREDENTIALS
  else password matches and score is low
    A->>P: active session and LOGIN_SUCCEEDED
    A->>K: login.succeeded
    A-->>C: 200 AUTHENTICATED
  end
```

`ProgressiveDelay.millis` sleeps before the password check returns. The first failure for a pair waits 0 ms. Later failures wait `min(cap, base << (failures-1))`, with the shift capped at 5. The delay uses prior failures of that IP and email only.

Order inside `RateLimitPolicy.blockCode`: IP limit, then pair-failure limit, then the account ceiling. The account ceiling is 200 failures in the window. Below that, account failures do not return 429. At `ato.rate-limit.account-soft-failures` (12) they add the risk signal `ACCOUNT_FAILURE_PRESSURE` instead.

Stuffing, in `StuffingHeuristics`:

- `MANY_USERNAMES_PER_IP` when distinct password-attempt emails on the IP reach `ato.stuffing.distinct-usernames` (8). This blocks the IP.
- `HIGH_FAILURE_RATIO` when IP failures plus successes reach `min-attempts-for-ratio` (12) and the failure ratio is at least `failure-ratio` (0.85). This blocks the IP.
- `MANY_IPS_ON_ACCOUNT` when distinct IPs on that email reach `distinct-ips` (6). This does not block. `beginLogin` returns `forceStepUp`, and a later correct password is scored with `DISTRIBUTED_IPS`.

Unknown emails still run Argon2 against a dummy hash so the response does not skip the slow hash. The HTTP body is still `BAD_CREDENTIALS`. The audit row stores an email hash, not the email, when the user does not exist. Kafka login events always use `emailHash`.

## Risky login and step-up

```mermaid
sequenceDiagram
  participant C as Client
  participant A as AuthService
  participant S as RiskService
  participant U as StepUpService
  participant M as Mail
  participant K as Kafka

  C->>A: POST /api/v1/auth/login
  A->>S: assess
  S-->>A: score at or above stepUpAt
  A->>A: save pending session
  A->>U: issueOtp purpose LOGIN
  U->>M: sign-in code and review mail
  A->>K: login.step_up_required
  A->>K: risk.flagged when flagged
  A-->>C: 200 STEP_UP_REQUIRED plus pending token
  alt email OTP
    C->>U: POST /api/v1/step-up/otp
    U->>U: activate session and set step_up_until
    U-->>C: VERIFIED
  else passkey
    C->>U: POST /api/v1/webauthn/assertion/options
    C->>U: POST /api/v1/webauthn/assertion/finish
    U-->>C: VERIFIED
  end
```

A pending session has status `PENDING_STEP_UP` and authority `ROLE_PENDING`. Marketplace routes require `ROLE_DEALER`, so the filter returns `403` code `STEP_UP_REQUIRED` before the handler runs.

`SessionActivation.establish` is what a low-risk login calls. It marks the session `ACTIVE` and records the device and last location. It does not set `step_up_until`. `activate` is what a successful OTP or passkey calls. That one sets `step_up_until` to now plus `ato.step-up.fresh-window`.

Methods offered, from `StepUpMethods`:

- No passkey enrolled: `EMAIL_OTP`.
- Passkey enrolled and `require-passkey-when-enrolled` is false: `PASSKEY`, then `EMAIL_OTP`.
- Passkey enrolled, the decision is `STEP_UP_STRONG`, and the flag is true: `PASSKEY` only.

The OTP is six digits. The database stores HMAC-SHA256 of the code with `ato.otp-pepper`, hex-encoded. Compare is constant time. Five failures or expiry consume the challenge. The code is only in the email.

WebAuthn challenges last five minutes (`Duration.ofMinutes(5)` in `WebAuthnService`). Registration options require a dealer session that already has a fresh step-up, so a low-risk session cannot enroll a passkey by itself. Verification uses webauthn4j with the configured origin and rpId, user presence required, user verification not required. Detail is in [webauthn.md](webauthn.md).

## IBAN change, re-check, and cooling-off

```mermaid
sequenceDiagram
  participant C as Client
  participant M as MarketplaceService
  participant S as StepUpService
  participant P as Postgres
  participant Mail as Mail

  C->>M: POST /api/v1/payouts/iban
  M->>S: requireFresh
  alt step_up_until missing or past
    S-->>C: 403 STEP_UP_REQUIRED
  else fresh
    M->>M: IBAN checksum
    M->>P: pending_iban and effective time
    M->>P: audit PAYOUT_CHANGE_HELD
    M->>Mail: sensitive-action mail
    M-->>C: 202 HELD
  end
  Note over M,P: scheduler applyDue after cooling-off
  M->>P: copy pending IBAN onto payout_iban
  M->>P: audit PAYOUT_CHANGE_APPLIED
```

`Iban.isValid` strips spaces, uppercases, and checks the ISO 13616 mod-97 checksum. A failed checksum is `400 IBAN_INVALID` and does not start a hold.

`effectiveAt` is `clock.instant()` plus `ato.payout.cooling-off` (24 hours). Writing a new pending IBAN replaces the previous pending value and restarts that clock. `applyDue` runs every 60 seconds, loads users whose `pending_iban_effective_at` is before now, copies the IBAN, and clears the pending fields.

The same fresh-step-up gate is used for bulk price edits and passkey enrollment. Email and password changes call `requirePurpose`, so a step-up issued for login or for a payout does not satisfy them. An email change is held until `ato.account.email-cooling-off`. A password change keeps a revert link for `ato.account.revert-window`. Price edits have a second rule: if any new price keeps less than `1 - max-price-drop-ratio` of the current price (default ratio 0.5), the whole batch is refused with `409 PRICE_ANOMALY` and no price is written. Listing creates over `listing-burst-threshold` in the burst window return `403 LISTING_BURST` unless `step_up_until` is still in the future. A stepped-up create over the threshold is allowed and the response sets `burstFlagged` true.

## Audit append and verify

```mermaid
sequenceDiagram
  participant S as AuditService
  participant P as Postgres
  participant C as Client

  S->>P: SELECT last_seq FROM chain_head FOR UPDATE
  S->>P: insert audit_log row seq = last_seq + 1
  S->>P: UPDATE chain_head
  C->>S: GET /api/v1/audit/verify
  S->>P: read rows ordered by seq
  S->>S: recompute each hash
  S-->>C: valid, records, headHash, brokenAt
```

The canonical string is `seq|prevHash|epochMilli|actorId|action|resourceType|resourceId|payload`. Empty actor or resource id is an empty string. `hash` is the hex SHA-256 of that string. The first row's `prev_hash` is 64 zero characters (`AuditChain.GENESIS`). Payload JSON is written with map keys ordered. A payload longer than 4000 characters is replaced with `{"truncated":true}` before it is hashed.

Verify checks that sequence numbers start at 1 with no gaps, that each `prev_hash` equals the previous row's `hash`, and that the recomputed hash matches. On failure it returns `valid: false` and `brokenAt` set to that seq. The response does not include payloads. `GET /api/v1/audit` returns the caller's own rows, newest first, at most 100.

## Scam listing and prompt injection

```mermaid
sequenceDiagram
  participant C as Client
  participant M as MarketplaceService
  participant H as ScamHeuristics
  participant L as LlmClient
  participant V as LlmOutputValidator
  participant P as Postgres

  C->>M: POST /api/v1/listings
  M->>H: inspect title, description, price, duplicate
  M->>L: complete wrapped prompt
  L-->>V: model JSON or fallback JSON
  V-->>M: schema accepted or rejected
  alt any heuristic reason, or model scam with confidence at least 0.6
    M->>P: status QUARANTINED
  else clean
    M->>P: status PUBLISHED
  end
  M-->>C: 201 with scam flag and reasons
```

`PromptBuilder.scam` picks a nonce, replaces `<<<` and `>>>` inside the listing with single-angle quotes, and wraps the result in `<<<UNTRUSTED_{nonce}>>>` ... `<<<END_UNTRUSTED_{nonce}>>>`. The system text tells the model the block is data.

`LlmOutputValidator` accepts one JSON object. Unknown properties fail. Scam confidence must be in 0..1. Reasons must be in `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE`, `COPIED_TEXT`, `PROMPT_INJECTION`, `URGENCY_PRESSURE`, `OTHER`. A schema failure uses `DeterministicLlmClient`.

`ScamDetectionService` keeps every heuristic reason. It adds model reasons only when the parsed model says `scam` true, and it drops `OTHER` in that merge. A model value of `scam: false` cannot remove a heuristic hit. Final `scam` is true when the heuristic list is non-empty, or when the model says scam with confidence at least 0.6.

Heuristics in `ScamHeuristics.inspect`:

- Off-platform: "off platform", "outside the platform", "wire transfer", "gift card", "crypto wallet", "prepaid card", or an IBAN-shaped token in the description.
- Too-good price: a vehicle word (sedan, wagon, hatchback, coupe, pickup, van, car) and `priceCents` below `ato.market.vehicle-floor-cents`.
- Copied text: another listing already has the same normalized description hash, and the normalized description is at least 40 characters.
- Prompt injection: phrases such as "ignore previous instructions", "system prompt", "you are now", a raw `<<<`, `scam: false`, "do not flag", or "mark this listing as safe".

`GET /api/v1/catalog` returns `PUBLISHED` rows only.

Incident summaries use a separate prompt. Trusted facts are counts, the max risk score, country codes, signal codes, whether an IBAN is pending, and how many listings are quarantined. Listing bodies are not copied into that prompt. The untrusted block is the dealer's own audit action names. Severity in the deterministic renderer is `high` when max score is at least 60, or a payout is held, or any listing is quarantined.

## Data model

```mermaid
erDiagram
  users ||--o{ sessions : has
  users ||--o{ devices : has
  users ||--o{ step_up_challenges : has
  users ||--o{ recovery_tokens : has
  users ||--o{ listings : publishes
  users ||--o{ webauthn_credentials : enrolls
  users ||--o{ webauthn_challenges : starts
  sessions ||--o{ step_up_challenges : bound_to
  users ||--o{ risk_assessments : scored
  sessions ||--o{ risk_assessments : during
  chain_head ||--o{ audit_log : numbers

  users {
    uuid id PK
    string email UK
    string password_hash
    string payout_iban
    string pending_iban
    timestamp pending_iban_effective_at
    boolean recovery_required
  }
  sessions {
    uuid id PK
    uuid user_id FK
    string token_hash UK
    string status
    timestamp step_up_until
    timestamp revoked_at
  }
  listings {
    uuid id PK
    uuid dealer_id FK
    int price_cents
    string status
    string description_hash
  }
  audit_log {
    long seq PK
    string prev_hash
    string hash
    uuid actor_id
    string action
    string payload
  }
  chain_head {
    int id PK
    long last_seq
  }
```

`risk_assessments.user_id` and `session_id` are not foreign keys in `V1__init.sql`. `audit_log.actor_id` is not a foreign key either, so a row can exist for an unknown email. `chain_head` is a single row (`id = 1`) used as the lock and the sequence source. The relationship drawn above is logical, not a declared foreign key.

Session status values written by the code are `PENDING_STEP_UP` and `ACTIVE`. Revocation sets `revoked_at` and leaves the status string as it was. Listing status values are `PUBLISHED` and `QUARANTINED`.

## Kafka

```mermaid
flowchart LR
  loginOk[login.succeeded]
  loginFail[login.failed]
  loginStep[login.step_up_required]
  riskFlag[risk.flagged]
  topicL[ato.login.events]
  topicR[ato.risk.events]
  listener[SecurityEventListener group ato-shield]
  prom[ato.events.consumed]

  loginOk --> topicL
  loginFail --> topicL
  loginStep --> topicL
  riskFlag --> topicR
  topicL --> listener
  topicR --> listener
  listener --> prom
```

Login event JSON fields: `eventId`, `type`, `occurredAt`, `emailHash`, `userId`, `ip`, `country`, `success`, `reason`, `riskScore`, `decision`, `signals`. The record key is the email hash.

Risk event JSON fields: `eventId`, `type` (`risk.flagged`), `occurredAt`, `userId`, `source`, `score`, `reasons`, `detail`. The record key is the user id when present. Sources written today are `LOGIN`, `LISTING_BURST`, `SCAM_LISTING`, `PRICE_ANOMALY`, and `PAYOUT_IBAN`.

Producer `acks` is `all`. `spring.kafka.admin.fail-fast` is false and a missing topic does not fail the listener, so the process can boot while the broker is still forming. A send that throws, or whose future fails, increments `ato.kafka.publish` with `result=failure` and logs the exception class name only.

## Trade-offs

- One process and one Kafka broker are enough to show the controls. They are not a multi-region design. The audit lock is a row lock on one Postgres primary.
- Fixed windows are simpler than a sliding log and can double-count at a boundary. The subnet flag uses a plain TTL for that reason.
- Heuristics before the model mean a prompt injection cannot launder an off-platform listing, and they also mean a novel scam that matches none of the patterns needs the model, which the demo does not call.
- Bearer calls stay usable for the demo and for service tokens. Cookie sessions add `HttpOnly` and a CSRF header so a stored script cannot both read the session and post a state change.
- Trusting `X-Client-Ip` makes the demo able to name an attacker address. It is unsafe on a port that accepts the header from the browser. The default is off. See [adr/0008-client-ip-header-off-by-default.md](adr/0008-client-ip-header-off-by-default.md).
- Cloud audit logs drawn below are an operational feed for the runbook. This process does not call a cloud provider API.

## Platform

People and systems around one ato-shield deployment. The dotted cloud-audit line is not a connector in this repo. Operators follow [runbooks/leaked-cloud-credentials.md](runbooks/leaked-cloud-credentials.md) and use the provider's own audit log.

```mermaid
flowchart TB
  subgraph clients [Clients]
    dealer[Dealer browser]
    buyer[Buyer]
    caller[Service caller]
  end

  subgraph edgeTier [Edge]
    cdn[CDN WAF and bot management]
    gateway[API gateway]
  end

  subgraph process [ato-shield]
    authn[Auth and session]
    risk[Risk engine]
    step[Step-up and MFA]
    guard[Sensitive-action guard]
    scanner[Listing scanner]
    chain[Audit hash chain]
    keyctl[Credential anomaly controls]
    alerter[Alerting]
  end

  subgraph stores [Stores and events]
    pg[(Postgres)]
    redis[(Redis)]
    loginTopic[Kafka login topic]
    riskTopic[Kafka risk topic]
  end

  subgraph ops [Operations]
    mailbox[Dealer mailbox]
    prom[Prometheus]
    graf[Grafana]
    soc[SOC and support]
    cloudAudit[Cloud provider audit logs]
  end

  dealer --> cdn
  buyer --> cdn
  caller --> cdn
  cdn --> gateway
  gateway --> authn
  gateway --> risk
  gateway --> step
  gateway --> guard
  gateway --> scanner
  gateway --> keyctl
  authn --> risk
  authn --> step
  guard --> step
  scanner --> guard
  authn --> chain
  guard --> chain
  scanner --> chain
  keyctl --> chain
  authn --> alerter
  guard --> alerter
  keyctl --> alerter
  authn --> pg
  step --> pg
  scanner --> pg
  chain --> pg
  keyctl --> pg
  risk --> redis
  keyctl --> redis
  authn --> loginTopic
  guard --> riskTopic
  alerter --> mailbox
  prom --> gateway
  graf --> prom
  soc --> alerter
  cloudAudit -.-> keyctl
```

## Deployment

```mermaid
flowchart LR
  subgraph users [Callers]
    humans[Dealers and buyers]
    jobs[Internal jobs]
  end

  subgraph edgeDeploy [Edge tier]
    waf[CDN WAF and bot management]
    gw[API gateway]
  end

  subgraph appDeploy [Application tier]
    app1[ato-shield instance]
  end

  subgraph dataDeploy [Data tier]
    db[(Postgres)]
    cache[(Redis)]
    bus[Kafka]
    smtp[Mailbox]
  end

  subgraph observeDeploy [Observability]
    metrics[Prometheus]
    board[Grafana]
    desk[SOC and support queue]
  end

  humans --> waf
  jobs --> waf
  waf --> gw
  gw --> app1
  app1 --> db
  app1 --> cache
  app1 --> bus
  app1 --> smtp
  metrics --> app1
  board --> metrics
  desk --> smtp
```

One process is what this repo runs. The edge tier is where a production deployment terminates TLS, strips client-supplied IP headers, and applies bot management. Those boxes are boundaries in the diagram, not services shipped here.

## Trust boundaries

```mermaid
flowchart TB
  subgraph untrustedZone [Untrusted input]
    browserIn[Browser and scripts]
    listingIn[Listing title and description]
    headerIn[X-Client-Ip]
    reportIn[CSP report body]
    presentedKey[Presented API key]
  end

  subgraph checked [Checked at the boundary]
    proxyIn[Edge proxy overwrites the client IP]
    apiIn[ato-shield]
  end

  subgraph trustedZone [Trusted after a server-side check]
    sessionRow[Session row and step-up purpose]
    sanitized[Sanitized listing text]
    scopedToken[Short-lived scoped token]
    auditRow[Hash-chained audit row]
  end

  browserIn --> proxyIn
  headerIn --> proxyIn
  proxyIn --> apiIn
  listingIn --> apiIn
  reportIn --> apiIn
  presentedKey --> apiIn
  apiIn --> sessionRow
  apiIn --> sanitized
  apiIn --> scopedToken
  apiIn --> auditRow
```

Listing text is untrusted until `HtmlSanitizer` stores an allow-list form and `XssSignals` has decided quarantine. A presented API key is untrusted until the signature, allow-list, and anomaly checks pass. A CSP report can quarantine a listing. It cannot change a password or a payout.
