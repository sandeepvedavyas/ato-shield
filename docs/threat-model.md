# Threat model

ato-shield defends a seller account on a large online marketplace. The motivating pattern is a credential-stuffing-to-payout-fraud attack scenario: a seller login is taken over and then used to abuse the marketplace. This document does not name a person, cite a police report, or state a loss amount. It models the pattern the code actually implements controls for.

## Assets

| Asset | Why it matters | Where the code keeps it |
| --- | --- | --- |
| Dealer password | Unlocks the account | `users.password_hash`. Argon2id for new hashes. Never logged. Not placed on Kafka. |
| Session token | Acts as the dealer until expiry or revoke | Only the SHA-256 in `sessions.token_hash`. The raw token is returned once. |
| Payout IBAN | Diverts sale proceeds | `users.payout_iban`, plus `pending_iban` and `pending_iban_effective_at`. |
| Listings and prices | Public catalog under a vetted dealer name | `listings`. Public reads go through `GET /api/v1/catalog`, which filters `PUBLISHED`. |
| Mailbox | Receives the OTP and the revoke link | Outside this service. Mailpit is the demo stand-in. |
| Step-up secret | Proves a second factor | HMAC of the OTP in `step_up_challenges.code_hash`. WebAuthn stores the attestation object and sign count, not a shared secret. |
| Audit chain | Evidence after the fact | `audit_log` plus `chain_head`. |
| Recovery token | Revokes every session | SHA-256 in `recovery_tokens.token_hash`. Raw token only in the email. |

## Actors

- **Dealer.** Owns the password, the mailbox, and usually one browser fingerprint. City and country are whatever they typed at registration. The demo dealer is in Home City, country `XX`.
- **Credential stuffer.** Many usernames from one IP. Measured in the demo as 12 addresses from `198.51.100.50`.
- **Password sprayer.** One dealer email, many guesses, from one IP. Measured as four wrong passwords then a `429` from `198.51.100.60`.
- **Takeover operator.** Has a correct password and a new device in another country. Measured as fingerprint `stolen-phone` from `198.51.100.77`.
- **Buyer.** Calls `GET /api/v1/catalog` with no session.
- **Support reader.** The dealer calls `POST /api/v1/ai/summary` on their own id. There is no separate support role in the code.
- **Someone who can write SQL.** Can change `audit_log.payload`. Verify is supposed to notice.

## Trust boundaries

```mermaid
flowchart TB
  subgraph untrusted [Untrusted]
    browser[Browser]
    listingText[Listing title and description]
    clientHeader[X-Client-Ip from the client]
  end

  subgraph edge [Trusted only if the proxy overwrites the header]
    proxy[Edge proxy]
  end

  subgraph service [ato-shield]
    api[API]
    redis[(Redis counters)]
    pg[(Postgres)]
  end

  subgraph outside [Outside the process]
    mail[Mailbox]
    kafka[Kafka]
    model[Optional LLM]
  end

  browser --> proxy
  clientHeader --> proxy
  proxy --> api
  listingText --> api
  api --> redis
  api --> pg
  api --> mail
  api --> kafka
  api -.-> model
```

Boundaries the code actually enforces:

- Listing text is sanitized and delimited before it is shown to a model (`PromptBuilder`).
- `clientIp` in `common/Support.kt` uses `X-Client-Ip` only when `ato.trust-client-ip-header` is true, and only if the value matches `^[0-9a-fA-F:.]+$` and is at most 64 characters. Otherwise it uses `request.remoteAddr`.
- Kafka payloads use `emailHash`. Login failure audits for an unknown user store that hash, not the raw email.
- OTP and recovery tokens are not in HTTP responses. `NotificationService` puts them in the mail body.
- `GET /api/v1/audit/verify` returns `valid`, `records`, `headHash`, and `brokenAt`. It does not return other dealers' payloads. `GET /api/v1/audit` is limited to `actor_id` of the caller.

Kafka is not treated as a security boundary. The listener only counts deliveries.

## Attack trees

### Get a usable dealer session

```mermaid
flowchart TD
  goal[Usable dealer session]
  goal --> stuff[Many usernames on one IP]
  goal --> spray[Many guesses of one password]
  goal --> dist[Many IPs on one account]
  goal --> creds[Correct password]
  stuff --> stuffBlock[IP 429 STUFFING_BLOCKED]
  spray --> pairBlock[That pair delayed then 429]
  dist --> stepForce[Force step-up signal]
  creds --> low[Low score: ACTIVE session]
  creds --> high[High score: PENDING_STEP_UP]
  high --> otp[Email OTP]
  high --> passkey[Passkey assertion]
```

### Move money or inventory after a session exists

```mermaid
flowchart TD
  session[ACTIVE session]
  session --> iban[Change IBAN]
  session --> price[Bulk price cut]
  session --> burst[Listing burst]
  session --> credChange[Change email or password]
  iban --> fresh{step_up_until in the future?}
  fresh -->|no| denied[403 STEP_UP_REQUIRED]
  fresh -->|yes| held[pending IBAN for cooling-off]
  price --> fresh
  price --> anomaly[409 if drop steeper than the ratio]
  burst --> over{count above threshold?}
  over -->|yes and no fresh step-up| burstDeny[403 LISTING_BURST]
  credChange --> fresh
```

### Hide the abuse

```mermaid
flowchart TD
  hide[Hide the abuse]
  hide --> editRow[Change audit_log.payload]
  hide --> inject[Instructions inside a listing]
  hide --> readOthers[Read another dealer's audit]
  editRow --> verify[verify returns brokenAt]
  inject --> quarantine[Heuristic keeps scam true]
  readOthers --> scoped[Caller audit is filtered by actor_id]
```

## STRIDE

| Threat | Example in this system | What the code does |
| --- | --- | --- |
| Spoofing | Stolen password, new device | `RiskScorer` plus email OTP or WebAuthn. Pending sessions are not `ROLE_DEALER`. |
| Tampering | Silent IBAN or price change. Edited audit row. | `requireFresh`, checksum, cooling-off, `PriceAnomalyPolicy`, `AuditChain.verify`. |
| Repudiation | Dealer says they never changed the IBAN | `PAYOUT_CHANGE_HELD` audit row and the sensitive-action email. |
| Information disclosure | Password or OTP in logs or on Kafka. Full audit dump. | Email hash on Kafka. OTP only in mail. Verify has no payloads. |
| Denial of service | Spray the dealer email until the account locks | `429` is per IP and per pair. The account counter does not lock below the ceiling of 200. |
| Elevation of privilege | Pending session calls payout. Low-risk session enrolls a passkey. Recovery link sets a password. Unknown device revokes the owner. | `SecurityConfig` role rules. `beginRegistration` calls `requireFresh`. `rejectDowngrade`. `SessionRevocationPolicy`. |

## Mitigations mapped to code

| Control | Implementation |
| --- | --- |
| Argon2id for new passwords, bcrypt still verifies | `auth/PasswordService.kt` using `DelegatingPasswordEncoder` with ids `argon2` and `bcrypt`. Parameters from `ato.password.*` in `config/AtoProperties.kt`. |
| Dummy hash on unknown user | `PasswordService.matches` always runs the encoder. `AuthService.login` returns `BAD_CREDENTIALS` when the user is null. |
| Password policy | `policy/Policies.kt` `PasswordPolicy`: length 12 to 200, a letter and a digit, not equal to the email. |
| Per-IP, per-pair, per-account counters | `guard/RateGuard.kt` and `policy/Policies.kt` `RateLimitPolicy`. |
| Progressive delay on the pair | `policy/Policies.kt` `ProgressiveDelay`. Applied in `AuthService.login` via `DelayExecutor`. |
| Stuffing heuristics | `StuffingHeuristics` in `policy/Policies.kt`. Block and `/24` mark in `RateGuard.beginLogin`. |
| HIBP k-anonymity and offline corpus | `hibp/Hibp.kt`. Registration rejects `PWNED_PASSWORD`. Remote failure on register is `503 HIBP_UNAVAILABLE`. Login adds signal `PWNED_PASSWORD` and does not reject the password by itself. |
| Risk score | `RiskScorer` in `policy/Policies.kt`. Persistence in `risk/RiskService.kt`. |
| Stub GeoIP and reputation | `StubGeoIp` and `StubIpReputation` in `policy/Policies.kt`. Wired in `config/AppConfig.kt`. |
| Email OTP | `stepup/StepUpService.kt`. Pepper `ato.otp-pepper`. |
| Passkeys | `webauthn/WebAuthnService.kt` and webauthn4j. |
| Fresh step-up gate | `StepUpService.requireFresh`. Low-risk login uses `SessionActivation.establish` and does not set `step_up_until`. |
| IBAN checksum and cooling-off | `Iban` in `policy/Policies.kt`. Hold and `applyDue` in `market/MarketplaceService.kt`. |
| Price-drop refusal | `PriceAnomalyPolicy` and `MarketplaceService.changePrices`. |
| Listing burst | `RateGuard.listingBurst` and `MarketplaceService.createListing`. |
| Quarantine | `MarketplaceService.createListing` writes `QUARANTINED`. `catalog()` filters `PUBLISHED`. |
| Owner mail and revoke | `notify/Alerts.kt`. `AuthService.notMe` sets `recovery_required` and revokes open sessions. |
| Hash chain | `audit/AuditChain.kt` and `audit/AuditService.kt`. |
| Kafka events | `events/Events.kt`. Topics from `ato.kafka`. |
| Prompt delimiters, schema, heuristic priority | `ai/AiLayer.kt`. |
| Metrics | `metrics/SecurityMetrics.kt`. Names are listed in [how-it-works/login-protection.md](how-it-works/login-protection.md) and the feature pages. |
| Authorization | `config/SecurityConfig.kt`. |
| OTP lock, replay rejection, session binding | `stepup/StepUpService.kt`. Codes `OTP_LOCKED`, `OTP_REPLAY`, `OTP_NOT_BOUND`. |
| Purpose-bound step-up for email and password | `StepUpService.requirePurpose`. |
| Session fixation | Login ignores `X-Proposed-Session`. `SessionActivation.activate` rotates the bearer. |
| MFA fatigue and MFA-change mail | `RateGuard.hit` on `otp:user`. `NotificationService.mfaFatigue`, `mfaLocked`, `mfaChanged`. |
| Logout storm and owner-wins | `AuthService.revokeOther` and `ownerWins`. `policy/IncidentPolicies.kt` `SessionRevocationPolicy`. |
| Stored XSS | `XssSignals`, `HtmlSanitizer`, `HtmlText`, CSP nonce header, cookie flags, CSRF on cookie sessions, `POST /api/v1/security/csp-report`. |
| Email cooling-off, password revert, support recovery | `account/AccountProtectionService.kt`. |
| Service credentials | `internal/ServiceAccounts.kt`. Short-lived `sat_` tokens, request signing, IP allow-list, country and ASN anomaly, revoke by credential. |
| Secret scanning | `SecretPatterns`, `.gitleaks.toml`, `.github/workflows/secret-scan.yml`. |

### Bypass MFA on a dealer account

```mermaid
flowchart TD
  goal[Usable dealer session without the second factor]
  goal --> brute[Guess the email code]
  goal --> replay[Submit a used code]
  goal --> skip[Call a sensitive route with a pending token]
  goal --> fixate[Reuse a client-chosen session id]
  goal --> downgrade[Set a password from a recovery link]
  goal --> fatigue[Request codes until someone approves]
  brute --> locked[OTP_LOCKED after max attempts]
  replay --> once[OTP_REPLAY]
  skip --> role[ROLE_PENDING gets 403]
  fixate --> rotate[Server token and rotation on step-up]
  downgrade --> blocked[RECOVERY_DOWNGRADE_BLOCKED]
  fatigue --> pause[MFA_FATIGUE]
```

### Force the dealer out

```mermaid
flowchart TD
  goal[Owner session revoked by someone else]
  goal --> remote[Unknown device calls revoke]
  goal --> many[Several revokes in a short window]
  remote --> protect[OWNER_SESSION_PROTECTED and attacker locked]
  many --> wins[OWNER_WINS keeps owner-device sessions]
```

### Stored XSS on a listing

```mermaid
flowchart TD
  goal[Script runs in a buyer's browser]
  goal --> store[Save script in listing text]
  goal --> render[Render it as HTML]
  goal --> act[Post a state change with the stolen session]
  store --> quarantine[STORED_XSS quarantines the row]
  render --> encode[Allow-list storage and encoded HTML page]
  act --> cookie[HttpOnly session cookie and CSRF header]
```

### Lock the dealer out by changing credentials

```mermaid
flowchart TD
  goal[Owner can no longer sign in]
  goal --> mail[Change the sign-in email]
  goal --> secret[Change the password]
  mail --> hold[Pending email until cooling-off]
  secret --> link[Revert link to the previous hash]
  hold --> oldbox[Notice goes to the previous mailbox]
  link --> oldbox
```

### Leaked service credential

```mermaid
flowchart TD
  goal[Call internal APIs with a stolen key]
  goal --> otherIp[Call from a new network]
  goal --> otherPlace[Call from a new country or ASN]
  goal --> fast[Burst of token exchanges]
  otherIp --> allow[KEY_IP_DENIED when the key is bound]
  otherPlace --> revoke[KEY_ANOMALY revokes that credential]
  fast --> speed[KEY_VELOCITY revokes that credential]
  revoke --> dead[Later calls are KEY_REVOKED from any IP]
```

## Residual risk

- Email OTP fails open against an attacker who can read the mailbox. `ato.step-up.require-passkey-when-enrolled` can hide OTP on a strong decision once a passkey exists. The default is false. The IBAN still waits `ato.payout.cooling-off` after a successful step-up.
- A fresh step-up is a time window (`fresh-window`, 10 minutes), not a binding to one action. An OTP issued for `PAYOUT_IBAN` also satisfies a price edit inside that window, because `requireFresh` only checks `step_up_until`.
- The account ceiling of 200 failures in the window does return `429 RATE_LIMIT_ACCOUNT` for every IP, including the dealer. That is a load shed, and it is reachable by a large distributed spray.
- `StubGeoIp` labels unknown addresses as country `ZZ` at coordinates 0,0 and sets `known` false, so impossible travel is not computed. A real lookup is not wired.
- Reputation is a prefix table: `198.51.100.0/24` scores 85, `192.0.2.0/24` scores 45, everything else scores 5.
- The scam floor and the phrase list will miss scams that do not use those words, and they will flag a genuine cheap vehicle that matches the keyword list.
- The audit chain detects a payload or link change. A writer who replaces a row and recomputes every later hash, including `chain_head`, produces a chain that verifies. Nothing in this repo publishes the head hash elsewhere.
- `GET /api/v1/audit/verify` is available to any dealer. They learn the chain length and the head hash. They do not learn other payloads.
- Compose trusts `X-Client-Ip`. A client that can hit the published port can pick its address for risk and rate-limit keys.
- The in-process Kafka consumer does not alert a human. It only counts.

## Non-goals

- A production marketplace, a payout rail, or a substitute for a large online marketplace.
- A commercial GeoIP database, a commercial IP-reputation feed, or a browser-automated passkey in `scripts/demo.sh`.
- Customer SSO, KYC, or a case-management queue for support. The summary endpoint is the signed-in dealer reading their own account.
- Multi-primary audit locking or a Kafka cluster with replication above 1. Topics are created with replication factor 1.
- Binding a step-up ceremony to a single action name.
- Anchoring the audit head outside Postgres.
