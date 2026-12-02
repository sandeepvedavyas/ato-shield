# Threat model

ato-shield is a defense service in front of a small dealer marketplace. The motivating case is the class of incident seen in September 2026, when a mobile.de car-dealer account in Gera was taken over and then used to abuse the marketplace. This document does not claim a victim name, a stolen amount, or a police file number. It models the pattern: credential stuffing against dealer logins, a later sign-in from a new country, a payout IBAN change, mass price edits, and scam listings that push buyers off-platform.

## Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Dealer password | Unlocks the account | Argon2id hash in Postgres. Never logged, never put on Kafka. |
| Session token | Acts as the dealer until it expires or is revoked | SHA-256 hash only. The raw token is returned once. |
| Payout IBAN | Diverts sale proceeds | Current value plus a pending value with an effective time. |
| Listings and prices | The public marketplace. A hijacked dealer can dump inventory or post scams. | Postgres. Public catalog returns published rows only. |
| Mailbox | Receives OTP and "this wasn't me" links | Outside this service. Mailpit stands in for it in the demo. |
| Audit chain | The record of who did what | Hash-linked rows in Postgres. |
| Step-up secrets | OTP and WebAuthn challenges | HMAC of the OTP. WebAuthn stores the credential public key, not a shared secret. |

## Actors

- **Dealer.** The legitimate operator in Gera. Has the password, the mailbox, and usually one known device.
- **Credential stuffer.** Tries many usernames from one network. Does not need a correct password to cause harm if the service locks the account.
- **Account takeover operator.** Has a correct password (phished, reused, or bought) and signs in from a new device and country. Wants the IBAN, the prices, and the listing inventory.
- **Buyer.** Reads the public catalog. Should not see quarantined scam listings.
- **Support analyst.** Reads one dealer's audit and a model-written summary. Must not be steered by listing text.
- **Insider or compromised host.** Can edit a database row. The audit chain should show that.

## Attack trees

### 1. Get a session

1. Credential stuffing (many usernames per IP, or a high failure ratio).
2. Password spray against one dealer from one IP.
3. Distributed spray (many IPs, one account) aimed at locking the dealer out, or at guessing the password.
4. Login with a breached password from a new country, faster than travel allows.

### 2. Move the money and the inventory

1. Change the payout IBAN on a fresh session.
2. Cut prices across many listings so stock looks like a giveaway, or so a colluding buyer can reserve it.
3. Publish a burst of listings.
4. Change the sign-in email or password and lock the dealer out of recovery.

### 3. Hide the abuse

1. Update or delete an audit row.
2. Put instructions in a listing so a support summary or scam classifier marks the listing safe.
3. Read another dealer's audit payloads from the verify endpoint.

## STRIDE

| Threat | Example | What the service does |
| --- | --- | --- |
| Spoofing | Stolen password, new device | Risk score. Email OTP. WebAuthn assertion when a passkey is enrolled. |
| Tampering | Quiet IBAN or price change. Edited audit row. | Fresh step-up, 24h payout hold, price-drop refusal, hash-chained audit with `GET /api/v1/audit/verify`. |
| Repudiation | "I never changed the IBAN." | Audit row plus owner email. The chain detects a deleted or edited row. |
| Information disclosure | Password or OTP in logs or on Kafka. Full audit dump. | Email is hashed on Kafka. OTP is mailed, not returned by the API. Verify returns validity, not other dealers' payloads. |
| Denial of service | Spray the dealer's email until the account locks. | Hard limits are per IP and per IP+account. The account counter only raises risk and, at a very high ceiling, sheds load. Progressive delay applies to the attacking pair. |
| Elevation | Pending step-up session calls payout or listing APIs. Low-risk session enrolls a passkey. | Pending sessions have `ROLE_PENDING` only. Passkey enrollment and payout both require a fresh step-up. |

## Mitigations, mapped to code

- **Passwords.** New hashes are Argon2id via Spring Security's `Argon2PasswordEncoder`. Existing bcrypt hashes still verify through a delegating encoder. Unknown emails run a dummy verify so the response time does not reveal whether the account exists.
- **Redis limits.** `RateGuard` counts per IP, per IP+account, and per account. Only the first two return 429 before the account-wide ceiling. `ProgressiveDelay` uses the pair's prior failures.
- **Stuffing heuristics.** Many distinct usernames on one IP, or a high failure ratio after enough attempts, block that IP and mark its /24 as a risk signal. Many IPs on one account force step-up. They do not block the dealer's own IP.
- **HIBP.** k-anonymity range lookup with the `Add-Padding: true` header when `ato.hibp.mode=remote`. The default `offline` mode runs the same suffix parser against a local corpus. Registration fails closed if the remote check errors. Login does not lock the dealer out; a hit adds `PWNED_PASSWORD` and requires step-up.
- **Risk.** New device, country different from the account country, impossible travel above 900 km/h, stub IP reputation, subnet stuffing, distributed IPs, failure pressure, pwned password, recovery flag. Score 30+ requires step-up. Score 60+ or impossible travel is a strong step-up and a `risk.flagged` event.
- **GeoIP and IP reputation.** Interfaces with deterministic stubs. The stubs only know the RFC 5737 documentation ranges plus loopback and `10.0.0.0/8`. They are not a MaxMind database.
- **Step-up.** Email OTP, HMAC-SHA256 with a pepper, five attempts, ten minute lifetime. WebAuthn registration and assertion are verified with webauthn4j (challenge, origin, rpId, signature, sign count). Enrollment itself requires a fresh step-up, so a low-risk session cannot add a passkey silently. `ato.step-up.require-passkey-when-enrolled` can hide OTP once a passkey exists. The demo leaves it false so Mailpit can complete the owner path.
- **Marketplace.** IBAN changes pass the ISO 13616 checksum and sit in `pending_iban` until `ato.payout.cooling-off` (24h). A price drop steeper than half is refused even after step-up. Listing creates above the burst threshold need a fresh step-up and are flagged. Scam listings are stored as `QUARANTINED` and omitted from the public catalog.
- **Owner mail.** New-country or step-up logins, and sensitive actions, include a single-use "this wasn't me" link. The link revokes every session and sets `recovery_required`, which forces step-up on the next good password.
- **Audit.** `hash = SHA-256(seq | prev | time | actor | action | type | id | payload)` with a genesis hash of 64 zeroes. Appends take a row lock on `chain_head`.
- **Events and metrics.** Login events go to `ato.login.events`. Flagged risk goes to `ato.risk.events`. Micrometer counters and a risk-score histogram are scraped by Prometheus. A bad Kafka send is counted and does not fail the login.
- **AI.** Listing text is untrusted. The prompt uses a per-request nonce delimiter and strips any copy of that delimiter from the listing. Model output must match a strict JSON schema. Fraud heuristics are authoritative: a model that says `scam: false` cannot clear them. If the model output is invalid, the deterministic fallback is used. Incident summaries are built from structured facts (counts, scores, country codes, signal codes), not from listing bodies.

## Residual risk

Email OTP is not phishing-resistant. An attacker who also has the mailbox can pass it. The passkey path and the payout cooling-off period are the controls that still hold in that case. The demo reads Mailpit as the mailbox provider so it can show the owner completing step-up. It does not treat a correct OTP typed by the attacker as success; the attacker path submits a wrong code.

Trusting `X-Client-Ip` is safe only behind a proxy that overwrites it. The default is off. The compose profile turns it on because the demo has no edge proxy.

The audit chain detects tampering. It does not stop a host that can rewrite every row and the hashes together. Anchoring the head hash outside the database is a roadmap item.

The scam floor (a vehicle under €5,000) is a deliberate stub, not a market index.

## Non-goals

- Replacing mobile.de or holding real payouts.
- A production GeoIP or IP-reputation feed.
- A browser-driven WebAuthn ceremony in the demo script. The server verifies assertions; the script uses email OTP.
- Multi-region active-active audit locking.
- Customer SSO, KYC, or a payments processor.
- Calling OpenAI during the default demo. Set `LLM_API_KEY` and `LLM_BASE_URL` when you want the remote client. The fallback stays in the path when the response fails schema checks.
