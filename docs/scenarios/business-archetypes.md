# Business archetypes

Three marketplace shapes, and the account-takeover and fraud patterns that show up on each. No operator is named. "Implemented" means this service enforces the control. "Partial" means a related control exists and the rest of the pattern is missing. "Roadmap" means it is not in the code.

The dealer controls that already exist are documented under [../incidents/](../incidents/). This page is the map from those controls to the three businesses.

## Coverage matrix

| Pattern | Travel and experiences | Industrial suppliers | Vehicle classifieds |
| --- | --- | --- | --- |
| Credential stuffing without locking the account | implemented | implemented | implemented |
| Step-up on a new device or country | implemented | implemented | implemented |
| Payout bank change with cooling-off | implemented | implemented | implemented |
| Email change cooling-off and revert | implemented | implemented | implemented |
| Password revert from the old mailbox | implemented | implemented | implemented |
| Stored XSS on a public page | implemented | partial | implemented |
| Scam or off-platform listing | partial | roadmap | implemented |
| Price manipulation | roadmap | partial | implemented |
| Copied listing text | partial | roadmap | implemented |
| Listing burst | partial | roadmap | implemented |
| Logout storm and owner-wins | implemented | implemented | implemented |
| Concurrent session from a new device | partial | partial | partial |
| Partner or dealer API key abuse | implemented | implemented | partial |
| MFA fatigue and recovery downgrade | implemented | implemented | implemented |
| Stored-value or card spend | roadmap | roadmap | roadmap |
| Booking or order fraud | roadmap | roadmap | roadmap |
| Refund abuse | roadmap | roadmap | roadmap |
| Review manipulation | roadmap | roadmap | roadmap |
| In-product chat phishing | roadmap | roadmap | roadmap |
| Company roles, SSO, and SCIM | roadmap | roadmap | roadmap |
| Lead scraping and bot management | roadmap | partial | roadmap |

Partial rows are explained in the sections below. The edge of the [architecture diagram](../architecture.md) shows a CDN, a WAF, and bot management as a deployment boundary. Those are not processes in this repo.

## 1. Travel and experiences marketplace

Travelers book activities. Suppliers and operators get paid for delivering them. Both sides are accounts worth taking.

### Traveler account takeover

- **Actor.** Someone with the traveler's password, often from a reused password.
- **Entry.** Credential stuffing or a phishing page. Then a new device.
- **Impact.** Stored cards, vouchers, and loyalty balances are spent. The traveler sees bookings they did not make.
- **Signals.** New country, new device, a burst of redemptions, a new contact email.
- **Controls.** Stuffing limits and step-up are implemented. Spending a stored card is roadmap: this service has no card vault and no loyalty ledger. Session revoke and the "this wasn't me" mail are implemented and would cut off the session after the fact.
- **Coverage.** Partial.

### Supplier payout change

- **Actor.** Someone inside a supplier account.
- **Entry.** Stolen password plus a skipped or phished second factor.
- **Impact.** Future payouts go to a different bank account.
- **Signals.** IBAN change, new device, sensitive-action mail.
- **Controls.** Step-up, 24-hour payout hold, owner mail, audit row. Implemented. The same path a dealer uses.
- **Coverage.** Implemented.

### Fake experience listing

- **Actor.** A taken-over supplier, or a new account.
- **Entry.** The listing API.
- **Impact.** Travelers pay for an experience that does not exist, often off-platform after the first message.
- **Signals.** Off-platform payment language, a price that cannot be real, copied text, script in the description.
- **Controls.** The scanner quarantines off-platform language, copied text, prompt injection, and stored XSS. The phrase list and the price floor are written for vehicles (`ato.market.vehicle-floor-cents`). An experience listing that does not use those words can pass. That is why scam detection is partial for this archetype and implemented for vehicle classifieds.
- **Coverage.** Partial.

### Booking fraud and refund abuse

- **Actor.** A traveler account or a supplier colluding with one.
- **Entry.** A real booking, then a refund to a new instrument, or a booking that is cancelled after the payout moved.
- **Impact.** The platform refunds money the supplier already took, or a voucher is drained.
- **Signals.** Refund velocity, payout change close to a refund, new contact on the booking.
- **Controls.** None of the booking or refund objects exist here.
- **Coverage.** Roadmap.

### Review manipulation

- **Actor.** A supplier or a ring of traveler accounts.
- **Entry.** The review API, often with fresh accounts.
- **Impact.** A fake experience looks trusted.
- **Signals.** Many reviews from new accounts, shared device fingerprints.
- **Controls.** Not built. Registration rate limits would slow account creation and nothing else.
- **Coverage.** Roadmap.

### Gift-card and voucher cracking

- **Actor.** A script guessing voucher codes.
- **Entry.** The redeem endpoint.
- **Impact.** Unused balances are stolen.
- **Signals.** Many codes from one IP, a high failure ratio.
- **Controls.** The login rate limiter is the same shape. There is no voucher store, so the control is not wired to a redeem route.
- **Coverage.** Partial.

### Partner API key

- **Actor.** A partner integration key leaked from the partner's CI.
- **Entry.** The internal or partner API.
- **Impact.** Bulk bookings, bulk exports, or payout changes.
- **Signals.** New country or ASN on that key, velocity, a scope the partner should not have.
- **Controls.** Service credentials: short-lived tokens, signing, allow-list, anomaly revoke. Implemented for this service's keys.
- **Coverage.** Implemented, for keys this service issues. A separate partner gateway would reuse the same design.

## 2. Industrial supplier marketplace

Buyers send requests for quotation. Suppliers answer and get paid. Accounts belong to companies, not only to one person. Several people share a supplier, which is where session and role problems start.

### Supplier takeover and lead redirect

- **Actor.** Someone who wants the buyer's request to land in a different inbox.
- **Entry.** Stolen supplier password, or a shared seat.
- **Impact.** The real supplier never sees the RFQ. A lookalike answers it.
- **Signals.** Contact email change, new device, a burst of message-routing changes.
- **Controls.** Email cooling-off and step-up are implemented, so the sign-in email cannot flip instantly. There is no RFQ object, so "redirect this lead" as its own action is not gated. Partial.

### Business email compromise and bank-detail fraud

- **Actor.** A mailbox intruder or a taken-over supplier user.
- **Entry.** The payout form, or an email to accounts payable that names a new bank.
- **Impact.** The buyer pays the wrong account.
- **Signals.** Pending IBAN, pending email, password change.
- **Controls.** Payout hold, email hold, password revert, and the mails that carry the revert link. Implemented. The service does not send or inspect invoices. The bank-detail change on the account is the part that is enforced.

### Fake supplier onboarding

- **Actor.** A new account that copies a known supplier's name.
- **Entry.** Registration.
- **Impact.** Buyers trust the name and pay the fake.
- **Signals.** Registration velocity from one IP, a breached password, a name that matches an existing supplier.
- **Controls.** Registration rate limit and HIBP rejection are implemented. Name similarity and a manual vetting queue are roadmap.
- **Coverage.** Partial.

### Seat sharing

- **Actor.** Several employees use one password, or an attacker uses a second seat.
- **Entry.** A second fingerprint while the first session is open.
- **Impact.** You cannot tell a colleague from an intruder. Revoking "the" session kicks the whole company out, or kicks nobody.
- **Signals.** `CONCURRENT_SESSION` when the fingerprint is new.
- **Controls.** The concurrent-session mail is implemented. It does not block the login, and there is no per-seat invitation. Company seats are roadmap. Partial.

### SSO and SCIM gaps

- **Actor.** A leaver whose app account still works after the company disables them, or a local password that bypasses SSO.
- **Entry.** A leftover password, or a provisioning delay.
- **Impact.** The leaver, or whoever has their password, keeps the supplier tools.
- **Signals.** A sign-in after the identity provider says the user is gone.
- **Controls.** Not built. There is no SSO and no SCIM client.
- **Coverage.** Roadmap. The workforce notes in [cloud-and-tooling.md](cloud-and-tooling.md) are the same gap from the identity side.

### Scraping buyer leads

- **Actor.** A supplier script, or an outsider, pulling every open request.
- **Entry.** The search API.
- **Impact.** Buyers are spammed or phished off-platform. Prices are harvested.
- **Signals.** High read velocity, one token, many buyer ids.
- **Controls.** Login and registration rate limits exist. A catalog read is not metered. Bot management is drawn at the edge and is not implemented in the process. Partial only because the edge is named in the architecture, not because a scraper is stopped.

### Privilege escalation between company roles

- **Actor.** A sales seat that calls an admin or payout route.
- **Entry.** A direct API call.
- **Impact.** A low role changes the bank account or invites a new admin.
- **Signals.** A role that does not match the route.
- **Controls.** `ROLE_PENDING` cannot call dealer routes. That is the only role split. Finance versus sales versus admin is roadmap.
- **Coverage.** Partial.

## 3. Vehicle classifieds

Private sellers and dealers list vehicles. Buyers pay, sometimes off-platform after a chat. This is the shape the original stuffing-to-payout scenario and the scam scanner were written for.

### Dealer takeover and off-platform listings

- **Actor.** A taken-over dealer session.
- **Entry.** Stolen password, new device, then listing create.
- **Impact.** Buyers are told to pay outside the marketplace. The dealer name is one buyers already trust.
- **Signals.** Off-platform phrases, an IBAN in the description, a vehicle price under the floor, copied text, prompt injection.
- **Controls.** `ScamHeuristics` plus quarantine. The public catalog hides `QUARANTINED`. Implemented.

### Price manipulation

- **Actor.** The same session, cutting prices so a collaborator can buy the stock.
- **Entry.** `POST /api/v1/listings/bulk-price` without a fresh step-up, or with a drop past `ato.market.max-price-drop-ratio`.
- **Impact.** Vehicles sell for a fraction of the listed price.
- **Signals.** `PRICE_ANOMALY`, step-up missing.
- **Controls.** Implemented. The whole batch is refused and the old price remains.

### Private-seller phishing in chat

- **Actor.** A buyer or a fake dealer inside the messaging thread.
- **Entry.** The in-product chat, which this service does not have.
- **Impact.** The seller sends a deposit or a code.
- **Signals.** Off-platform language, a new account that only messages.
- **Controls.** Roadmap. Listing text is scanned. A chat transcript is not.

### Deposit scams

- **Actor.** A listing that asks for a deposit before viewing.
- **Entry.** The description.
- **Impact.** The buyer wires money and the vehicle does not exist.
- **Signals.** Off-platform payment language and a price under the vehicle floor. A deposit sentence that avoids those phrases is missed.
- **Controls.** Partial. The heuristic list is explicit in [../how-it-works/ai-layer.md](../how-it-works/ai-layer.md).

### Cloned listings

- **Actor.** A second account, or the same dealer, pastes a description that is already live.
- **Entry.** Listing create.
- **Impact.** A buyer pays the clone.
- **Signals.** `COPIED_TEXT` when the normalized description is at least 40 characters and the hash already exists.
- **Controls.** Implemented for text. Photo hashes and vehicle identity numbers are roadmap, so a clone that rewrites the words and reuses the pictures is not caught.

### Photo and vehicle-identity reuse

- **Actor.** A listing that reuses another dealer's pictures or a vehicle identity number.
- **Entry.** The media and identity fields. This service stores title, description, and price only.
- **Impact.** The listing looks like a real vehicle that is already for sale somewhere else.
- **Controls.** Roadmap.

### Bulk listing with a stolen dealer API key

- **Actor.** A dealer integration key, used to publish dozens of scam listings.
- **Entry.** The listing API, either with a dealer session or with a service credential.
- **Impact.** The catalog fills with junk under a vetted name.
- **Signals.** Listing burst, scam reasons, and for a service key a new country or ASN.
- **Controls.** Partial. `LISTING_BURST` blocks a dealer session that has not stepped up. Service keys can be revoked on anomaly, but the listing route is a dealer route, not a service-token route. A stolen dealer session that completes step-up can still publish, with `burstFlagged` set, and each scam listing is quarantined individually.

### Stored XSS on the listing page

- **Actor.** Anyone who can create a listing.
- **Entry.** Title or description.
- **Impact.** A buyer browser runs the script.
- **Controls.** Implemented. See [../incidents/stored-xss.md](../incidents/stored-xss.md).

## What to build next if one archetype becomes the product

Travel needs a booking and refund ledger with the same step-up and cooling-off the payout form already has, plus a price floor that is not a vehicle floor. Industrial needs company seats, SSO, and a role check on payout and contact-email changes. Vehicle classifieds need a chat scanner and a picture or vehicle-identity hash. None of those replace the session, step-up, audit, and key controls that are already in the process.
