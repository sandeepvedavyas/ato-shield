# Stored XSS on a listing page

A dealer session, or a stolen one, saves script in a listing title or description. A buyer opens the listing and the script reads a session or sends a state-changing request.

## Attack tree

See the stored-XSS tree in [../threat-model.md](../threat-model.md). STRIDE: tampering of the catalog, information disclosure of a session, and elevation through a forged request.

## What the service does

| Layer | Behavior |
| --- | --- |
| Scanner | `XssSignals` adds reason `STORED_XSS`. Any heuristic hit quarantines the listing. The public catalog only returns `PUBLISHED`. |
| Input | `HtmlSanitizer` keeps `p`, `br`, `strong`, `em`, `b`, `i`, `ul`, `ol`, `li` and drops script, handlers, and `javascript:` URLs before the row is stored. |
| Output | `GET /listings/{id}` HTML-encodes title, description, and city, and only renders `PUBLISHED` rows. |
| CSP | Every response sets `Content-Security-Policy` with a per-request nonce, `default-src 'none'`, and `report-uri /api/v1/security/csp-report`. |
| Cookies | `ato_session` is `HttpOnly` and `SameSite=Strict`. The session secret is not readable from script. |
| CSRF | A state-changing request that sends `ato_session` must send `X-CSRF-Token` matching the session. Bearer calls without the cookie are not challenged. |
| Report | `POST /api/v1/security/csp-report` stores the report, and if the document URI contains a listing id that is still published, that listing is quarantined and the dealer is mailed. |

`STORED_XSS` is an allowed classifier reason so a model cannot be rejected only for naming it. The heuristic still wins if the model disagrees.

## Detection and response

Quarantine writes `LISTING_QUARANTINED` and increments `ato.scam.flagged` with the reason. CSP reports increment `ato.csp.reports`. A report that names a listing also increments `ato.scam.flagged` with `CSP_VIOLATION`. The listing leaves the catalog immediately. It is not auto-republished.

## Residual risk

A buyer client that ignores the JSON as text and injects it into HTML without encoding can still be unsafe. The HTML page this service renders does encode. The CSP report endpoint is unauthenticated and rate-limited per IP so it cannot be used as an open mail cannon, but a caller who can name a published listing id can quarantine it. That is the intended containment.
