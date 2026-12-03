# Incident index

These pages are the patterns the service implements a control for. Names of marketplaces and of their customers are not used. The two catalogs next to this index are wider than the code: they say which pattern is implemented here, which is only partly covered, and which is still a roadmap item.

| Scenario | What the dealer sees | Primary controls | Page |
| --- | --- | --- | --- |
| MFA bypass | A new device finishes sign-in without a real second factor | OTP lock, single use, session binding, purpose-bound step-up, session rotation, recovery downgrade block, fatigue pause | [mfa-bypass.md](mfa-bypass.md) |
| Immediate logout | The owner signs in and the session dies | Logout-storm detection, owner-device protection, owner-wins recovery, concurrent-session mail | [logout-storm.md](logout-storm.md) |
| Stored XSS on a listing | A listing page runs someone else's script | Allow-list sanitizer, encoded HTML, CSP nonce, HttpOnly cookie, CSRF, scanner reason `STORED_XSS`, CSP report quarantine | [stored-xss.md](stored-xss.md) |
| Password or email no longer works | The owner cannot sign in | Step-up for that action, email cooling-off, revert link, support recovery, audit | [credential-lockout.md](credential-lockout.md) |
| Leaked service credential | Internal APIs answer a stolen key from a new network | Short-lived scoped tokens, request signing, IP allow-list, country and ASN anomaly, revoke by credential, secret scan | [leaked-service-credentials.md](leaked-service-credentials.md) |

## Wider catalogs

| Catalog | What it covers |
| --- | --- |
| [../scenarios/cloud-and-tooling.md](../scenarios/cloud-and-tooling.md) | Cloud accounts, source hosts, CI, workforce SSO, cluster tokens, and provider API keys. The response playbook is [../runbooks/leaked-cloud-credentials.md](../runbooks/leaked-cloud-credentials.md). |
| [../scenarios/business-archetypes.md](../scenarios/business-archetypes.md) | Account takeover and fraud for a travel marketplace, an industrial supplier marketplace, and a vehicle classifieds marketplace. |

## Where the demo proves a control

`scripts/demo.py` records a pass or fail for each of these, after the original credential-stuffing scenario:

- Session cookie flags, CSRF on a cookie post, and rejection of a client-chosen session id.
- OTP lock, OTP replay, and the lock mail.
- Logout storm, owner session kept, owner-wins, and the second attacker locked.
- Stored XSS quarantine, CSP nonce on the listing page, and CSP-report quarantine.
- Email cooling-off, revert, password revert, MFA fatigue, recovery downgrade, and support verification.
- Service token scope, secret scan, IP deny, anomaly revoke, and a later call rejected as that credential rather than as an IP.
- The gitleaks rule file and the CI workflow.
