# Leaked service credential

A key that can call ato-shield's internal APIs is copied out of a repo, a CI log, or a disk. Blocking the IP the key was first seen from is not enough: the next call comes from somewhere else, and a different key from the blocked address should still work if that key is healthy.

This page is the control inside the service. The operator playbook for a cloud account is [../runbooks/leaked-cloud-credentials.md](../runbooks/leaked-cloud-credentials.md). The wider catalog is [../scenarios/cloud-and-tooling.md](../scenarios/cloud-and-tooling.md).

## What the service does

Seeded keys come from `ato.service-accounts.keys`. Only the SHA-256 of the secret is stored. Demo secrets use the `atos_demo_` prefix. A live secret is anything matching `atos_live_` plus 20 or more characters, which gitleaks and `SecretPatterns` both flag.

`POST /api/v1/internal/tokens` requires:

- `X-Api-Key` equal to the secret
- `X-Key-Timestamp` within `ato.service-accounts.signature-skew`
- `X-Key-Signature` = hex HMAC-SHA256 of `timestamp + newline + METHOD + newline + path + newline + sha256(body)`, keyed by the secret

The response is a `sat_` token, valid for `ato.service-accounts.token-ttl` (15 minutes), with a subset of the key's scopes. Later calls send that bearer. Revoking the key also kills tokens already issued for it.

| Check | Code | Revokes the key? |
| --- | --- | --- |
| Bad signature, unknown key, or stale timestamp | `401 KEY_SIGNATURE` | No |
| Key already revoked | `401 KEY_REVOKED` | Already revoked |
| Key expired | `401 KEY_EXPIRED` | No |
| Allow-list set and the IP is outside it | `403 KEY_IP_DENIED` | No |
| Country or ASN differs from the last accepted call | `401 KEY_ANOMALY` | Yes |
| Token exchanges in a minute above `velocity-limit` | `401 KEY_VELOCITY` | Yes |

`KeyUsePolicy` is the order of those decisions. An allow-list miss does not revoke, so a bound key can still be used from home after a denied call. An anomaly revokes that credential. The next call, even from the original IP, is `KEY_REVOKED`. Another key is not affected, including from the address that tripped the anomaly. That is the "block the credential, not the IP" rule.

Scopes used today: `audit:read`, `tokens:issue`, `secrets:scan`, `keys:revoke`. `GET /api/v1/internal/audit/verify` needs `audit:read`. `POST /api/v1/internal/secrets/scan` needs `secrets:scan`. `POST /api/v1/internal/keys/revoke` needs `keys:revoke`.

## Detection and response

Denied and revoked calls write `SERVICE_KEY_DENIED` and `SERVICE_KEY_REVOKED` with the key name, reason, IP, country, and ASN. A revoke also mails `ato.alerts.security-mailbox`. Metrics: `ato.service_key.denied`, `ato.service_key.revoked`, `ato.service_token.issued`.

ASN and country come from `StubAsn` and `StubGeoIp`. They are the same kind of stub as the login geo table, not a live registry.

## Secret scanning

`.gitleaks.toml` extends the default rules and adds `ato-live-service-key`. `.github/workflows/secret-scan.yml` runs gitleaks on push and pull request. `SecretPatterns` is the in-process scan used by the internal endpoint and by unit tests. Demo keys are allow-listed by the `atos_demo_` regex so the local stack can boot.

## What is not in this process

There is no mutual TLS terminator here. Signing plus the IP allow-list is the binding this service enforces. Cloud audit logs are not pulled. The runbook says how an operator uses those logs, revokes the provider credential, and rotates anything this service still trusts.
