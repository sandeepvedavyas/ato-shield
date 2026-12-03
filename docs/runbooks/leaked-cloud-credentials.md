# Runbook: leaked cloud credentials

Use this when a key, token, or config file for a cloud account, a CI job, or an internal API has been exposed. The account in question is the platform's own cloud account or ato-shield's service credentials. This is not a dealer password reset.

Work the phases in order. Do not start a long forensic copy before the credential is dead.

## 1. Contain

1. Name the credential. Record the key id, the project or subscription, and where it was seen (repo, log, image, ticket, chat).
2. Stop new use. In the cloud console, disable or delete that key. Do not only block the last IP. The next call will come from somewhere else.
3. If the key is an ato-shield service credential, call `POST /api/v1/internal/keys/revoke` with a token that has `keys:revoke`, or rely on `KEY_ANOMALY` / `KEY_VELOCITY` if the service already revoked it. Confirm a later call from the original network returns `KEY_REVOKED`.
4. Revoke active sessions minted from that key: cloud console "sign out all", short-lived tokens, and any `sat_` tokens. This service drops `sat_` tokens when the parent key is revoked.
5. If a workload is mining, spamming, or opening buckets, stop those workloads and close public access in the same change window. Do this after the key is disabled so the caller cannot undo it.

## 2. Revoke

Revoke the credential itself, not the network it was used from.

| Kind of secret | Revoke |
| --- | --- |
| Cloud access key | Disable, then delete. Remove it from instance profiles and from CI variables. |
| Service-account JSON key | Delete the key on the account. Prefer workload identity so a new JSON key is not created. |
| Shared-access signature or account key for object storage | Rotate the account key or drop the policy that honored the signature. |
| Source-host personal access token | Revoke the token and the sessions that accepted it. |
| Cluster service-account token | Delete the secret and rotate the account. Remove exposed dashboards from the network. |
| ato-shield service key | `KEY_REVOKED` or `POST /api/v1/internal/keys/revoke`. |

A second key that was not exposed stays valid. That is how you tell a credential block from an IP block.

## 3. Rotate

1. Issue a new secret with a shorter scope than the one that leaked. For this service, put only the scopes the job needs on `ato.service-accounts.keys`, set an allow-list when the caller has a stable network, and keep the token TTL at 15 minutes.
2. Store the new secret in the workload's secret manager. Do not commit it. Live material matching `atos_live_` plus 20 characters should fail `.gitleaks.toml`.
3. Restart workloads so they drop the old value from memory.
4. Confirm the new key works from the expected network and fails from a network outside the allow-list (`KEY_IP_DENIED` when a list is set).

## 4. Audit logs

Pull the provider's audit log for the key id, not for a single IP. Keep the export outside the account that was exposed.

Look for:

- Calls from a new ASN, country, or user agent.
- `CreateAccessKey`, role assumption, policy attachment, or a new key on a service account.
- Object storage ACL or IAM binding changes, especially public access.
- Logging disabled, trails deleted, or sinks edited.
- New compute, new buckets, or DNS changes.
- For this service: audit actions `SERVICE_KEY_DENIED`, `SERVICE_KEY_REVOKED`, `SERVICE_TOKEN_ISSUED`. `GET /api/v1/internal/audit/verify` checks the hash chain. `GET /api/v1/audit` is the dealer view and is not the cloud log.

If the audit log was turned off, treat the window with no logs as untrusted and rotate every key that existed in that window.

## 5. Scope the blast radius

1. List every policy the key had, not the policy you hoped it had.
2. List resources created or changed while the key was valid. Include new keys, new roles, public buckets, and new runners.
3. List dealers or buyers only if an internal API was used to change them. This service's dealer audit chain is separate from the cloud log. Read both.
4. Write down what you cannot see because logging was off.

## 6. Eradicate persistence

Attackers leave a second path in. Check and remove:

- Extra keys on the same account, including keys created after the first alert.
- New roles, bindings, and federation that trusts an unexpected identity.
- New CI variables, runner registrations, and workflow files.
- Startup scripts, container images, and instance user-data that embed the old secret.
- Mailbox rules and OAuth grants that forward reset mail.
- For a cluster: unexpected RoleBindings and tokens mounted into workloads.
- For this service: rows in `service_credentials` with a `revoked_at` that you did not set, and any key whose `last_country` changed.

## 7. Recover

1. Restore logging first if it was disabled.
2. Put public storage back to private. Re-apply the intended IAM from a reviewed change, not from a console click you cannot diff.
3. Redeploy workloads with the rotated secret.
4. Tell the dealers only if their data or payout account was changed. Use the dealer mails this service already sends for email, password, payout, and session revocation. Do not send a cloud key in that mail.
5. Watch `ato.service_key.denied` and the provider audit log for the old key id. Any success with the old id means revoke did not stick.

## 8. Postmortem

Record:

- Which secret, where it leaked, and how long it was valid.
- The first abnormal country, ASN, or API call, and the time revoke finished.
- What the key could do versus what it did.
- Which control would have made the leak useless (short TTL, allow-list, no long-lived JSON key, secret scanning on the repo that missed it).
- The audit-chain head hash if dealer data changed, so a later edit of `audit_log` is visible.

Do not name a customer, a city of a real dealer, or a loss amount in the write-up stored in this repo. Keep that in the private incident channel.
