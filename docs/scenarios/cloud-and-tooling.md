# Cloud and tooling credential patterns

This is a catalog of ways a platform cloud account or an internal tool credential gets abused. It sits next to the leaked-key case in [../incidents/leaked-service-credentials.md](../incidents/leaked-service-credentials.md). The operator steps are [../runbooks/leaked-cloud-credentials.md](../runbooks/leaked-cloud-credentials.md).

ato-shield does not connect to a cloud provider. Where the table says **implemented**, the same control exists for this service's own keys. Where it says **runbook**, a person uses the provider console and the playbook. Where it says **roadmap**, the repo neither enforces it nor pretends to.

Coverage words:

- **implemented** — code in this repo enforces it for ato-shield credentials.
- **partial** — the service shows the control on its own keys, and the same idea applies to the provider, but there is no provider API client here.
- **runbook** — detected and cleaned up by the playbook, not by a connector.
- **roadmap** — not built.

## Catalog

| Pattern | How it starts | Detection | Containment | Prevention | Coverage |
| --- | --- | --- | --- | --- | --- |
| AWS access key in a repo or CI log | Long-lived `AKIA` key committed or printed | Secret scan, CloudTrail from a new IP | Disable the key, not the IP | Short-lived roles, gitleaks in CI | partial |
| SSRF to IMDSv1 | App fetches `169.254.169.254` and returns role credentials | CloudTrail from the instance role in an unexpected API | IMDSv2 required, revoke the role session | IMDSv2 hop limit, no SSRF to link-local | roadmap |
| Over-broad role and `iam:PassRole` | A role that can pass a stronger role to a new workload | New instance profile or function role in CloudTrail | Delete the new role binding, restrict `PassRole` | Permission boundaries, no `iam:*` on app roles | runbook |
| Public object bucket | ACL or policy allows `Principal: *` | Storage access logs, public-access analyzer | Block public access | Account-level public-access block | runbook |
| Audit trail disabled | `StopLogging` or a deleted trail | A gap in the trail, or a copy of the trail in another account | Turn logging on from a break-glass role | Trail delivered outside the account, alert on `StopLogging` | runbook |
| Mining on a stolen account | New compute in a cheap region | Cost spike, new instance types, CloudTrail `RunInstances` | Disable the key, stop the instances | Quotas, restricted regions, no long-lived keys | runbook |
| Key reused across proxies | Same key, rotating source IPs | New ASN or country on that key id | Revoke the key. Other keys keep working | Anomaly on the credential, not an IP ban | partial |
| GCP service-account JSON key | Downloaded key file in a repo or laptop | Secret scan, audit log `GenerateAccessToken` from a new IP | Delete the key id on the service account | Workload identity, no downloaded keys | partial |
| GCP metadata server | SSRF or a local process reads the metadata token | Audit log shows the attached account calling unusual APIs | Require the metadata header, restrict the account | Metadata concealment, least privilege | roadmap |
| Over-broad GCP IAM | `roles/owner` or a project-wide binding | Policy analyzer, new binding in the audit log | Remove the binding | Custom roles, no primitive owner for apps | runbook |
| Public GCS bucket | `allUsers` object viewer | Public access scan | Remove `allUsers` | Public access prevention | runbook |
| GCP audit logs off | Data access logs never enabled, or a sink deleted | Missing data-access entries | Re-enable from a project that the key cannot edit | Sinks to a separate project, alert on sink deletion | runbook |
| Workload identity misconfig | A repo or cluster identity can impersonate a strong account | `serviceAccountTokenCreator` on an unexpected member | Remove the binding | One identity per workload, no token creator on humans | runbook |
| Azure SAS token | A storage signature with a long expiry and wide rights leaked | Storage logs show the signature from a new network | Rotate the account key or stored-access policy so the signature dies | Short expiry, user-delegation SAS, no account-key SAS in apps | runbook |
| Managed identity abuse | Code running as the identity is tricked into calling the metadata endpoint | Activity log shows the identity outside its normal operations | Restrict the identity, isolate the workload | Least privilege, no metadata SSRF | roadmap |
| Directory consent phishing | A user grants an external app broad directory rights | Consent grant event, new app with mail or directory scopes | Revoke the grant, disable the app | Admin consent only, no user consent for directory scopes | runbook |
| GitHub or GitLab PAT | Personal token in a dotfile, log, or chat | Secret scan, token used from a new IP or for admin APIs | Revoke the token and its sessions | Fine-grained tokens, SSO, no classic PATs | partial |
| Workflow injection | Untrusted pull-request text reaches a `run:` script that prints secrets | Unexpected workflow run, secret used just after a fork PR | Revoke the token the job held, pin actions | No `pull_request_target` with secrets on untrusted code, pin SHAs | runbook |
| Dependency confusion | A public package name shadows a private one and runs in CI | New package version, outbound call during install | Yank the job's credentials, remove the package | Internal registry only, package pinning | runbook |
| CI secret exfiltration | A changed pipeline prints or uploads the secret store | Pipeline diff, secret used from outside CI | Rotate every secret that job could read | OIDC to the cloud, no long-lived CI secrets | runbook |
| Workforce SSO compromise | IdP session cookie or admin is taken, then apps are opened | IdP log: new device, MFA fatigue, new admin | Revoke IdP sessions, freeze the admin, rotate app tokens | Phishing-resistant MFA, no SMS, session binding | partial |
| Chat, tracker, or wiki token | A bot token pasted into a ticket or a page | Token used to read private rooms or export pages | Revoke the bot, purge the page | No tokens in tickets, short-lived installs | runbook |
| OAuth app abuse | A third-party install keeps refresh tokens after a dealer is removed | New grant, offline access, unusual API volume | Revoke the install and its refresh tokens | Least scope, expiring grants, admin review | roadmap |
| Kubernetes dashboard or token | Dashboard on a public port, or a pod token in an image | Anonymous API calls, token used outside the cluster | Remove the route, rotate the account | No public dashboard, short-lived projected tokens | roadmap |
| Terraform state | State file in a public bucket contains keys and database URLs | State download from a new principal | Rotate every secret in that state | Encrypted remote state, no secrets in state if you can avoid them | runbook |
| Image with a baked secret | `ENV` or a layer contains a key | Image scan, key used from the registry's region | Rebuild without the layer, revoke the key | Build secrets that are not committed to a layer | runbook |
| Payment-provider API key | Secret key for charges or payouts checked in or logged | Charges or transfers from a new IP, test-mode key used live | Roll the key in the provider dashboard | Restricted keys, no secret key in the browser | runbook |
| Email-provider API key | Transactional mail key used to send phishing | Volume spike, new sender, complaints | Roll the key, pause sending | Domain auth, separate keys per app, no key in the client | runbook |

## AWS

### Access keys in repos and CI logs

A long-lived access key is committed, echoed in a failed script, or left in a container layer. The key id often starts with `AKIA`. Anyone who can read the repo or the log can sign requests from their own network.

Detection is a secret-scan hit plus the provider audit log showing that key from a new network. Containment is disabling the key. An IP block misses the next proxy. Prevention is a role assumed by the workload, and the gitleaks job in `.github/workflows/secret-scan.yml`. `SecretPatterns` flags `AKIA` followed by 16 uppercase characters inside text submitted to the internal scan endpoint. That is a detector, not a call to AWS.

### SSRF to IMDSv1

The instance metadata address answers without a session header on v1. A server-side request forgery in an application returns the role credentials to the caller.

This repo has no metadata client and no SSRF sink for that address. Treat it as roadmap for the application, and as a platform control: require IMDSv2 and a hop limit of 1. If it happens, the role's audit log is the source of truth, and the runbook's revoke step applies to that role.

### `iam:PassRole` and wide roles

A role that can pass any role to a new function or instance lets a caller create a workload that is stronger than they are. Detection is a new role attachment. Containment is deleting that attachment and replacing the policy with an explicit pass-role list. This service cannot see IAM. The runbook's eradicate step is where that check lives.

### Public buckets

A bucket policy with a wildcard principal exposes objects, including state files and logs that contain more keys. Detection is the provider's public-access finding. Containment is the account-level block. Not implemented in this process.

### Trail disabled

Turning off the audit trail hides the rest of the intrusion. A second account should receive a copy of the trail and alert on the stop call. If there is a gap, rotate every key that existed during the gap. The ato-shield hash chain is a different log. It does not replace the cloud trail.

### Mining

New instances in an unused region, often GPU shapes, show up as cost and as `RunInstances`. Disable the key first so the caller cannot start replacements, then stop the instances. Quotas and a region allow-list are the prevention. Roadmap for any automatic response here.

### Rotating IPs

The same key is used through proxies. The stable field is the key id, not the address. `KeyUsePolicy` does this for ato-shield keys: a new country or ASN revokes that credential (`KEY_ANOMALY`), and a later call from the original IP is `KEY_REVOKED`. A different key from the bad IP still works. CloudTrail needs the same grouping, done by an operator or a future connector. Coverage is partial.

## GCP

### JSON service-account keys

A downloaded key is a long-lived file. It shows up in repos and laptops the same way an AWS key does. Delete the key id on the service account. Prefer workload identity so there is no file to leak. The ato-shield seeder stores only a hash and issues 15-minute tokens. That is the same shape, applied to this API, not to GCP.

### Metadata server

The metadata address on a GCP instance will hand a token to a process that sends the right header. An SSRF that can set that header steals the attached account. Same roadmap as IMDSv1: do not run a fetcher for that address, and keep the attached account small.

### Broad bindings and public buckets

Primitive owner, or `allUsers` on a bucket, is a configuration finding. The runbook's recover step puts the intended policy back from a reviewed change. This repo does not call the resource manager.

### Audit logs off

Data access logs are off unless someone turns them on. A sink in the same project can be deleted by the same key. Send logs to another project and alert on sink deletion. Runbook only.

### Workload identity

A binding that lets a repo or a Kubernetes service account impersonate a powerful account is a second long-lived credential. Remove `serviceAccountTokenCreator` from anyone who does not deploy that one workload. Runbook only.

## Azure

### SAS tokens

A shared-access signature is a URL that carries its own rights and expiry. A long-lived signature with write or list rights is a key. Storage logs show it being used after it left the company. Rotate the stored-access policy or the account key so existing signatures fail. Prevention is a short expiry and user-delegation signatures. Runbook only.

### Managed identity

Code that can reach the instance metadata endpoint acts as the identity. Containment is the same as the other metadata cases, plus removing the identity's role assignments that were added during the window. Roadmap for detection inside this service.

### Directory consent phishing

A user approves an external application and that application reads mail or directory data. The directory audit log shows the consent. Revoke the grant and disable the application. Require an administrator for any consent that can read mail. The MFA-fatigue control in this service is the dealer-account version of "do not let repeated prompts become a yes." It does not see directory consent. Coverage for the directory case is runbook. Coverage for dealer OTP fatigue is implemented.

## Source hosts, CI, and other tools

### Personal access tokens

A GitHub or GitLab personal token in a shell history or a chat paste can admin the repo that holds the deploy key. Secret scanning on those hosts, plus the gitleaks workflow here, is the push-side control. Revoke the token. Fine-grained tokens and SSO are the prevention. Partial, because this repo scans its own tree and its own key prefix, not the whole source host.

### Workflow injection and dependency confusion

Untrusted pull-request content that is interpolated into a shell line can print secrets. A public package that wins over a private name runs in the install step. Both are supply-chain paths. The runbook says to revoke what the job could read and to pin actions and packages. Not enforced by ato-shield.

### CI exfiltration

A pipeline change that uploads the secret store is the common form. Prefer OIDC into the cloud account so the CI system never holds a long-lived key. If it did, rotate every secret that job could see, not only the one you found in the log.

### Workforce identity

A stolen IdP session is a skeleton key for every app behind it. Detection is a new device, a burst of prompts, and a new admin. Containment is revoking IdP sessions and the downstream tokens. This service's dealer step-up, fatigue cap, and session revoke are the same ideas for a dealer. They are not an IdP. Call the dealer side implemented and the workforce IdP partial: the runbook covers it, the code does not speak to an identity provider.

### Chat, tracker, and wiki tokens

Bot tokens get pasted into tickets and pages, then used to export data or post as the bot. Revoke the bot and purge the page. There is no connector here. Runbook.

### Third-party OAuth

An installed app keeps a refresh token after the employee leaves. Detection is a grant with offline access and odd volume. Revocation is in the identity provider or the app's admin. Roadmap for this service. Dealer sessions are revoked by "this wasn't me" and by owner-wins, which is the dealer-shaped version of the same response.

### Kubernetes

An exposed dashboard or a pod token copied out of a running container is a cluster admin in the worst case. Remove the public route and rotate the account. Projected tokens with a short life are the prevention. Roadmap here. The service-credential design (short TTL, scope, revoke) is the application-level cousin.

### Terraform state and images

State files and image layers are secret stores people forget. A public state bucket or a `ENV KEY=...` layer is a leak of every password that passed through that build. Rotate what was inside, encrypt state, and stop writing secrets into layers. The gitleaks job catches a key that is still in git. It does not scan old image layers. Runbook for the image and the state file.

### Payment and email provider keys

A secret key for a payment provider can move money or refund it. A key for a transactional email provider can send phishing that looks like the marketplace. Both are detected in the provider's own log as a new caller or a volume spike, and both are fixed by rolling the key in that provider's dashboard. This service will flag the text if it matches the live-key or cloud-access-key patterns and someone submits it to the scan endpoint. It does not call the payment or email provider. Runbook.

## How this maps back to ato-shield

| Idea in the catalog | Control in this repo |
| --- | --- |
| Do not trust a long-lived bearer | `sat_` tokens last `ato.service-accounts.token-ttl` |
| Bind the caller | IP allow-list and HMAC of timestamp, method, path, and body hash |
| A new network is the signal | `KEY_ANOMALY` on country or ASN, `KEY_VELOCITY` on rate |
| Block the key, not the internet | `KEY_REVOKED` from every IP, other keys unaffected, `KEY_IP_DENIED` does not revoke |
| Find the secret before it is used | `.gitleaks.toml`, CI workflow, `POST /api/v1/internal/secrets/scan` |
| A person still has to clean the account | [../runbooks/leaked-cloud-credentials.md](../runbooks/leaked-cloud-credentials.md) |
