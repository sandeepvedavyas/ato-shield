# Decision records

Short records of decisions that are visible in the code.

| ADR | Decision |
| --- | --- |
| [0001](0001-no-account-lockout.md) | Bad passwords do not lock the dealer account |
| [0002](0002-argon2-with-bcrypt-verify.md) | Argon2id for new hashes, bcrypt still verifies |
| [0003](0003-step-up-is-not-a-fresh-login.md) | A low-risk login does not set `step_up_until` |
| [0004](0004-payout-cooling-off.md) | IBAN changes wait 24 hours |
| [0005](0005-hash-chained-audit-log.md) | Audit rows are a hash chain in Postgres |
| [0006](0006-heuristics-over-the-model.md) | Fraud heuristics outrank the model |
| [0007](0007-hibp-k-anonymity-and-offline-stub.md) | HIBP k-anonymity, offline corpus by default |
| [0008](0008-client-ip-header-off-by-default.md) | `X-Client-Ip` is ignored unless configured |
| [0009](0009-boot-3-5-and-kotlin-1-9.md) | Spring Boot 3.5.16 and Kotlin 1.9.25 |
| [0010](0010-kafka-must-not-fail-login.md) | A Kafka failure does not fail login |
