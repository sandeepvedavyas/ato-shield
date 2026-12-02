# ADR 0010: A Kafka outage does not fail login

## Status

Accepted.

## Context

Login events and `risk.flagged` are how another system could watch the marketplace. They are not the authorization decision. Tying the HTTP response to the broker would make a broker restart an authentication outage.

## Decision

`SecurityEventPublisher.send` calls `KafkaTemplate.send` and handles both a thrown exception and a failed future. Either increments `ato.kafka.publish` with `result=failure` and logs the exception class. The HTTP thread does not wait for ack beyond scheduling the send. `spring.kafka.admin.fail-fast` is false, and the listener sets `missing-topics-fatal` false. Topics are still declared as `NewTopic` beans with one partition and replication factor 1. Producer `acks` is `all` when the broker is up.

The in-process `SecurityEventListener` only counts deliveries. It does not enforce policy.

## Consequences

A dropped event is visible as a metric, not as a retried command. There is no transactional outbox. A successful login can exist in Postgres and be missing on `ato.login.events` if the send fails after the commit. The audit row is the durable record.
