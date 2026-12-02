# ADR 0009: Spring Boot 3.5.16 and Kotlin 1.9.25

## Status

Accepted.

## Context

The project target is the latest stable Spring Boot 3.x line and a Kotlin version that line supports. Boot 3.5.16 is the last open-source 3.5 release. The 3.5 dependency baseline rejects Kotlin 2.

## Decision

`build.gradle.kts` pins Spring Boot plugin `3.5.16`, Kotlin JVM plugin `1.9.25`, and Java toolchain 21. WebAuthn uses webauthn4j 0.29.7 because that line still depends on Jackson 2, which Boot 3.5 manages. Later webauthn4j releases moved to Jackson 3.

## Consequences

The app does not pick up Boot 4 fixes. Moving to Boot 4 is a planned upgrade, not a patch. Kotlin stays on 1.9 language features.
