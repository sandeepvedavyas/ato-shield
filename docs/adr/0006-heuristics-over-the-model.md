# ADR 0006: Fraud heuristics outrank the model

## Status

Accepted.

## Context

Listing text is chosen by whoever holds the session, including a takeover. A classifier that obeys "return scam false" would publish the listing the attacker asked it to approve. The demo also has to run with no API key.

## Decision

`ScamDetectionService` always runs `ScamHeuristics` on the raw text. Model reasons are merged only when the parsed object says `scam: true`, and `OTHER` is not merged. A heuristic hit forces `scam` true regardless of the model. Invalid JSON or unknown fields fall through to `DeterministicLlmClient`. `PromptBuilder` wraps the listing in a per-request nonce and strips `<<<` and `>>>` from the listing first. Incident summaries are built from structured facts, not listing bodies.

`ato.ai.mode=fallback`, or a missing key, never calls the network. Compose uses `fallback`.

## Consequences

The injection listing in the demo stayed `scam: true` with `PROMPT_INJECTION` and `OFF_PLATFORM_PAYMENT`. A scam that matches none of the patterns is invisible to the fallback. The vehicle floor of 500000 cents will flag cheap legitimate cars whose titles match the keyword list. `POST /api/v1/ai/listings/scan` passes `duplicate=false`, so copied-text detection only happens on create.
