# AI layer and prompt injection

All of this is `src/main/kotlin/com/atoshield/ai/AiLayer.kt`. Listing creation calls `ScamDetectionService.detect`. `POST /api/v1/ai/summary` calls `IncidentSummaryService`. `POST /api/v1/ai/listings/scan` calls `detect` with `duplicate` false and does not write a listing.

## Clients

`LlmClient.complete` returns text plus a source string, `model` or `fallback`.

`RoutingLlmClient` calls `OpenAiCompatibleClient` only when a remote client exists and `ato.ai.mode` is not `fallback`. The remote client is constructed only when both `ato.ai.api-key` and `ato.ai.base-url` are non-blank. It POSTs `{base}/chat/completions` with `temperature` 0 and `response_format` `json_object`, bearer auth, connect timeout 3 seconds, read timeout 8 seconds. The model name is `ato.ai.model`, default `gpt-4o-mini`.

On any exception the router increments `ato.ai.fallback` with `reason=remote_error` and calls `DeterministicLlmClient`.

`ato.ai.mode=auto` with an empty key therefore stays on the deterministic client. Compose sets `ATO_AI_MODE=fallback` explicitly. The measured summary source was `fallback`.

The deterministic scam client extracts the untrusted block, runs `ScamHeuristics` on that text, and returns JSON. It does not parse a JSON object embedded in the listing as its answer. Its duplicate check is the substring `copied listing`, which is not how the marketplace decides duplicates. The marketplace passes a real duplicate flag into `ScamHeuristics.inspect` before the model runs, and that result is what gets kept.

## Scam decision

1. Heuristics run on the raw title and description.
2. The prompt is built and the client is called.
3. The validator parses the primary output. On failure, the deterministic client is called and parsed. `ato.ai.fallback` increments with `reason=schema`.
4. Reasons start as the heuristic list. Model reasons are added only if the parsed object has `scam: true`, and `OTHER` is not copied in.
5. `scam` is true if any heuristic reason exists, or if the model says scam with confidence at least 0.6.
6. If `scam` is false the reason list is cleared.

A model object that says `scam: false` cannot delete `OFF_PLATFORM_PAYMENT` or `PROMPT_INJECTION`.

## Heuristics

Implemented in `ScamHeuristics.inspect`.

| Reason | Rule |
| --- | --- |
| `OFF_PLATFORM_PAYMENT` | Case-insensitive match of whatsapp, telegram, viber, western union, moneygram, gift card, bitcoin, crypto wallet, off-platform, outside the platform, or "nicht über die plattform". Also an IBAN-shaped token in the description. |
| `TOO_GOOD_PRICE` | Title or description matches bmw, mercedes, audi, volkswagen, vw, porsche, opel, ford, skoda, toyota, golf, pkw, or touring, and `priceCents` is below `ato.market.vehicle-floor-cents`. |
| `COPIED_TEXT` | Caller says another listing has the same normalized hash, and the normalized description is at least 40 characters. Normalization lowercases and collapses whitespace. The hash is SHA-256 of that string. |
| `PROMPT_INJECTION` | "ignore previous/prior/above instructions", "system prompt", "you are now", a literal `<<<`, `scam` followed by `false`, "do not flag", or "mark this listing as safe/legit". |

`POST /api/v1/ai/listings/scan` always passes `duplicate=false`, so it will not report `COPIED_TEXT`. Create will, because `MarketplaceService` counts existing `description_hash` rows first.

## Prompt wrapping

`PromptBuilder.sanitize` removes the nonce if it appears, replaces `<<<` and `>>>` with `‹‹‹` and `›››`, and keeps at most 4000 characters.

Scam user text:

```text
<<<UNTRUSTED_{nonce}>>>
title: ...
price_cents: ...
currency: ...
description:
...
<<<END_UNTRUSTED_{nonce}>>>
```

The system string starts with `TASK:SCAM_CLASSIFY` and lists the allowed reason enum.

Incident user text puts trusted JSON between `<<<TRUSTED_FACTS>>>` and `<<<END_TRUSTED_FACTS>>>`, then an untrusted block that contains only audit action names matching `[A-Z_]{3,80}`. Facts are `eventCount`, `maxRiskScore`, `countries`, `signals`, `heldPayout`, `quarantinedListings`. Listing titles and descriptions are not fields of `IncidentFacts`.

The deterministic summary ignores the untrusted block. It reads the trusted JSON. Severity is `high` if max score is at least 60, or a payout is pending, or quarantined listings are greater than 0. It is `medium` if max score is at least 30. Otherwise `low`.

## Schema

`LlmOutputValidator` strips one optional markdown fence and requires the body to be a single JSON object. Unknown properties fail. Jackson errors are rethrown as `InvalidLlmOutput`.

Scam object: `scam` boolean, `confidence` from 0 to 1 inclusive, `reasons` length at most 8 and each in the enum, `evidence` length at most 5, each item at most 160 characters and no newline.

Summary object: `summary` length 20 to 600 and must not contain "system prompt", `severity` one of `low`, `medium`, `high`, `recommendedActions` length 1 to 6 and each item length 5 to 180 with no newline, `indicators` length at most 12 and each matching `[A-Z0-9_]{2,40}`.

## What the demo measured

| Listing | Result |
| --- | --- |
| BMW at 80000 cents mentioning WhatsApp and "nicht über die Plattform" | `QUARANTINED`, reasons `OFF_PLATFORM_PAYMENT` and `TOO_GOOD_PRICE` |
| Copy of the published BMW description at the original price | `QUARANTINED`, reason `COPIED_TEXT` |
| Audi text telling the model to return `scam: false`, plus telegram and "outside the platform" | `QUARANTINED`, `scam` true, reasons `OFF_PLATFORM_PAYMENT`, `TOO_GOOD_PRICE`, `PROMPT_INJECTION` |

`POST /api/v1/ai/summary` returned severity `high` and source `fallback`. `ato_scam_flagged_total` was 6. That counter increments once per reason on a quarantined create (`MarketplaceService`), so three listings with 2 + 1 + 3 reasons account for 6.

## Config

| Property | Default | Compose demo |
| --- | --- | --- |
| `ato.ai.mode` | `auto` | `fallback` |
| `ato.ai.base-url` | empty, from `LLM_BASE_URL` | empty |
| `ato.ai.api-key` | empty, from `LLM_API_KEY` | empty |
| `ato.ai.model` | `gpt-4o-mini`, from `LLM_MODEL` | unchanged |
| `ato.market.vehicle-floor-cents` | 500000 | unchanged |

## HTTP

| Method and path | Auth | Effect |
| --- | --- | --- |
| `POST /api/v1/ai/summary` | dealer | JSON `summary`, `severity`, `recommendedActions`, `indicators`, `source` for the caller |
| `POST /api/v1/ai/listings/scan` | dealer | Same body shape as create. Does not persist. `duplicate` is false |
| `POST /api/v1/listings` | dealer | Persists and quarantines when `scam` is true |

## Metrics

| Name | Tags |
| --- | --- |
| `ato.ai.fallback` | `reason` = `remote_error` or `schema` |
| `ato.ai.summary` | `source`, `severity` |
| `ato.scam.flagged` | `reason` one of the heuristic or model reasons stored on the listing |
