# ADR 0008: Do not trust X-Client-Ip unless configured

## Status

Accepted.

## Context

Risk, stuffing, and rate limits key off the client IP. The demo has no proxy, and the script must show a remote-region address while the TCP peer is the Docker host. Trusting a browser-supplied header on a public port lets the client choose their rate-limit bucket and their country.

## Decision

`ato.trust-client-ip-header` defaults to false. `clientIp` then uses `request.remoteAddr`. When the flag is true, the named header (default `X-Client-Ip`) is used only if it matches `^[0-9a-fA-F:.]+$` and is at most 64 characters. Compose sets `ATO_TRUST_CLIENT_IP_HEADER=true`.

## Consequences

The measured demo's countries and the `/24` stuffing signal depend on that flag. A deployment that turns it on has to overwrite the header at the edge. The stub GeoIP only knows documentation prefixes, so a real client IP becomes country `ZZ` and does not produce impossible travel.
