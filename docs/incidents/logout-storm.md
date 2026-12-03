# Dealer signs in and is immediately logged out

Someone who already holds a session tries to revoke the owner's session, or revokes sessions in a burst, so the real dealer cannot stay signed in. A second session from a new device at the same time is the usual companion signal.

## Attack tree

See the force-logout tree in [../threat-model.md](../threat-model.md). STRIDE: denial of service against the owner, and elevation if the attacker's session is the one left standing.

## What the service does

An owner device is a trusted device whose first country matches the dealer's account country. Registration from the home network creates that row. A pending or foreign device is not an owner device.

| Behavior | Result |
| --- | --- |
| Unknown device calls `POST /api/v1/sessions/{id}/revoke` on an owner-device session | `403 OWNER_SESSION_PROTECTED`. The owner session stays. The caller is locked and audited as `LOGOUT_STORM`. |
| Owner device calls `POST /api/v1/sessions/owner-wins` | Sessions that are not owner devices are revoked. Response `OWNER_WINS` with `attackerSessionsLocked`. |
| Login from a new device while another fingerprint is still open | Audit `CONCURRENT_SESSION` and a mail. The risk score is not changed by this signal, so a home login is not punished. |

`SessionRevocationPolicy.protectOwner` is the pure rule: protect when the actor is not an owner device and the target is.

## Detection and response

The storm mail subject is `ato-shield session revocation`. Metric `ato.logout.storm`. The owner can still use the home session, then call owner-wins or the "this wasn't me" link. Owner-wins does not revoke other sessions that belong to an owner device, so a second home browser stays signed in.

## Residual risk

A device that completes step-up from the dealer's own country is stored as an owner device. A stolen laptop at home is not distinguished from the dealer by country alone. The step-up and the concurrent-session mail are the remaining signals.
