# ADR-0086: The credential's kind selects between the two fixed Codex routes

- Status: accepted
- Date: 2026-12-19
- Deciders: the operator
- Clarifies: ADR-0085 (capture additional wire formats), decisions 1 and 6

## Context

Codex reaches the client service through one configured base URL. That URL
names one of two route families: the API route (`/v1/…`) or the login route
(`/backend-api/codex/…`). Each family is bound to one fixed provider.

Codex sends whichever credential the user last logged in with. The base URL
is written by setup and does not follow a later login. When the two disagree,
an API key is sent to the login provider or a login token to the API provider.
The provider refuses it, the harness stops working until setup is run again
with administrator rights, and a credential has been sent to a provider it was
not issued for.

ADR-0085 decision 6 requires each provider credential to reach only its
intended upstream. Decision 1 binds each permitted route to a configured
upstream and accepts no client-supplied destination. The existing fallback
test states that the provider is chosen from the route, never from a header.
A fixed base URL satisfies decision 1 but breaks decision 6 whenever the login
changes.

## Decision

The client service reads the kind of the `Authorization` credential on a Codex
Responses or model-catalog request and places the request on the route family
that kind belongs to, before anything else reads the route.

1. **Two kinds are recognised.** An API key by its `sk-` prefix. A login token
   by its compact signed-token shape: three non-empty dot-separated parts, the
   first beginning `eyJ`.
2. **Only the exact paths move.** `/responses` and `/models` under the two
   families. No other path, method or format is affected.
3. **An unrecognised or absent credential does not move.** It stays on the
   route the configuration chose. The service never guesses and never retries
   a request on the other route.
4. **The destination set does not grow.** The provider is still chosen from
   the route alone, and the two routes keep their fixed providers. The request
   cannot name a host, a scheme or any path outside the two families. This is
   how decision 1 of ADR-0085 is read: the credential selects among permitted
   routes; it does not supply a destination.
5. **The choice is made once.** The core path and the outage path both read
   the route after it is set, so they cannot disagree.
6. **Only the kind is read.** The credential is not logged, journaled, kept or
   compared with any stored value. The account identifier is still removed
   from requests on the API route.

The configured route remains the default for credentials of neither kind.

## Alternatives considered

- **Keep the fixed route and require setup to be re-run after a login
  change.** This is the behaviour that failed: the mismatch is silent until
  the provider refuses the request, the fix needs administrator rights, and
  the credential has already gone to the wrong provider.
- **Refuse a mismatched request with an explanation.** Stops the wrong-provider
  send, but the harness still breaks on every login change and the user must
  still re-run setup. It reports the problem instead of removing it.
- **Detect the login at setup or update time and write the matching route.**
  Correct only until the next login. The setting and the credential drift
  apart again with no event to trigger a rewrite.
- **Select the route from the account-identifier header.** That header is
  optional and can accompany either credential. The credential itself is the
  thing the provider checks, so its kind is the reliable signal.
- **Decide in the core.** The outage path sends directly from the client
  service, so the client must make the same choice anyway. Two places deciding
  is two places that can disagree.

## Consequences

Changing between ChatGPT login and an API key needs no setup step. Each
recognised credential reaches only its own provider, on both forwarding paths.
The core is unchanged: it still receives one of the two exact routes and binds
each to its configured upstream.

The route recorded for a request is the route actually used, which may differ
from the path the harness asked for.

The managed route setting no longer restricts which login may be used. An
installation that needs to hold users to one authentication mode needs a
separate, explicit control; none exists today.

Recognition depends on the provider's credential formats. If a format changes,
that credential is treated as unrecognised and stays on the configured route:
the earlier behaviour, not a wrong-provider send. The recognisers then need an
update.

OAI-024 covers the selection table, both forwarding paths and the absence of
the credential from logs. Reversing this decision means removing the selection
and its tests; no stored data, protected string or schema depends on it.
