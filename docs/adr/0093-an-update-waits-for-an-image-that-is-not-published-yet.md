# ADR-0093: An update waits for an image that is not published yet

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator
- Amends: ADR-0087 (what a host does when an image it needs is not in the
  registry)

## Context

ADR-0087 has CI build and sign the images of a merge, and a host take them
from the registry by a digest the verifier named. CI publishes them some
minutes after the merge. A host asked to update in between found the name
missing and refused, and the operator ran the update again later.

Only a merge that changes an image's own inputs has new images; most do not,
and nothing tells the operator beforehand which kind a merge was.

## Decision

1. **`image-registry.sh fetch` waits for a name that is not published**, and
   for one that is published and not yet signed, asking again every
   `INNSEGL_IMAGE_WAIT_STEP` seconds (15) for up to `INNSEGL_IMAGE_WAIT`
   seconds (900) over all the names together. It says once that it is
   waiting and for what.

2. **The wait is before anything is pulled, named or started.** When it
   ends without the image, the update refuses as before and has changed
   nothing.

3. **The wait skips no check.** Each ask is the same verification: the fixed
   signer, the fixed issuer, a signing commit in this checkout's history, and
   a pull by the digest the verifier named. There is no setting that accepts
   an unsigned name sooner.

4. `INNSEGL_IMAGE_WAIT=0` is the behaviour before this ADR.

## Alternatives considered

- **Have the client ask the CI service whether the workflow finished.** The
  host then depends on a second service's answer, and a client that is not
  the one that merged has no credentials for it. The registry is the thing
  the host needs, so it is the thing asked.
- **Wait without a limit.** A build that failed would hold the update open
  for good.

## Consequences

- An update asked for right after a merge that changed an image takes as
  long as CI does, and needs no second run.
- A name that will never be signed by the fixed signer costs the whole wait
  before the refusal.
- `image-registry-selftest.sh` cases 29 to 33.
