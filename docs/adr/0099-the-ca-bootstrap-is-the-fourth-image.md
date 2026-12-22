# ADR-0099: The CA bootstrap is the fourth image

- Status: accepted
- Date: 2026-12-22
- Deciders: the operator
- Amends: ADR-0070 (the bundle's images), ADR-0087 (the published images)

## Context

The stack runs four images built from this repository's Dockerfile: the
runtime, the dashboard API, the backup and the CA bootstrap. ADR-0070 and
ADR-0087 cover three. The CA bootstrap was built by the container runtime
the first time a host brought key custody up, and never again.

Two things followed.

- A change to the bootstrap never reached a host that already had the image.
  Measured on a development machine on 2026-10-12: the local image was from
  before the change that gives the KMS volume's mountpoint to the CA's user
  (OPS-192). A fresh custody start there failed with "permission denied"
  writing the chain, on a checkout that held the fix.
- A host that names a registry built this one image itself. ADR-0087 says
  such a host builds only when the operator asks for a build by name.

The bootstrap stays an image of its own. It decides what the CA's
certificate says, and it does not belong in the binary that holds the
identity service's admin access.

## Decision

1. **Four images, one rule.** The CA bootstrap is built, bundled, published,
   signed, verified and named exactly as the other three are. Nothing about
   the checks changes; there is one more name they are made for.

2. **Its input is the Go inputs' commit.** It is built from the same sources
   as the runtime image and carries the same label. Its published name is
   `<registry>/innsegl-ca-bootstrap:<go commit>-<os>-<arch>`.

3. **Every host has it, custody on or off.** A host that builds, builds it. A
   bundle without it is refused. A commit published without it is refused by
   a host that names a registry. The images are this checkout's when all four
   are, so there is one answer to "is there anything to load".

4. **The sign job signs four names and no fifth.** Its pattern accepts a
   digest of one of the four and refuses every other line, as before.

## Consequences

- A host whose bootstrap image has no commit label is not current. Its next
  start or update replaces the image once.
- A host that names a registry can no longer deploy a commit published
  before this one without building it by name; that was already so for any
  commit older than the registry.
- The registry holds one more package. Until it is readable by a host, that
  host's update waits for it and then refuses, with nothing changed.
- A bundle is larger by one small image.

## Tests

OPS-235 (PROPOSED) in `test/deploy/custody`; `scripts/image-bundle-selftest.sh`
cases 36 to 39; `scripts/image-registry-selftest.sh` cases 1, 5, 11, 26 and 39.
