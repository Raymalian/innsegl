# ADR-0087: CI publishes signed images; a host that names a registry deploys only an image it verified

- Status: accepted
- Date: 2026-12-19
- Deciders: the operator
- Supersedes in part: ADR-0070, the alternative "A registry. Not taken."
  Everything else in ADR-0070 stands, the bundle included.

## Context

ADR-0070 moved the image build off the deployment host: `make image-bundle`
builds the three images on another machine, and the host loads the bundle for
the commit it verified. Without a bundle the host builds.

The bundle is made and copied by hand. When nobody does that for a commit, the
host builds, and that build is the slowest part of an update by far. Measured
on a deployment host with 3 CPUs and 5.8 GB of memory, 2026-12-19: with an
empty build cache the Go compile step alone ran for more than 7 minutes, with
the live stack running beside it and a load average of 13. The same day the
host's disk filled during a build, and five bundles for other commits were
found in `dist/`, read and ignored on every update.

ADR-0070 turned a registry down as too much to run and secure for one host and
one operator, and it named the step to add if images ever came from somewhere
other than the operator's own machine: sign them.

Three things have changed since. The build has to happen on every merge to be
useful, which a manual step does not give. The repository's CI already builds
and signs the release artifacts with a short-lived identity (`release.yml`),
so the signing scheme and its pinned verifier exist. And a registry that
someone else runs needs no running by the operator, provided the host does not
trust it.

## Decision

1. **CI builds the images after a merge, never before one.** A workflow of its
   own runs on a push to `main`. It is not part of the pull-request checks and
   is not a required check, so it adds nothing to the time a pull request
   takes.

2. **One image per input commit.** Each image is published under the commit of
   its inputs, the value ADR-0070 already computes and writes into the image's
   labels: the Go inputs for the runtime image, the Go inputs and `web/` for
   the api image, the Dockerfile for the backup image. A merge that changes
   none of an image's inputs publishes nothing for it. The workflow builds
   only an image whose name is not there yet.

3. **Every published image is signed in CI, by digest.** The signature is made
   with the workflow's own short-lived identity, the same keyless scheme the
   release artifacts use, and is recorded in the public transparency log. Only
   this workflow, on `main`, is given the permission to sign and to publish.
   No long-lived signing key exists.

4. **A host opts in by naming the registry.** `INNSEGL_IMAGE_REGISTRY` in the
   host's settings names where the images are. Unset, nothing changes: the
   host uses a bundle for its commit, or builds, as ADR-0070 says. A fresh
   host needs nothing from anywhere.

5. **The order on a host that opted in:**
   - a bundle in `dist/` for this commit, checked as ADR-0070 says;
   - otherwise the published images, checked as decision 6 says;
   - otherwise the update stops. It says which image is not published, and
     that CI may still be building it. Nothing is changed.
   The host builds only when the operator asks for it by name,
   `INNSEGL_IMAGE_SOURCE=build`.

6. **The host checks before it uses.** For each of the three images it:
   - asks the registry which digest the name points at;
   - verifies the signature over that digest. The signer must be this
     repository's image workflow on `main`, and the issuer must be the CI's
     identity provider. Both values are fixed in the repository, not read from
     the registry or from the host's settings;
   - requires the commit the signing identity names to be in the history the
     host's update gate has already verified;
   - pulls the image by that digest, never by name;
   - requires the host's platform and the labels to equal what the host
     computes from its own checkout, as ADR-0070 decision 3 does;
   - only then tags it with the name compose runs.
   Any failure refuses the update and starts nothing. It never falls back to a
   build, and no setting or flag skips a check.

7. **One pinned verifier.** The verifying tool's version and checksum are kept
   in one file, read by the release workflow, the image workflow and the host.
   The host installs it from that pin and refuses a file that does not match.

8. **Old copies are removed after a good update,** as ADR-0088 decision 10
   says for bundles; published images that no container uses go with them.
   A failed update deletes nothing.

### The trust model, stated plainly

- The **source** is verified by the existing update gate, as before.
- The **registry is storage and is not trusted.** A name there can be moved
  by whoever controls the registry. The host never runs what a name points at
  until the digest's signature has been verified.
- The **signature** says: this digest was produced by this repository's image
  workflow, running on `main`, at a commit the host has verified. It replaces
  the role the operator's SSH session plays for a bundle.
- The **labels** bind the image to the inputs it claims, as in ADR-0070. They
  are written by the workflow and are believed because the workflow's
  identity is verified, not on their own.
- **What is newly trusted:** the CI service that runs the workflow, its
  identity provider, and the public signing service and transparency log the
  release artifacts already rely on. The workflow file itself changes only
  through the same gate as any other source.
- **What is not claimed:** a reproducible build. The host does not rebuild the
  image to compare it.

## Alternatives considered

- **Keep the hand-made bundle as the only path.** It works when it is done.
  It was not done for the commit that prompted this, and the cost of a missed
  step is a build on the smallest machine in the system.
- **Have CI make the bundle file and the host download it.** The check would
  be the same, but a bundle carries every layer of all three images every
  time, so each update downloads and stores the whole set. A registry
  transfers only the layers that changed.
- **Build the images as a pull-request check.** The images would exist at
  merge time, at the price of a longer check on every push to every pull
  request, most of which are never deployed.
- **Trust the registry's names without a signature.** Whoever can write to
  the registry, or holds a token that can, would decide what runs on the
  host.
- **Sign with the deployment's own signing service.** CI cannot reach it and
  should not be able to: that service signs agent commits for one deployment.
- **Fall back to a host build when an image is not published or fails a
  check.** A failed check would be hidden by a slow success, which is the
  failure ADR-0070 decision 3 already rules out. An image that is merely not
  published yet is reported and left to the operator.

## Consequences

- An update on a host that opted in downloads the layers that changed and
  builds nothing.
- An update right after a merge can find the images not published yet. The
  update says so and stops; running it again after the workflow has finished
  succeeds.
- The host needs outbound access to the registry and to the signing service's
  public endpoints at update time, where before it needed the base-image
  registries only.
- The images are published where anyone can read them, as the source is. The
  images hold no secret: every credential reaches a service at run time.
- The image workflow holds the permission to publish. It is one more
  privileged workflow to keep small, with every action pinned to a commit.
- ADR-0070's bundle remains the way to deploy a commit that CI has not built,
  and the way to deploy with no registry at all.
