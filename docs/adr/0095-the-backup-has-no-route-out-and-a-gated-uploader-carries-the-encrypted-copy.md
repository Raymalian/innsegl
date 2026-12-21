# ADR-0095: The backup has no route out, and a gated uploader carries the encrypted copy

- Status: accepted
- Date: 2026-12-21
- Deciders: the operator
- Amends: ADR-0094, decisions 4 and 9

## Context

ADR-0094 had the backup service put its encrypted copy in a bucket itself.
Measured on a deployment host on 2026-12-21: the backup verified, and the
copy failed with "Could not connect to the endpoint URL".

The backup service is on two networks and both are internal. A container on
internal networks only has no route outside the host. That is deliberate:
it is the one service that holds a whole dump in the clear.

A container runtime's network is all or nothing. A network that is not
internal reaches every address, not one bucket.

The test that proved the upload ran the script and the bucket inside one
closed network. It proved the script and never the service's networks.

## Decision

1. **The backup service gains no network.** It stays on its two internal
   networks and reaches no bucket.

2. **It writes the encrypted dump and report into an outbox**, a volume. A
   file appears there whole or not at all.

3. **A second service, the uploader, reads the outbox and puts what it
   finds in the bucket.** It mounts the outbox read-only. It has no ledger
   network, no object-store network, no credential volume, no dump and no
   host folder. What it can read is ciphertext it has no key for, and the
   bucket's credentials.

4. **The uploader has no route out of its own.** Its one network is
   internal, with one other member: the egress gate.

5. **The egress gate is a proxy that allows one host.** It passes a
   connection to the host of the configured endpoint, on that endpoint's
   port, and refuses and logs every other. With no endpoint it allows
   nothing. It is the only member of the one network that reaches out, and
   it holds no volume and no credentials. It carries a TLS tunnel it cannot
   read.

6. **The rule is the endpoint setting itself.** The uploader and the gate
   are given the same value, and a change to it recreates both.

7. **Each side writes its own folder and only reads the other's.** The
   backup writes the outbox and reads the uploader's list of what it has
   put, and removes those files on its next run. The uploader writes that
   list and its verdict, and nothing in the outbox.

8. **The outbox is bounded.** It keeps the newest `INNSEGL_BACKUP_KEEP`
   queued backups, so an uploader that is down does not fill the disk.

9. **The readiness report reads both verdicts and takes the newer.** A copy
   queued a moment ago is not a fault. One still queued after the
   uploader's longest wait between attempts is.

10. **The bucket's secret stays a file in the host folder, mode 0600.** Each
    backup run hands it to the uploader as a file in the outbox, mode 0600.
    It is on no command line and in no compose setting.

11. **The uploader and the gate run with a read-only root filesystem, no
    capability, and as the image's unprivileged user.**

12. **A test reads the rendered networks and mounts of all three services**,
    and a test sends an upload through a real gate to a real S3-compatible
    store, with a second host name the gate was not given.

## Alternatives considered

- **Give the backup service a network that reaches out.** The service that
  holds the plaintext and the ledger's read credential would reach every
  address. Refused.

- **An uploader on a network that reaches out, with no gate.** It holds
  only ciphertext, but a network that reaches out reaches everything; a
  changed or mistaken endpoint, or a compromised client, would send the
  files and the bucket's credentials anywhere.

- **Packet-filter rules on the host.** They name addresses, and a bucket's
  addresses change. They live outside the deployment's own files, where no
  test of this repository reads them.

- **Let the uploader remove what it has put from the outbox.** It would
  need to write the folder the backup writes. One writer per folder is
  simpler to reason about and to test.

## Consequences

- Two more long-running services, both from the backup's image, which gains
  a small proxy. No new image is published.
- An upload happens within a minute of a backup, not inside the run. The
  backup's own log says queued; the report says when it reached the bucket.
- A file that is in the bucket stays in the outbox until the next backup
  run removes it.
- A plain `http` endpoint is held to its host; the port rule binds tunnels,
  which is every `https` endpoint.
- A deployment that had ADR-0094's upload configured needs no new setting.
- Tests: OPS-231 (`test/deploy/backupupload_test.go`),
  `backup-ledger-selftest.sh` BAK-010 to BAK-014 (012 and 014 against a real
  S3 endpoint, 014 through a real gate), `backup-service-selftest.sh`
  ADR-0095-a to -e.
