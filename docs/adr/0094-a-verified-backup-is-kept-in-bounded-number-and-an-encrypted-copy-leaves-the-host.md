# ADR-0094: A verified backup is kept in bounded number, and an encrypted copy leaves the host

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator

## Context

The backup service takes one dump of the ledger a day, proves it restores
and matches the sealed segments, and copies it to a host folder outside the
container runtime. Two things were missing.

Nothing was ever removed. A deployment host's disk filled with dumps.

Both copies are one machine. A disk that fails, or a host that is lost,
takes the volume and the host folder together.

A dump holds everything the ledger holds, personal data included. A copy
that leaves the host is held by someone else.

## Decision

1. **Each report records its verdict**: verified, mismatch or unverified.

2. **A run that verifies keeps the newest `INNSEGL_BACKUP_KEEP` (14)
   verified backups** in the volume and in the host folder and removes
   older ones, and unverified ones older than every backup kept. A run that
   does not verify removes nothing.

3. **A backup that mismatched is never removed.** It is the evidence of an
   integrity incident. Neither is one whose report records no verdict.

4. **A verified backup is also put in an S3-compatible bucket outside the
   host**, when a deployment names one. It is optional: with none named
   there is no upload, and the readiness report says so without a fault.

5. **It is encrypted on the host, before it leaves, to a public key.** The
   private key is not on the host or in the image. The bucket's keeper holds
   ciphertext; so does anyone who takes the host's bucket credentials; the
   host cannot read its own uploads back.

6. **There is no setting that uploads a dump as it is.** A bucket named with
   no recipient key is a failed copy.

7. **The host removes nothing from the bucket.** How long a copy stays is
   the bucket's own rule, so credentials taken from the host cannot shorten
   it. A deployment sets that rule, and the bucket's region, to what its
   data-protection duties require: a limit on how long personal data is
   stored, and where.

8. **A failed upload is logged, recorded and reported as a fault, and does
   not un-verify the backup**, as for the host copy.

9. The bucket's secret is a file in the host folder, mode 0600, read by the
   client. It is on no command line and in no compose setting.

## Alternatives considered

- **Remove by age.** A host whose backups stopped verifying would age out
  its last good one. Counting verified backups cannot.
- **Rely on the bucket's own encryption at rest.** The keeper holds that
  key. Encrypting first means the keeper never holds a readable dump.
- **A symmetric passphrase on the host.** Whoever takes the host then reads
  every copy in the bucket.
- **Let the host prune the bucket.** The same credentials could then empty
  it.

## Consequences

- Losing the private key loses every remote copy. It is kept in two places
  off the host, and a restore from the bucket is rehearsed.
- A restore from the bucket needs the private key brought to where the
  restore runs (runbooks/backup-ledger.md).
- Backups taken before this ADR record no verdict and stay in the volume
  until a person removes them.
- The backup image gains `age`.
- Tests: `backup-ledger-selftest.sh` BAK-009 to BAK-012 (012 against a real
  S3 endpoint), `backup-service-selftest.sh` ADR-0094-a to -e.
