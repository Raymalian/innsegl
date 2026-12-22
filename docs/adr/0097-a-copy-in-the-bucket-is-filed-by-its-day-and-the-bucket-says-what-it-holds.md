# ADR-0097: A copy in the bucket is filed by its day, and the bucket says what it holds

- Status: accepted
- Date: 2026-12-22
- Deciders: the operator
- Amends: ADR-0095

## Context

The uploader put every copy at the top of the bucket under its own name
(ADR-0095). Seen on a running host after two backups: four lines, each a
name like `innsegl-20261221T205234Z.dump.age`. With a copy a day that is a
list of hundreds, and nothing in the bucket says what the files are, what
made them, or how one is opened. The person who needs that is the one
restoring, possibly years later and with nothing but the bucket and a key.

## Decision

1. **A copy is filed under the day its name carries.**
   `innsegl-20261221T205234Z.dump.age` is put as
   `2026/12/21/innsegl-20261221T205234Z.dump.age`, and its report beside
   it. The day is the dump's, in UTC, read from the name.

2. **The name is kept whole.** A file fetched on its own still says what it
   is and when it was taken, and the restore command does not change.

3. **The top of the bucket holds `README.txt`.** Plain text, put by the
   uploader: what the two kinds of file are, how the time in a name reads,
   how the copies were made and checked, and the two commands that open
   one. It is put again only when its text has changed.

4. **The note is the one thing not encrypted, and holds nothing that needs
   to be.** No key, no credential, no host name, and nothing about where
   the bucket is. Nothing about the ledger's content is added to an object
   either: an event count or a verdict beside a file would be a fact about
   the ledger in the clear, and the report that carries them is encrypted.

5. **Nothing already in the bucket is moved.** The uploader removes and
   renames nothing (ADR-0094). A copy put before this stays at the top
   until the bucket's own rule removes it.

## Consequences

- The uploader makes two more requests per changed note, and none
  otherwise. No new setting, service or permission.
- A rule that removes copies by age still applies: it is the bucket's, and
  reads an object's age, not its name.
- Anything that fetched a copy by its bare name now needs its day in front.
  Nothing in this repository did.
- Tests: `backup-ledger-selftest.sh` BAK-039 (PROPOSED), and BAK-012
  against a real S3 endpoint: the listing is the two files under their day
  and the note, and the dump fetched back by that key decrypts to the
  original.
