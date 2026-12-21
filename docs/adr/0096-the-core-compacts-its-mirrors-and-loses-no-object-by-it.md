# ADR-0096: The core compacts its mirrors, and loses no object by it

- Status: accepted
- Date: 2026-12-21
- Deciders: the operator
- Amends: ADR-0065

## Context

A mirror is the evidence store (ADR-0065). To keep that true it runs no
background git work: no automatic gc, and nothing is deleted.

So every push stays the pack it arrived as, and objects two pushes share
are stored in both. Measured on a running core: three mirrors held 579, 855
and 29 packs on 2026-12-19, in a volume of 26 GB. Two days later the volume
was 38.6 GB and the disk was full. The ledger then refused every append,
and nothing could be signed.

## Decision

1. **The core combines each mirror's packs.** A pass at start and one every
   `INNSEGL_MIRROR_COMPACT_INTERVAL` (1 h; 0 is off), one mirror at a time.

2. **No object is lost.** The objects written to the new pack are chosen
   from the packs being combined, and from every loose object, without
   asking what a ref reaches. A pack or a loose file is removed only when
   every object in it is in the new pack. An object no ref reaches is kept.

3. **No ref is read for the choice, and none is written.**

4. **A push and a compaction of one mirror never overlap.** A push, and the
   write of a signed commit, hold the mirror shared. A compaction holds it
   alone. Each waits for the other.

5. **Compaction keeps free space.** It does not start when the mirror's
   filesystem has less than `INNSEGL_MIRROR_COMPACT_RESERVE_MB` (2048)
   free, and it is stopped when it gets there. A stopped compaction leaves
   the mirror as it was, with no temporary file.

6. **A quiet mirror is left alone**: one with fewer than
   `INNSEGL_MIRROR_COMPACT_MIN_PACKS` (20) packs.

7. **It is bounded in what it takes from the host**: one thread and a fixed
   memory window, since the core signs on the same host.

8. **Each compaction is logged** with the pack count and bytes before and
   after. A pass that fails is logged and the next one runs.

9. Automatic gc stays off in every mirror. Nothing else in a mirror changes.

## Alternatives considered

- **Turn git's automatic gc back on.** It drops objects no ref reaches after
  a grace period. A mirror keeps them.
- **A full repack of every object on each pass.** It rewrites every byte of
  a mirror each time. Combining packs geometrically rewrites the small new
  ones and leaves a large settled pack alone.
- **Let pushes and compaction run together.** Git allows it. One writer at a
  time per mirror is simpler to reason about and to test for an evidence
  store, at the cost of a push that waits.
- **An operator step or a scheduled job on the host.** The disk fills
  whether or not anyone remembers.

## Consequences

- A push to a mirror that is being compacted waits until it is done. The
  first compaction of a mirror that grew for months is the long one; later
  passes combine an hour's packs.
- Compaction needs free space for the new pack while the old ones still
  exist. A host too full for that is not compacted, and its log says so,
  until space is made.
- The query API and the reconciler read a mirror while it is compacted. Git
  re-reads the pack directory when a pack it knew is gone.
- Tests: `internal/mirror/compact_test.go` (fewer packs, every ref and
  every object kept, an unreachable object kept, `git fsck`; a push and a
  compaction never overlap; a compaction refused for free space changes
  nothing), `cmd/innsegl/mirrorcompact_test.go` (settings and the loop).
