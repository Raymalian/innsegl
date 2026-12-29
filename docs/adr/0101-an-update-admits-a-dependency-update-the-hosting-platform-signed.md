# ADR-0101: An update admits a dependency update the hosting platform signed

- Status: accepted
- Date: 2026-12-29
- Deciders: the operator

## Context

The host update command verifies every new commit that is not a merge and
admits it only on `VERDICT: VERIFIED` (ADR-0089 keeps that check beside the
approval). `VERIFIED` needs a certificate from this system's own signer.

A dependency update is written by the dependency bot and signed by the
hosting platform. It claims no agent, so the verifier calls it
`UNATTRIBUTED`. That verdict is right: there is no attribution to confirm.

Measured on 2026-12-29: four dependency updates had been merged to `main`,
and the host refused the next update at the first of them. `main` only moves
forward, so every later update would be refused as well. The pre-merge author
check already allows the dependency bot by name; the host had no matching
case.

## Decision

1. **One kind of unattributed commit is admitted: a dependency update with a
   good signature from a pinned key.** The author must be the dependency bot
   and the committer the hosting platform, by exact name and address, and the
   commit must carry a good signature from a key in the pinned key file.

2. **Every other unattributed commit is refused,** as before: another author,
   a key that is not pinned, no signature. A `FAILED` verdict is refused
   whoever signed the commit.

3. **The pinned key ships in the repository,** as text, at
   `deploy/trust/dependency-bot-signer.asc`. A change to it is a reviewed,
   signed commit like any other.

4. **The host reads the key and the check from the checkout already
   deployed,** not from the commits being judged. A commit cannot bring its
   own key. A new key therefore takes one update to arrive and is used from
   the next.

5. **The signature is checked with `gpgv` against that key file alone.** No
   keyring of the user, no trust database and no network take part. A host
   without `gpgv` refuses the dependency update and names the missing tool.

6. **The verifier's verdict does not change.** `innsegl verify` still says
   `UNATTRIBUTED` for such a commit. Admission is a rule of the update, not a
   claim about who wrote the code.

7. **The approval still decides.** A dependency update is deployed only as
   part of a range whose newest commit an approver signed for (ADR-0089).

## Alternatives considered

- **Admit every unattributed commit.** Then a direct, unsigned change that
  reached a pull request would pass. The update would check less than it
  does today.
- **Admit the dependency bot by name alone.** A name in a commit is whatever
  its author typed.
- **Have an agent redo each dependency update as its own signed commit.** It
  keeps one signer, but it does nothing for the dependency updates already
  on `main`, and it puts an agent's name on a change the agent did not
  choose.
- **Teach the verifier a new verdict.** The verifier answers one question:
  is the attribution a commit claims true. This commit claims none.
- **Fetch the hosting platform's current key at update time.** Then the
  answer would depend on a network call made during the update, and on
  whatever that call returned.

## Consequences

- A host updates across dependency updates again.
- When the hosting platform changes its signing key, a dependency update
  signed with the new key is refused until the pinned file holds that key
  and one update has delivered it.
- The host needs `gpgv`.
- A host running a copy of the update command older than this decision
  cannot cross a dependency update with it. It takes the newer copy once, by
  the steps in `reference/deploy-approval.md`, and updates as usual after.
- Trust in the hosting platform grows by one narrow case: its signature now
  admits a dependency update to a deployment an approver signed for.
