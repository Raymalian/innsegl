# ADR-0089: A host deploys only a commit an approver signed for

- Status: accepted
- Date: 2026-12-20
- Deciders: the operator

## Context

A merge to `main` and a deployment are treated as one decision. Whatever is
at the head of `main` when the host updates is what runs.

The checks before a merge say that the change builds, that its tests pass and
that its commits are signed and authored as required. None of them says the
change is wanted on the deployment. Three ways a change that passes every
check can still be the wrong one to run:

- someone who may merge, or someone holding their login, merges it;
- a dependency update brings in a compromised library;
- an agent's change is merged without being read.

ADR-0087 does not cover this. A published image's signature says the image
was built from a commit of `main` by the image workflow. It says nothing
about whether that commit should be deployed.

Measured on 2026-12-20: `main` required no approving review, and the
deployment host was updated with `git pull` followed by `make update`, so
none of the host update command's gates ran either.

## Decision

1. **Deploying a commit takes an approval of that commit.** The approval is an
   annotated tag, `deploy/<full commit>`, signed with an approver's SSH key.
   It says one thing: this commit may be deployed.

2. **The approval is made where the key is.** `make approve` on the
   approver's machine signs the tag for the head of `origin/main`, or for a
   commit named, and pushes it. Only a commit that is on `origin/main` can be
   approved. A key held by an agent that asks for the approver's presence on
   every use makes each approval a deliberate act.

3. **The host holds the list of approvers, outside the checkout.**
   `$HOME/.innsegl/approvers`, in git's allowed-signers format. No merge can
   change who may approve, because the file is not in the repository.

4. **A host with that file enforces approval.** Without the file nothing
   changes, so a fresh host and a development stack need nothing. An empty
   file approves nobody. No setting, flag or other path turns the check off
   or points it at another file.

5. **What is refused:** a commit with no tag; a tag with no signature; a
   signature by a key that is not in the file; and a signed tag for another
   commit pushed under this commit's name.

6. **The host update command goes to the newest approved commit.** `main` may
   have moved past it; the update stops at the approved commit and says so.
   With nothing new approved it refuses and changes nothing. The check that
   runs is the copy already deployed, not the one in the commits being
   judged. A rollback returns to a commit the host already ran and asks for
   no new approval.

7. **`make update` asks too.** It refuses a checkout whose commit is not
   approved, before it does anything. This catches a host updated by hand.
   It is the weaker of the two: by then the new code is already checked out,
   so a hostile change could have removed the check. The host update command
   is the one to use, because it decides before the new code is there.

8. **The host update command ends with `make update`,** which restarts only
   what changed (ADR-0088), not with a full start of the stack.

### The trust model, stated plainly

- **Who can deploy:** whoever holds an approver's private key and can push a
  tag. Merge rights alone are not enough, and neither is a login to the
  repository's host.
- **The repository's host is not trusted for this.** It can withhold or
  delete a tag, which stops a deployment. It cannot make one that verifies.
- **An approval does not expire and cannot be moved.** It names one commit.
  Approving a commit also approves updating *to* it from any earlier commit.
- **What is not claimed:** that the approver read the change. The approval
  records a decision; it does not make the decision good.

## Alternatives considered

- **Require an approving review on every pull request.** It asks for a second
  account, and it guards the merge, not the deployment: a merged change still
  runs as soon as the host updates.
- **Have the operator confirm at the host's prompt.** That is already there,
  and it is answered on the host by whoever can run the command there. It
  ties nothing to a key.
- **Sign the approval with the deployment's own signing service.** That
  service signs agent commits; an approval has to be something an agent
  cannot make.
- **Keep the list of approvers in the repository.** Then a merge could add an
  approver, and the check would guard nothing.
- **Deploy only tagged releases.** A release is a statement to users about a
  version. An approval is a statement about one deployment, and is needed far
  more often.

## Consequences

- One more step before a deployment: the approver approves, then the host
  updates.
- A host updated by `git pull` and `make update` is refused when the commit
  is not approved, and is told to approve it.
- Approval tags accumulate in the repository, one per deployed commit.
- Losing the approver's key stops deployments until the host's approvers file
  is changed by someone with access to the host.
- The host needs git 2.34 or later and `ssh-keygen`, for SSH signature
  verification.
