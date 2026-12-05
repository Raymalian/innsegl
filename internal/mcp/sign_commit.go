// SPDX-License-Identifier: Apache-2.0

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"innsegl.dev/innsegl/internal/event"
	"innsegl.dev/innsegl/internal/identity"
	"innsegl.dev/innsegl/internal/ledger"
	"innsegl.dev/innsegl/internal/signing"
)

// sign_commit — RM-033 (#41), IP §4:
//
//	sign_commit(run_id, repo, staged_ref, message, task_ref, idempotency_key) →
//	    {commit_sha, rekor_entry, trailers}. Implements the two-phase protocol
//	    in 6.5.
//
// # The single most dangerous window, and the shape of the protocol that bounds it
//
// IP §6.5 names it: a commit signed but not recorded, or recorded but not
// signed. Nothing in this system can make that window disappear — a signature
// lives in Rekor and a record lives in Postgres, and there is no transaction
// across them. What a protocol can do is choose WHICH side the window falls
// on, make it narrow, and make what is left behind recoverable. That protocol
// is three phases and they never reorder:
//
//	Phase A   append `commit_intent` (run, repo, tree hash) — BEFORE any signing
//	Phase B   sign via gitsign — Fulcio and Rekor happen here, as one operation
//	Phase C   append `commit_recorded` (commit SHA, Rekor entry) referencing A
//
// An intent with no signature is RECOVERABLE: RM-035's reconciler expires it
// and appends `commit_intent_expired`. A signature with no intent is DRIFT:
// RM-036 raises `unattributed_signature_detected`, which is either a bug or a
// compromise. The whole asymmetry is why Phase A comes first, and it is the
// same rule ADR-0018 chose for register_agent — the ledger is written before
// the world changes state, in every direction.
//
// # The two windows, named exactly
//
// BETWEEN A AND B a `commit_intent` exists and no signature does. It is
// reached by: a crash after the append; Fulcio or Rekor dying between the
// reachability probe and `git commit`; gitsign or git refusing; the author
// gate refusing inside the wrapper. Nothing here is repaired by this tool —
// REC-001 is the reconciler expiring the intent after a bounded window.
//
// BETWEEN B AND C a commit object exists, Rekor holds its entry, and no
// `commit_recorded` does. It is reached by: a crash after `git commit`
// returns; the ledger being unreachable at Phase C; the read-back checks
// refusing the result. REC-002 is the reconciler matching the Rekor entry to
// the intent and appending the missing `commit_recorded` with
// `source: reconciler`.
//
// Both are narrow BY ORDERING and not by cleanup. Everything that can fail
// cheaply — the request, the run, the working tree, the staged tree, Sigstore's
// reachability, the credential, the signer itself — happens before Phase A. The
// only thing after Phase B is one append.
//
// A REPLAY THAT LANDS IN THE SECOND WINDOW IS REFUSED, LOUDLY, AND DOES NOT
// SIGN AGAIN. ADR-0017 takes over a claim whose lease ran out and runs the tool
// a second time; if the first execution had already committed, the index is now
// identical to HEAD, `StagedTree` refuses before Phase A, and the caller is told
// that the repair belongs to the reconciler. That is deliberate: this tool
// cannot repair the window itself, because recovering the Rekor entry for an
// existing commit is a Rekor SEARCH, and internal/signing keeps that unexported
// (ADR-0031 decision 6). Making it exported is RM-035's to do, and RM-035 is the
// component IP §6.5 assigns the repair to.
//
// THE ONE STATE THAT LOOKS LIKE THAT WINDOW AND IS NOT. A kill can also land
// AFTER Phase C, between the `commit_recorded` append and the idempotency
// store's write of the reply. The repository is then in the identical state —
// one commit object, HEAD at the staged tree, an empty index — so `StagedTree`
// refuses the takeover the same way, and it is wrong to: the protocol
// completed, this call's own `commit_recorded` is on the chain, and nothing is
// left for a reconciler to repair. Only the ANSWER was lost, which is precisely
// what IP §6.6 requires a replay to return. So the takeover asks the chain for
// this call's Phase C record before it asks the repository for anything, and
// converges on it when it is there. No Rekor search: the entry the reply names
// is the entry the record already carries. RM-169 (#274) — see
// convergeOnRecorded.
//
// # Where the credential comes from, and why not from SPIRE directly
//
// IP §6.1: "spire-agent socket lost mid-run at `get_credential` →
// IDENTITY_UNAVAILABLE; any in-flight `sign_commit` aborts BEFORE Phase A."
// So the credential is obtained before the intent is appended, and it is
// obtained THROUGH get_credential — the shipped tool, with its four gates and
// its `credential_issued` append — rather than through a second path to SPIRE.
// A second path would be a second thing that could disagree about retirement,
// a second place I3's record of an issuance could be skipped, and a second
// audience allowlist. See SignCommitThroughGetCredential.
//
// # What this file does not contain
//
// No signing. internal/signing (RM-032, ADR-0031) holds the whole of it: the
// credential goes in as SIGSTORE_ID_TOKEN, a released `gitsign` produces the
// certificate, the commit and the Rekor entry, and the ephemeral private key
// never crosses the boundary (E8). This file orchestrates and records.

func init() { RegisterTool(ToolSignCommit, bindSignCommit) }

// ---------------------------------------------------------------------------
// The wire contract (MCP-004).
// ---------------------------------------------------------------------------

// signCommitIn is IP §4's argument list, verbatim.
type signCommitIn struct {
	// RunID is the run the commit is attributed to.
	RunID string `json:"run_id"`
	// RunToken is the secret register_agent handed this run once. Required
	// when the deployment configures a run-token secret (get_credential's
	// RunTokenSecret, and never a second one); ignored when it does not. Tool
	// ARGUMENTS are additive and are not a protected surface (doc 08); the
	// tool name and its error classes are, and neither moves.
	//
	// It authenticates RunID -- the SIGNING run -- and NEVER AdoptRun below.
	// adopt_run proves a DEAD run's work under the LIVE run's own identity
	// (ADR-0051), so the live run's token is what has to be presented; the
	// dead run's own token, if a caller even had it, authenticates nothing
	// here.
	RunToken string `json:"run_token,omitempty"`
	// Repo is doc 02 §5's `host/org/name`, which is what the event carries. It
	// is NOT a filesystem path: the working tree is resolved from it by the
	// configured workspace, so a caller cannot name a directory the deployment
	// did not publish.
	//
	// OPTIONAL since #199. Omit it and pass an absolute `worktree` instead:
	// the server reads that tree's origin and derives this. Five of the six
	// refusals a field agent hit were values the server already held, and this
	// was the first of them.
	Repo string `json:"repo,omitempty"`
	// StagedRef names the tree the caller staged, as a git revision. It is
	// resolved to a tree and required to equal the repository's own index, so
	// the tree Phase A records is the tree Phase B signs.
	// Optional since #199: omitted, the server reads the index of the worktree
	// it resolved. `git commit` commits the index, so there is exactly one
	// right answer and the caller cannot supply a better one.
	StagedRef string `json:"staged_ref,omitempty"`
	// Message is the commit message before trailers. It never reaches the
	// ledger: doc 02 §3's `commit_intent` and `commit_recorded` have no member
	// for it, which is IP E4 made mechanical.
	Message string `json:"message"`
	// TaskRef is the caller's task reference. It becomes the `Agent-Task`
	// trailer and must lowercase to the task segment of the run's SPIFFE ID.
	// Optional since #199: omitted, it is read from the run's own ledger row,
	// which is where it was recorded at registration.
	TaskRef string `json:"task_ref,omitempty"`
	// IdempotencyKey makes the call repeatable (IP §6.6, ADR-0004).
	IdempotencyKey string `json:"idempotency_key"`
	// Worktree optionally names a LINKED WORKTREE of Repo, relative to it —
	// `.claude/worktrees/agent-af9a60`. Absent means the repository itself.
	//
	// Repo stays the real `host/org/name` and is what the ledger records; this
	// only says which of that repository's working trees the commit is made in.
	// Without it an isolated subagent could not be signed at all except by
	// inventing a repository name that does not exist (ADR-0046).
	// omitempty, and it is load-bearing: the schema is generated from this
	// struct and the generator marks every member without it REQUIRED. Adding
	// the field without this made the tool refuse every existing caller --
	// `validating root: required: missing properties: ["worktree"]` -- which is
	// a compatibility break dressed as a new feature.
	Worktree string `json:"worktree,omitempty"`
	// Paths optionally names THE PATHS THIS COMMIT IS OF, each spelled from the
	// top of the working tree exactly as `git diff --cached --name-only` spells
	// it. Present, the index must hold nothing else: a path staged by anybody
	// but this caller is refused, by name, before Phase A.
	//
	// WHY THE CALLER HAS TO SAY -- #280. `git commit` commits THE INDEX, and the
	// index belongs to the working tree rather than to the caller. Two writers
	// shared one tree: the first staged a file and was refused by `staged_ref`
	// -- correctly, the index had moved under it -- and seconds later the second
	// committed, sweeping that file into a commit whose message and identity
	// named two others. `staged_ref` catches the index moving UNDER a signer.
	// Nothing caught a commit sweeping up what another writer had staged,
	// because nothing on this wire said which paths the caller believed were
	// its own. This is that sentence.
	//
	// IT IS THE SAME BOUND #261 PUT ON THE CAPTURE PATH, asked here: what would
	// be committed must be a subset of what the caller can account for, and a
	// caller that cannot account for a path is refused naming it -- the whole
	// commit, never narrowed, because narrowing means unstaging work that
	// belongs to somebody else. Only the source of the accounting differs: a
	// stopped run cannot be asked, so a capture reads its tool-call bodies; a
	// caller that is still running says.
	//
	// omitempty for the reason `worktree` above is: absent, the tool behaves
	// exactly as it did, and every existing caller is unaffected. Requiring it
	// on the wire is the CALLER's business -- the retired commit signer script
	// refused a caller committing its own work that named nothing -- because a
	// required argument here would refuse the harness's own capture, which is
	// already bounded and cannot be changed to say so.
	Paths []string `json:"paths,omitempty"`
	// AdoptRun names a DEAD run whose uncommitted work this commit carries
	// (ADR-0051). The signing run is still RunID; this one is named, never
	// inferred. The server proves every staged path's bytes against that
	// run's own Write and Edit bodies before it records anything, appends a
	// run_adopted event, ties the intent to it, and the commit gains an
	// Agent-Adopted-Run trailer. omitempty, for `worktree`'s reason.
	AdoptRun string `json:"adopt_run,omitempty"`
}

// SignCommitTrailer is one rendered commit trailer.
//
// A key/value pair rather than the rendered `Key: value` line: the three keys
// are protected strings and a consumer switches on them, which it cannot do
// without splitting a string on a separator this schema would then have to
// promise never to change.
type SignCommitTrailer struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// SignCommitRekorEntry is IP §4's `rekor_entry`.
//
// `uuid` and `log_index` are the two members doc 02 §3 requires of
// `commit_recorded`, so the reply and the record name the entry the same way.
// `log_id` and `integrated_at` are the log's own answer, carried so a caller
// can fetch the inclusion proof without first asking this server again.
type SignCommitRekorEntry struct {
	UUID     string `json:"uuid"`
	LogIndex int64  `json:"log_index"`
	LogID    string `json:"log_id"`
	// IntegratedAt is doc 02 §1's timestamp form, the same spelling every
	// other instant on this wire uses.
	IntegratedAt string `json:"integrated_at"`
}

// signCommitOut is IP §4's result shape, verbatim.
type signCommitOut struct {
	CommitSHA  string               `json:"commit_sha"`
	RekorEntry SignCommitRekorEntry `json:"rekor_entry"`
	Trailers   []SignCommitTrailer  `json:"trailers"`
}

// ---------------------------------------------------------------------------
// Dependencies.
// ---------------------------------------------------------------------------

type signingIdempotency interface {
	Do(context.Context, Call, func(context.Context) (any, error)) (Outcome, error)
}

// SignCommitLedger is the ledger surface this tool needs. *ledger.Store
// satisfies it.
type SignCommitLedger interface {
	// Append writes one event; an append whose idempotency_key has already
	// been used returns the original event and writes nothing (LED-008).
	Append(ctx context.Context, body event.Fields) (event.Fields, error)
	// EventByIdempotencyKey is the read half of LED-008: it answers "was this
	// already recorded?" without appending to find out. A takeover asks it
	// before it re-runs anything — RM-169 (#274), and see convergeOnRecorded.
	EventByIdempotencyKey(ctx context.Context, key string) (event.Fields, bool, error)
}

// SignCommitWorkspace resolves doc 02 §5's `host/org/name` to the working tree
// this deployment holds for it. *Workspace is the shipped implementation.
//
// The indirection is the security boundary: `repo` is an identifier in an
// append-only record, and a tool that took a filesystem path would let a
// caller name any directory the server process can read.
type SignCommitWorkspace interface {
	Worktree(ctx context.Context, repo string) (string, error)
}

// SignCommitRepos reads git plumbing. GitRepos is the shipped implementation.
type SignCommitRepos interface {
	// StagedTree returns the tree that will be committed, having checked that
	// stagedRef names it and that it is not already the tree at HEAD.
	StagedTree(ctx context.Context, worktree, stagedRef string) (string, error)
	// CommitTree returns the tree of one commit.
	CommitTree(ctx context.Context, worktree, commit string) (string, error)
	// StagedPatchID is the patch id of the staged change, and CommitPatchID
	// the patch id of a commit's own. Both are `git patch-id --verbatim`
	// (ADR-0047): the commit object does not survive a rebase and the change
	// does, so the change is what attribution is anchored to. See patchid.go.
	StagedPatchID(ctx context.Context, worktree string) (string, error)
	CommitPatchID(ctx context.Context, worktree, commit string) (string, error)
	// StagedPaths is every path the index holds against HEAD -- what `git
	// commit` is about to put in a commit, listed rather than hashed. It is
	// what `paths` is checked against (#280).
	StagedPaths(ctx context.Context, worktree string) ([]string, error)
}

// SignCommitCredentials issues the audience-bound credential one signature is
// spent on. SignCommitThroughGetCredential is the shipped implementation.
type SignCommitCredentials interface {
	// runToken is the token sign_commit has already authenticated for this
	// run, forwarded so the in-process get_credential accepts it (#341).
	IssueForSigning(ctx context.Context, run CredentialRun, runToken string) (signing.Credential, error)
}

// SignCommitSigner is one run's gitsign wrapper. *signing.Signer satisfies it.
type SignCommitSigner interface {
	Sign(ctx context.Context, req signing.Request) (signing.Result, error)
	Close() error
}

// SignCommitSigners opens a signer bound to one run's credential source.
type SignCommitSigners interface {
	// Admits reports whether the I6 author policy behind this factory admits
	// `name <email>` as a commit author: an operator address only with the
	// display name pinned to it (GH-006). It is asked at CONFIGURATION time so
	// that a deployment whose policy does not admit its own author refuses to
	// start, rather than leaving a dangling `commit_intent` on its first
	// signature, and by sign_payload's gate 3 of each commit it signs.
	Admits(name, email string) error
	// Open returns a signer for one run. The caller closes it.
	Open(src signing.CredentialSource) (SignCommitSigner, error)
}

// The production implementations must satisfy the interfaces above, or the
// fakes the contract tests use would be free to drift from what this tool will
// actually be handed.
var (
	_ SignCommitWorkspace   = (*Workspace)(nil)
	_ SignCommitRepos       = GitRepos{}
	_ SignCommitCredentials = SignCommitThroughGetCredential{}
	_ SignCommitSigner      = (*signing.Signer)(nil)
)

// SignCommitConfig is what sign_commit runs on. Install it with
// ConfigureSignCommit before serving.
// SignCommitAdoption is what adopt_run needs to prove a dead run's work
// (ADR-0051): how the ledger reads that run now, its events in chain order,
// the bytes staged in a working tree, and where bodies are kept. Optional: a
// deployment without it refuses adopt_run and signs everything else as before.
type SignCommitAdoption interface {
	// AdoptionEvidence returns the run's state as the ledger reads it now
	// (active, lapsed, abandoned or retired; "" for a run it does not know)
	// and every event carrying its run_id, in chain order.
	AdoptionEvidence(ctx context.Context, runID string) (string, []event.Fields, error)
	// StagedFiles returns every staged path's bytes, as the index holds them.
	StagedFiles(ctx context.Context, worktree string) (map[string][]byte, error)
	// BodyDir is the body volume observe_tool_call writes to.
	BodyDir() string
	// Adoptions returns every earlier adoption of the run, by any run, and
	// whether its commit was recorded (ADR-0051 decision 6).
	Adoptions(ctx context.Context, adoptedRun string) ([]ledger.Adoption, error)
}

type SignCommitConfig struct {
	// Adoption enables adopt_run (ADR-0051). Nil refuses it.
	Adoption SignCommitAdoption

	// Runs resolves run_id. Required, and get_credential's interface rather
	// than a second one: a second definition of "what is a run" is a second
	// thing that can disagree about retirement.
	Runs CredentialRuns
	// Ledger is the append-only event store. Required — I3 admits no action
	// without a record, and this tool's action is the most consequential one
	// the system performs.
	Ledger SignCommitLedger
	// Idempotency records the reply of each keyed call (ADR-0017). Required: a
	// replay that re-executed would sign a second commit (IP §6.6).
	Idempotency signingIdempotency
	// Workspace resolves `repo` to a working tree. Required.
	Workspace SignCommitWorkspace
	// Repos reads git plumbing. Nil means GitRepos.
	Repos SignCommitRepos
	// Sigstore is ADR-0024's reachability probe, asked before Phase A so that
	// an outage already visible does not leave a dangling intent. Required.
	Sigstore HealthSigstore
	// Credentials issues the credential. Required.
	Credentials SignCommitCredentials
	// Signers opens the gitsign wrapper. Required.
	Signers SignCommitSigners
	// AuthorName and AuthorEmail are the commit's author AND committer. I6
	// constrains them and Signers.Admits gates them at start-up.
	AuthorName  string
	AuthorEmail string
	// RunTokenSecret keys the per-run token this tool requires (runtoken.go),
	// checked against RunToken above -- get_credential's own secret and never
	// a second one, so one token per run is checked the same way everywhere
	// it is checked. Empty means no authentication: sign_commit mints under
	// whatever run_id it is handed, exactly as before RM-212. Set and every
	// caller must present the token register_agent issued for the SIGNING
	// run -- never the run named by AdoptRun.
	RunTokenSecret string
	// Pseudonyms renders the caller's task reference into the Agent-Task
	// trailer the way register_agent rendered it into the SPIFFE ID's
	// {task_id}. Required, and it MUST be the same one register_agent holds:
	// a claim whose task segment disagrees with the identity is one this tool
	// refuses. RM-079 (#116).
	Pseudonyms *identity.Pseudonymiser
}

// signCommitService is the configured tool.
type signCommitService struct {
	adoption    SignCommitAdoption
	runs        CredentialRuns
	ledger      SignCommitLedger
	idem        signingIdempotency
	workspace   SignCommitWorkspace
	repos       SignCommitRepos
	sigstore    HealthSigstore
	credentials SignCommitCredentials
	signers     SignCommitSigners
	authorName  string
	authorEmail string
	pseudonyms  *identity.Pseudonymiser
	runSecret   string
}

// newSignCommitService checks the configuration and returns the tool.
//
// Every dependency is required because every one of them is a gate, and a
// missing gate is an open door rather than a degraded mode. The author check
// is here rather than per-call for the reason above: an I6 refusal must not be
// something a deployment discovers by leaving an intent behind.
func newSignCommitService(cfg SignCommitConfig) (*signCommitService, error) {
	refuse := func(detail string) (*signCommitService, error) {
		return nil, Errorf(ClassInvariantViolation, "", "sign_commit configuration: %s", detail)
	}
	switch {
	case cfg.Workspace == nil:
		return refuse("no workspace: there is no working tree to sign in, and `repo` is an identifier rather than a path")
	case cfg.AuthorName == "":
		return refuse("no author name: a commit's author line is part of the bytes that get signed")
	case cfg.AuthorEmail == "":
		return refuse("no author email: I6 constrains it and an empty one is not a value the policy can admit")
	}
	svc, err := newCommitSigner(cfg)
	if err != nil {
		return nil, err
	}
	if err := cfg.Signers.Admits(cfg.AuthorName, cfg.AuthorEmail); err != nil {
		return refuse(fmt.Sprintf(
			"the configured author %q is not admitted by the signer's author policy: %v "+
				"(I6 — the one invariant with no cryptographic backstop)", cfg.AuthorEmail, err))
	}
	return svc, nil
}

// newCommitSigner checks and builds the dependencies signing needs whatever
// asks for it: sign_commit, and the gateway's commit-sign path. Workspace and
// the configured author are sign_commit's alone (the commit-sign path reads
// the payload's own author and the agent's own checkout), so they are
// optional here; everything else is a gate and is required.
func newCommitSigner(cfg SignCommitConfig) (*signCommitService, error) {
	refuse := func(detail string) (*signCommitService, error) {
		return nil, Errorf(ClassInvariantViolation, "", "sign_commit configuration: %s", detail)
	}
	switch {
	case cfg.Runs == nil:
		return refuse("no run directory: sign_commit cannot say which identity a commit is attributed to (I2)")
	case cfg.Ledger == nil:
		return refuse("no ledger: I3 admits no action without a record, and there would be nowhere to put the intent (IP §6.5)")
	case cfg.Idempotency == nil:
		return refuse("no idempotency store: a replay could sign a second commit (IP §6.6, ADR-0017)")
	case cfg.Sigstore == nil:
		return refuse("no Sigstore probe: an outage would be discovered only after the intent was appended (IP §6.3)")
	case cfg.Credentials == nil:
		return refuse("no credential source: I2 admits no signing without a credential for this run")
	case cfg.Signers == nil:
		return refuse("no signer factory: there is nothing to sign with")
	case cfg.Pseudonyms == nil:
		return refuse("no pseudonymiser: nothing would render the Agent-Task trailer the way " +
			"register_agent rendered the identity's {task_id}, so every claim would be refused " +
			"as inconsistent (RM-079, #116)")
	}
	repos := cfg.Repos
	if repos == nil {
		repos = GitRepos{}
	}
	return &signCommitService{
		adoption:    cfg.Adoption,
		runs:        cfg.Runs,
		ledger:      cfg.Ledger,
		idem:        cfg.Idempotency,
		workspace:   cfg.Workspace,
		repos:       repos,
		sigstore:    cfg.Sigstore,
		credentials: cfg.Credentials,
		signers:     cfg.Signers,
		authorName:  cfg.AuthorName,
		authorEmail: cfg.AuthorEmail,
		pseudonyms:  cfg.Pseudonyms,
		runSecret:   cfg.RunTokenSecret,
	}, nil
}

// ConfigureSignCommit installs the dependencies sign_commit runs on and
// returns a function restoring whatever was installed before.
func ConfigureSignCommit(cfg SignCommitConfig) (func(), error) {
	svc, err := newSignCommitService(cfg)
	if err != nil {
		return nil, err
	}
	// The tool's dependencies are also the commit-sign path's: one signer,
	// one ledger, one credential path in a process that has both.
	restoreSigner := install(&active.commitSigner, svc)
	restoreTool := install(&active.signCommit, svc)
	return func() { restoreTool(); restoreSigner() }, nil
}

// ConfigureCommitSigner installs only the dependencies the gateway's
// commit-sign path (SignPayloadForGateway) needs, with no workspace and no
// configured author, and returns a function restoring what was there before.
// It is what a core started without -workspace installs: the sign_commit
// tool stays unconfigured and refuses every call, and the gateway still signs
// commits made in the agent's own checkout.
func ConfigureCommitSigner(cfg SignCommitConfig) (func(), error) {
	svc, err := newCommitSigner(cfg)
	if err != nil {
		return nil, err
	}
	return install(&active.commitSigner, svc), nil
}

func bindSignCommit(s *Server) error {
	return Bind(s, &sdk.Tool{
		Name: string(ToolSignCommit),
		Description: wireDeprecated("Sign one staged commit under this run's identity, recording the intent " +
			"before signing and the result after it. The commit is created only if Fulcio " +
			"issues a certificate and Rekor records the signature; there is no unsigned " +
			"fallback. The same idempotency_key always names the same commit."),
	}, signCommit)
}

func signCommit(ctx context.Context, _ *sdk.CallToolRequest, in signCommitIn) (signCommitOut, error) {
	svc := installed(&active.signCommit)
	if svc == nil {
		// Alert-level: a bound tool with no dependencies behind it is a defect
		// in the wiring, and IP §4 has no "internal error" class (ADR-0016).
		return signCommitOut{}, Errorf(ClassInvariantViolation, in.RunID,
			"sign_commit is bound but not configured; no commit is signed rather than one signed unrecorded")
	}
	return svc.sign(ctx, in)
}

// ---------------------------------------------------------------------------
// The tool.
// ---------------------------------------------------------------------------

// sign checks the request, claims the key, and runs the three phases inside
// the claim.
//
// Argument validation stays OUTSIDE the claim: it is a property of the request
// alone, so a malformed call costs nothing and reserves no key. Everything
// else is inside, because IP §6.6 requires a replay to return the original
// result and a run retired since the first call must not turn a completed
// call's replay into a refusal.
func (c *signCommitService) sign(ctx context.Context, in signCommitIn) (signCommitOut, error) {
	// DERIVE BEFORE VALIDATING. #199: five of the six refusals a field agent
	// hit were values this server already held, and it reconstructed them from
	// error text and by listing the server's own workspace. Filling them here
	// means the refusals never happen rather than reading better.
	//
	// Nothing supplied is overwritten -- an explicit argument always wins, so
	// every existing caller behaves exactly as before.
	filled, ferr := fillFromWorktree(ctx, in, c.taskRefOf)
	if ferr != nil {
		return signCommitOut{}, Errorf(ClassInvariantViolation, in.RunID, "%v", ferr)
	}
	in = filled
	if err := signCommitCheckRequest(in); err != nil {
		return signCommitOut{}, err
	}

	outcome, err := c.idem.Do(ctx, Call{
		Tool: string(ToolSignCommit),
		Key:  in.IdempotencyKey,
		// The arguments that make this request this request. The key itself is
		// not among them: it is what the fingerprint is looked up by. The
		// message IS among them — two different messages under one key are two
		// different commits — and the store fingerprints its params rather
		// than storing them, so nothing here becomes a second copy of it.
		Params: map[string]any{
			"run_id":     in.RunID,
			"repo":       in.Repo,
			"staged_ref": in.StagedRef,
			"message":    in.Message,
			"task_ref":   in.TaskRef,
		},
	}, func(ctx context.Context) (any, error) {
		return c.phases(ctx, in)
	})
	if err != nil {
		return signCommitOut{}, err
	}

	var out signCommitOut
	if err := json.Unmarshal(outcome.Response, &out); err != nil {
		return signCommitOut{}, Errorf(ClassInvariantViolation, in.RunID,
			"the recorded reply for idempotency_key %q is not a sign_commit result: %w",
			in.IdempotencyKey, err)
	}
	return out, nil
}

// phases is IP §6.5, in the one order that is load bearing.
//
// would hide the order, which is the one thing this function exists to get
// right (IP §6.5).
//
//nolint:gocyclo // One gate per step, each with its own refusal. Splitting it
func (c *signCommitService) phases(ctx context.Context, in signCommitIn) (_ any, err error) {
	// RM-186 (#297): until the first ledger write, a refusal has had no
	// effect, and saying so frees the idempotency key for a corrected
	// request. From the first write on, the key stays bound to this call.
	wrote := false
	defer func() {
		if err != nil && !wrote {
			err = NoEffect(err)
		}
	}()

	// ---- gate 0: the run's own token (RM-212) ------------------------------
	//
	// Before everything else, for get_credential's reason: convergeOnRecorded
	// just below can hand back a COMPLETED result -- commit_sha, the Rekor
	// entry, the trailers -- for an idempotency_key alone, and the run gate
	// after it tells a caller whether run_id exists and whether it was
	// retired. Answered for a caller with no token, either is an oracle over a
	// value nothing but a commit trailer would otherwise reveal. One refusal,
	// before anything is looked up, tells an unauthenticated caller nothing it
	// did not already know -- the same class and the same wording
	// get_credential uses for a bad token.
	//
	// in.RunID is the SIGNING run and never in.AdoptRun: adopt_run proves a
	// DEAD run's work under the LIVE run's own identity (ADR-0051), so the
	// live run's token is what has to be presented, not the one being
	// adopted.
	if c.runSecret != "" && !RunTokenValid(c.runSecret, in.RunID, in.RunToken) {
		return nil, Errorf(ClassRunNotFound, in.RunID, "no run %q", in.RunID)
	}

	// ---- before everything else: did this call already finish? ------------
	//
	// FIRST among the state-revealing gates, ahead of the run gate and not
	// after it. A run retired since the original call must not turn a
	// completed call's replay into a refusal — the same reason `sign` puts the
	// whole of this inside the claim — and the question this asks is about a
	// record that already exists, so nothing about the run's present state can
	// change the answer.
	recorded, converged, err := c.convergeOnRecorded(ctx, in)
	if err != nil {
		return nil, err
	}
	if converged {
		return recorded, nil
	}

	// ---- before Phase A: everything that can fail cheaply ------------------

	run, spiffeID, err := resolveRun(ctx, c.runs, in.RunID, runGate{})
	if err != nil {
		return nil, err
	}

	// RM-188 (#308), I2: an identity attributes only the work it was issued
	// for, and a run is issued for the repository `run_registered` names. Both
	// sides are doc 02 §5's host/org/name with a lowercase host: the run's was
	// validated at registration, and in.Repo either passed ValidateRepo in
	// signCommitCheckRequest or was derived from `worktree` by
	// repoIDFromWorktree, which produces exactly that spelling.
	//
	// A run with NO recorded repository was registered under schema 1, before
	// `repo` existed on `run_registered`. It keeps the behaviour it always had
	// — the caller's repository is signed in — because there is nothing on
	// the chain to compare against, and refusing it would retire every such
	// run by the back door.
	if run.Repo != "" && in.Repo != run.Repo {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"run %s was registered for %s and cannot sign in %s; an identity "+
				"attributes only the work it was issued for (I2)",
			run.RunID, run.Repo, in.Repo)
	}

	// What the trailers will claim, checked here rather than inside the
	// wrapper so a claim this run cannot make is refused before an intent
	// exists (IP §6.9's spoofing, seen from our own side).
	//
	// The task the trailer CARRIES is the caller's reference put through the
	// same pseudonymiser register_agent put it through, because Agent-Task
	// must lowercase to the identity's {task_id} segment (ADR-0018 §6) and
	// since RM-079 (#116) that segment is a pseudonym. So the ticket number
	// leaves `git log` as well as Rekor: it is resolved through the ledger's
	// `run_registered` row, or through the dashboard, and no longer read off
	// the commit. A deployment that wants the old, human-legible trailer asks
	// for identity mode `literal` and accepts the Rekor entry that comes with
	// it; there is no half-way setting, because a literal trailer against a
	// pseudonymous certificate is precisely the mismatch check 3 exists to
	// refuse.
	claimedTask, err := c.pseudonyms.ClaimedTask(in.TaskRef)
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"task_ref %q is not a run identity component (doc 02 §5): %w", in.TaskRef, err)
	}
	claim := signing.Claim{Identity: spiffeID, Run: run.RunID, Task: claimedTask, AdoptedRun: in.AdoptRun}
	trailers, err := claim.Trailers()
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"the commit cannot be claimed for this run: %w", err)
	}

	worktree, err := c.workspace.Worktree(ctx, in.Repo)
	if err == nil {
		worktree, err = resolveWorktree(worktree, in.Worktree)
	}
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"no working tree for %s: %w", in.Repo, err)
	}

	tree, err := c.repos.StagedTree(ctx, worktree, in.StagedRef)
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"the staged tree of %s cannot be signed: %w", in.Repo, err)
	}
	if verr := event.ValidateGitObjectID(tree); verr != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"the staged tree is not a git object id: %v", verr)
	}

	// AFTER StagedTree AND NOT BEFORE IT — #280. Both gates are about the same
	// index and they can be wrong at once, so the order decides which sentence
	// the caller reads. `staged_ref` disagreeing with the index means the two
	// sides do not agree about WHICH TREE is being signed, and that has to be
	// settled before any question about what is in it; answering a moved index
	// with "you did not name a.txt" points the caller at the wrong half.
	//
	// It is the last of the cheap checks and still ahead of Phase A, which is
	// where everything knowable from the request and the repository belongs: an
	// intent left behind for a commit that was never going to be made is the
	// reconciler's work, and this one is knowable from the index alone.
	if len(in.Paths) > 0 {
		if perr := checkStagedPaths(ctx, c.repos, run.RunID, worktree, in.Paths); perr != nil {
			return nil, perr
		}
	}

	// The change's own identity, computed from the index for the same reason
	// the tree is: this is what `git commit` is about to make. Phase C
	// recomputes it from the commit object and refuses a disagreement --
	// ADR-0047.
	patchID, err := c.repos.StagedPatchID(ctx, worktree)
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"the staged change of %s has no patch id: %w", in.Repo, err)
	}

	// ADR-0024's definition of "Sigstore is reachable", asked BEFORE the
	// intent so that IP §6.3's two outages — which are the commonest cause of
	// a failed signature — do not each leave an intent for the reconciler.
	// It is not a guarantee: Fulcio can die between here and `git commit`, and
	// that residue is the A → B window named at the top of this file.
	var adoption *adoptionPlan
	if in.AdoptRun != "" {
		adoption, err = c.planAdoption(ctx, run.RunID, in.AdoptRun, worktree)
		if err != nil {
			return nil, err
		}
	}

	if perr := probeSigstore(ctx, c.sigstore); perr != nil {
		return nil, perr
	}

	// IP §6.1: any in-flight sign_commit aborts BEFORE Phase A when the
	// credential cannot be had.
	src := &signCommitSource{run: run, issue: func(ctx context.Context, r CredentialRun) (signing.Credential, error) {
		return c.credentials.IssueForSigning(ctx, r, in.RunToken)
	}}
	if perr := src.prime(ctx); perr != nil {
		return nil, perr
	}

	signer, err := c.signers.Open(src)
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"no signer for run %s: %w", run.RunID, err)
	}
	defer func() { _ = signer.Close() }()

	// ---- PHASE A ----------------------------------------------------------
	//
	// The tree hash is here and the commit SHA is not, because the commit does
	// not exist yet. That is the whole point: the intent names what is about
	// to be signed, so a signature found later can be matched back to it.
	intentFields := event.Fields{
		event.FieldSchemaVersion:  event.SchemaVersion,
		event.FieldEventType:      event.EventTypeCommitIntent,
		event.FieldSource:         event.SourceMCP,
		event.FieldRunID:          run.RunID,
		event.FieldSpiffeID:       spiffeID,
		event.FieldIdempotencyKey: signCommitPhaseKey(signCommitIntentKeyPrefix, in.IdempotencyKey),
		event.FieldRepo:           in.Repo,
		event.FieldTreeHash:       tree,
		event.FieldPatchID:        patchID,
	}
	wrote = true
	if adoption != nil {
		adoptedID, aerr := c.recordAdoption(ctx, run.RunID, spiffeID,
			signCommitPhaseKey(signCommitAdoptedKeyPrefix, in.IdempotencyKey), adoption)
		if aerr != nil {
			return nil, aerr
		}
		intentFields[event.FieldAdoptionEventID] = adoptedID
	}
	intent, err := c.append(ctx, run.RunID, event.EventTypeCommitIntent, intentFields)
	if err != nil {
		return nil, err
	}
	intentID, err := signCommitEventID(run.RunID, intent)
	if err != nil {
		return nil, err
	}

	// ---- PHASE B ----------------------------------------------------------
	//
	// Fulcio and Rekor happen inside this one call (ADR-0031). Nothing is
	// retried here: internal/signing bounds the child process, and a retry
	// loop around a `git commit` is a loop that can create two commits.
	result, err := signer.Sign(ctx, signing.Request{
		Repo:        worktree,
		Message:     in.Message,
		AuthorName:  c.authorName,
		AuthorEmail: c.authorEmail,
		Claim:       claim,
	})
	if err != nil {
		return nil, c.signingError(ctx, run.RunID, err)
	}
	if cerr := c.checkResult(ctx, run.RunID, worktree, tree, result, trailers); cerr != nil {
		return nil, cerr
	}

	// ---- PHASE C ----------------------------------------------------------
	//
	// The patch id is recomputed from the commit object rather than carried
	// over from Phase A. Carrying it over would record the intent's claim
	// twice and prove nothing; recomputing it asks whether the commit that now
	// exists is the change that was intended, which is a question with a real
	// wrong answer -- a hook that rewrote the tree, a signer given the wrong
	// worktree, an index that moved between the phases.
	committed, err := c.repos.CommitPatchID(ctx, worktree, result.CommitSHA)
	if err != nil {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"the signed commit %s has no patch id: %w", result.CommitSHA, err)
	}
	if committed != patchID {
		return nil, Errorf(ClassInvariantViolation, run.RunID,
			"commit %s carries patch id %s, and the intent recorded %s: the commit that "+
				"was signed is not the change that was intended",
			result.CommitSHA, committed, patchID)
	}

	if _, err := c.append(ctx, run.RunID, event.EventTypeCommitRecorded, event.Fields{
		event.FieldSchemaVersion:  event.SchemaVersion,
		event.FieldEventType:      event.EventTypeCommitRecorded,
		event.FieldSource:         event.SourceMCP,
		event.FieldRunID:          run.RunID,
		event.FieldSpiffeID:       spiffeID,
		event.FieldIdempotencyKey: signCommitPhaseKey(signCommitRecordedKeyPrefix, in.IdempotencyKey),
		event.FieldRepo:           in.Repo,
		event.FieldCommitSHA:      result.CommitSHA,
		event.FieldTreeHash:       tree,
		event.FieldPatchID:        committed,
		event.FieldRekorLogIndex:  result.Rekor.LogIndex,
		event.FieldRekorEntryUUID: result.Rekor.UUID,
		// The link. Without it a `commit_recorded` is a claim about a commit;
		// with it, it is the completion of a protocol somebody can audit.
		event.FieldIntentEventID: intentID,
	}); err != nil {
		return nil, err
	}

	return signCommitOut{
		CommitSHA: result.CommitSHA,
		RekorEntry: SignCommitRekorEntry{
			UUID:         result.Rekor.UUID,
			LogIndex:     result.Rekor.LogIndex,
			LogID:        result.Rekor.LogID,
			IntegratedAt: event.NewTimestamp(result.Rekor.IntegratedAt).String(),
		},
		Trailers: signCommitTrailers(result.Trailers),
	}, nil
}

// convergeOnRecorded answers the one question a takeover must ask before it
// re-runs anything: has THIS call already completed the protocol?
//
// # Why the question is asked of the chain and not of the store
//
// ADR-0017's store is where a reply lives, and a reply that was recorded is
// returned by the store itself — this function is never reached for one. What
// it is reached for is the kill between the Phase C append and that write: the
// store holds a claim with no reply, the claim's lease runs out, and the next
// caller is handed the tool to run a second time. The chain is the only place
// that still knows the first run got all the way through, and it knows it
// under a key this tool derives rather than one it has to search for.
//
// # Why this is not the repair ADR-0031 decision 6 refuses
//
// That refusal is about a commit whose Rekor entry nothing recorded: finding it
// means SEARCHING Rekor for a signature over an existing commit, which is the
// operation internal/signing keeps unexported and which IP §6.5 assigns to
// RM-035's reconciler. Nothing is searched here. The entry's uuid and log index
// are members doc 02 §3 REQUIRES of `commit_recorded`, so the record that is
// already on the chain names the entry completely, and the reply is read out of
// it rather than recovered from anywhere.
//
// # What the reply can and cannot carry
//
// `commit_sha`, the entry's `uuid` and `log_index`, and the trailers — which
// are a pure function of the identity, run and task the record itself names, so
// they are re-derived exactly rather than remembered. `log_id` and
// `integrated_at` are the log's own answer about the entry and doc 02 §3 gives
// `commit_recorded` no member for either, so a converged reply leaves them
// empty: they are a convenience for fetching an inclusion proof, and inventing
// them would be the only dishonest thing this function could do. A caller that
// needs them asks Rekor for the uuid it was just given.
func (c *signCommitService) convergeOnRecorded(
	ctx context.Context, in signCommitIn,
) (signCommitOut, bool, error) {
	refuse := func(format string, args ...any) (signCommitOut, bool, error) {
		return signCommitOut{}, false, Errorf(ClassInvariantViolation, in.RunID, format, args...)
	}

	key := signCommitPhaseKey(signCommitRecordedKeyPrefix, in.IdempotencyKey)
	record, found, err := c.ledger.EventByIdempotencyKey(ctx, key)
	if err != nil {
		return signCommitOut{}, false, credentialLedgerError(in.RunID, err)
	}
	if !found {
		return signCommitOut{}, false, nil
	}

	// The same three questions `append` asks of a record the ledger hands back,
	// and for the same reason: a derived key that named another record would
	// hand this call somebody else's commit, and the reply is the one thing a
	// caller will not check.
	if got, ok := record[event.FieldEventType].(string); !ok || got != event.EventTypeCommitRecorded {
		return refuse("the derived Phase C key names a %v event rather than a %s; "+
			"this call's completion cannot be read off it",
			record[event.FieldEventType], event.EventTypeCommitRecorded)
	}
	if got, ok := record[event.FieldRunID].(string); !ok || got != in.RunID {
		return refuse("the %s already recorded for this call is of run %v, and the call is "+
			"for run %q", event.EventTypeCommitRecorded, record[event.FieldRunID], in.RunID)
	}
	if got, ok := record[event.FieldRepo].(string); !ok || got != in.Repo {
		return refuse("the %s already recorded for this call is of repository %v, and the "+
			"call is for %q", event.EventTypeCommitRecorded, record[event.FieldRepo], in.Repo)
	}

	commitSHA, ok := record[event.FieldCommitSHA].(string)
	if !ok {
		return refuse("the recorded %s carries %s as %T, want a string",
			event.EventTypeCommitRecorded, event.FieldCommitSHA, record[event.FieldCommitSHA])
	}
	if verr := event.ValidateGitObjectID(commitSHA); verr != nil {
		return refuse("the recorded %s names commit %q, which is not a git object id: %v",
			event.EventTypeCommitRecorded, commitSHA, verr)
	}
	entryUUID, ok := record[event.FieldRekorEntryUUID].(string)
	if !ok || entryUUID == "" {
		return refuse("the recorded %s carries no %s; a signature with no transparency "+
			"entry is not one this tool may report as complete",
			event.EventTypeCommitRecorded, event.FieldRekorEntryUUID)
	}
	// int64 and not a wider read: doc 02 §4's parser produces integers as
	// int64, and a member of another type means the record was not written by
	// the serializer this tool writes through.
	logIndex, ok := record[event.FieldRekorLogIndex].(int64)
	if !ok {
		return refuse("the recorded %s carries %s as %T, want an integer",
			event.EventTypeCommitRecorded, event.FieldRekorLogIndex, record[event.FieldRekorLogIndex])
	}
	spiffeID, ok := record[event.FieldSpiffeID].(string)
	if !ok || spiffeID == "" {
		return refuse("the recorded %s names no identity, so the trailers the commit carries "+
			"cannot be re-derived", event.EventTypeCommitRecorded)
	}

	// Re-derived through the same pseudonymiser Phase B claimed through, so a
	// converged reply and the original reply are the same bytes rather than two
	// renderings of one claim (RM-079, #116).
	claimedTask, err := c.pseudonyms.ClaimedTask(in.TaskRef)
	if err != nil {
		return refuse("task_ref %q is not a run identity component (doc 02 §5): %v", in.TaskRef, err)
	}
	trailers, err := (signing.Claim{Identity: spiffeID, Run: in.RunID, Task: claimedTask}).Trailers()
	if err != nil {
		return refuse("the commit recorded for this call cannot be claimed for this run: %v", err)
	}

	return signCommitOut{
		CommitSHA:  commitSHA,
		RekorEntry: SignCommitRekorEntry{UUID: entryUUID, LogIndex: logIndex},
		Trailers:   signCommitTrailers(trailers),
	}, true, nil
}

// checkResult reads the signature back and refuses anything it cannot record.
//
// Every refusal here is INVARIANT_VIOLATION and never retryable, because the
// commit object already exists: a repeat of the request cannot unmake it, and
// a caller told to retry would create a second one. ADR-0031 reaches the same
// conclusion for the wrapper's own read-back checks, and for the same reason.
func (c *signCommitService) checkResult(
	ctx context.Context, runID, worktree, tree string,
	result signing.Result, claimed []signing.Trailer,
) error {
	if err := event.ValidateGitObjectID(result.CommitSHA); err != nil {
		return Errorf(ClassInvariantViolation, runID,
			"the wrapper reported %q as the commit it created: %v", result.CommitSHA, err)
	}

	// The signed commit's tree is compared with the tree Phase A recorded.
	// Without this the intent would be a claim about the request rather than
	// about the artifact, and a reconciler matching a Rekor entry to an intent
	// by tree hash would be matching on a value nothing ever checked.
	committed, err := c.repos.CommitTree(ctx, worktree, result.CommitSHA)
	if err != nil {
		return Errorf(ClassInvariantViolation, runID,
			"commit %s cannot be read back: %w", result.CommitSHA, err)
	}
	if committed != tree {
		return Errorf(ClassInvariantViolation, runID,
			"commit %s is of tree %s and the intent recorded %s; the signature does not "+
				"cover what was intended", result.CommitSHA, committed, tree)
	}

	// doc 02 §3 requires both members on `commit_recorded`. A signature with
	// no transparency entry is not non-repudiable and must not be recorded as
	// though it were (IP §6.3).
	if result.Rekor.UUID == "" {
		return Errorf(ClassInvariantViolation, runID,
			"commit %s was signed with no Rekor entry", result.CommitSHA)
	}
	if result.Rekor.LogIndex < 0 {
		return Errorf(ClassInvariantViolation, runID,
			"commit %s reports transparency-log index %d", result.CommitSHA, result.Rekor.LogIndex)
	}

	// The trailers the wrapper reports must be the ones this run claimed. A
	// disagreement here is IP §6.9's trailer spoofing arriving from our own
	// side of the boundary.
	if !slices.Equal(result.Trailers, claimed) {
		return Errorf(ClassInvariantViolation, runID,
			"commit %s carries trailers %v, and this run claimed %v",
			result.CommitSHA, result.Trailers, claimed)
	}
	return nil
}

// append writes one event and checks that what came back is what was written.
//
// The ledger returns the ORIGINAL event when an idempotency_key has already
// been used (LED-008). That is exactly the behaviour a replay depends on, and
// it is also the one way this tool could be handed another record's
// identifiers — so the returned event's type and run are compared with the
// append's before anything is read out of it.
func (c *signCommitService) append(
	ctx context.Context, runID, eventType string, body event.Fields,
) (event.Fields, error) {
	record, err := c.ledger.Append(ctx, body)
	if err != nil {
		return nil, credentialLedgerError(runID, err)
	}
	got, ok := record[event.FieldEventType].(string)
	if !ok || got != eventType {
		return nil, Errorf(ClassInvariantViolation, runID,
			"appending a %s returned a %v event; the idempotency_key names another record",
			eventType, record[event.FieldEventType])
	}
	scoped, ok := record[event.FieldRunID].(string)
	if !ok || scoped != runID {
		return nil, Errorf(ClassInvariantViolation, runID,
			"appending a %s for run %q returned an event of run %v",
			eventType, runID, record[event.FieldRunID])
	}
	return record, nil
}

// signCommitEventID reads the ledger-assigned event_id off an appended record.
func signCommitEventID(runID string, record event.Fields) (string, error) {
	raw, present := record[event.FieldEventID]
	if !present {
		return "", Errorf(ClassInvariantViolation, runID,
			"the appended intent carries no %s; nothing could reference it", event.FieldEventID)
	}
	id, ok := raw.(string)
	if !ok {
		return "", Errorf(ClassInvariantViolation, runID,
			"the appended intent's %s is %T, want a string", event.FieldEventID, raw)
	}
	if err := event.ValidateEventID(id); err != nil {
		return "", Errorf(ClassInvariantViolation, runID,
			"the appended intent's %s is not one: %v", event.FieldEventID, err)
	}
	return id, nil
}

// signCommitTrailers renders the wrapper's trailers as the wire carries them.
func signCommitTrailers(in []signing.Trailer) []SignCommitTrailer {
	out := make([]SignCommitTrailer, len(in))
	for i, t := range in {
		out[i] = SignCommitTrailer{Key: t.Key, Value: t.Value}
	}
	return out
}

// ---------------------------------------------------------------------------
// The two derived ledger keys.
// ---------------------------------------------------------------------------

// One tool call appends TWO events, and internal/ledger's idempotency_key is
// UNIQUE across the chain — so the caller's one key cannot be written twice.
// Both phases therefore carry a key DERIVED from the caller's, namespaced by
// the tool and the phase.
//
// Deriving both rather than spending the caller's key on the intent is
// deliberate. A key used verbatim would collide with the same key used by
// record_event or register_agent, and a colliding append does not fail: LED-008
// hands back the ORIGINAL event, of the wrong type, whose event_id this tool
// would then treat as an intent's. ADR-0017's store refuses that reuse one
// layer up — a key naming a different request is DUPLICATE_REQUEST — so the
// namespacing is the second of two independent refusals rather than the only
// one, and `signCommitService.append` checks the returned event's type as the
// third.
//
// The caller's key is not lost: it is the primary key of the idempotency
// store's own row, which is where an operator looks up what a call returned.
const (
	signCommitIntentKeyPrefix   = "sign_commit/intent/"
	signCommitRecordedKeyPrefix = "sign_commit/recorded/"
	signCommitAdoptedKeyPrefix  = "sign_commit/adopted/"
	// 128 bits of the digest, which keeps both keys far inside doc 02 §2's
	// 128-byte bound whatever the caller's key is — the reason a derivation is
	// used at all rather than a suffix, which would overflow for a key at the
	// limit.
	signCommitKeyHexDigits = 32
)

func signCommitPhaseKey(prefix, key string) string {
	// Quoted, so no run of concatenations can spell another key.
	digest := strings.TrimPrefix(event.Digest([]byte(strconv.Quote(key))), event.HashPrefix)
	return prefix + digest[:signCommitKeyHexDigits]
}

// ---------------------------------------------------------------------------
// Request validation.
// ---------------------------------------------------------------------------

// MaxSignCommitMessageBytes bounds the commit message.
//
// The message never reaches the ledger — doc 02 §3 gives `commit_intent` and
// `commit_recorded` no member for it — so this is not an E4 bound. It is a
// bound on an unbounded argument: a message is written to a file and becomes
// the preimage of a signature, and an argument with no limit is one an
// exhausted disk turns into an outage.
const MaxSignCommitMessageBytes = 64 << 10

// MaxSignCommitPaths bounds how many paths one commit may name (#280).
//
// Like the message bound above this is not an E4 bound — no path reaches the
// ledger — it is a bound on an argument that would otherwise have none. The
// number is chosen to be far above any commit a person reviews as a unit and far
// below anything that costs this process memory; a caller that needs more than
// this is committing a tree rather than a change.
const MaxSignCommitPaths = 4096

// taskRefOf reads a run's task from the ledger row that registered it.
//
// The caller used to pass this, and passing it is how a mismatch happens: an
// agent in a linked worktree derived the task from ITS branch rather than the
// one the run was minted from, and sign_commit refused the claim -- correctly,
// and after the fact. The value has one source and this is it.
func (c *signCommitService) taskRefOf(ctx context.Context, runID string) (string, error) {
	if c.runs == nil {
		return "", errors.New("no run directory is configured, so task_ref cannot be resolved")
	}
	run, found, err := c.runs.CredentialRun(ctx, runID)
	if err != nil {
		return "", err
	}
	if !found {
		return "", fmt.Errorf("no run %q", runID)
	}
	return run.TaskID, nil
}

// signCommitCheckRequest holds IP §4's arguments to their grammars.
//
// No refusal quotes an unbounded value back: an error message is a second
// place a payload could come to rest (the same rule record_event follows).
func signCommitCheckRequest(in signCommitIn) error {
	if err := event.ValidateIdentifier(in.RunID); err != nil {
		return Errorf(ClassRunNotFound, "", "%q is not a run id: %v", in.RunID, err)
	}
	reject := func(format string, args ...any) error {
		return Errorf(ClassInvariantViolation, in.RunID, format, args...)
	}
	if err := event.ValidateRepo(in.Repo); err != nil {
		return reject("repo: %v", err)
	}
	if err := signCommitCheckRef(in.StagedRef); err != nil {
		return reject("staged_ref: %v", err)
	}
	if err := signCommitCheckPaths(in.Paths); err != nil {
		return reject("paths: %v", err)
	}
	switch {
	case strings.TrimSpace(in.Message) == "":
		return reject("message is required: a commit message is part of the bytes that get signed")
	case len(in.Message) > MaxSignCommitMessageBytes:
		return reject("message is %d bytes, limit %d", len(in.Message), MaxSignCommitMessageBytes)
	case in.TaskRef == "":
		return reject("task_ref is required: it becomes the %s trailer (I6)", signing.TrailerAgentTask)
	case len(in.TaskRef) > event.MaxReferenceBytes:
		return reject("task_ref is %d bytes, limit %d", len(in.TaskRef), event.MaxReferenceBytes)
	}
	return nil
}

// signCommitCheckRef holds `staged_ref` to something git will read as a
// revision and never as an option.
//
// A leading `-` is refused rather than escaped: git's own argument parsing is
// what would interpret it, and a value that has to be defended against by
// quoting is one a later refactor forgets to quote.
func signCommitCheckRef(ref string) error {
	switch {
	case ref == "":
		return errors.New("required: it names the tree that is about to be signed")
	case len(ref) > event.MaxReferenceBytes:
		return fmt.Errorf("%d bytes, limit %d", len(ref), event.MaxReferenceBytes)
	case strings.HasPrefix(ref, "-"):
		return errors.New("starts with '-', which git reads as an option and not a revision")
	}
	for i := 0; i < len(ref); i++ {
		if b := ref[i]; b <= ' ' || b == 0x7f {
			return fmt.Errorf("contains a control byte or a space at offset %d", i)
		}
	}
	return nil
}

// signCommitCheckPaths holds `paths` to the ONE spelling it can ever be
// compared against: the way `git diff --cached --name-only` writes a path, which
// is relative to the top of the working tree and forward-slashed.
//
// EVERYTHING ELSE IS REFUSED RATHER THAN NORMALISED, and that is the opposite of
// the usual instinct. Normalising `/abs/repo/a.txt` or `./a.txt` into `a.txt`
// means guessing which tree the caller had in mind, and a guess that lands wrong
// does not fail — it makes the path FOREIGN, and the caller is refused for
// staging its own file. A spelling this cannot match is a caller misunderstanding
// the argument, and it is told so once instead of being refused forever.
//
// No refusal quotes a path back that has not already passed the length bound;
// a message is a second place a payload could come to rest.
func signCommitCheckPaths(paths []string) error {
	if len(paths) > MaxSignCommitPaths {
		return fmt.Errorf("%d paths, limit %d", len(paths), MaxSignCommitPaths)
	}
	for i, p := range paths {
		switch {
		case p == "":
			return fmt.Errorf("path %d is empty", i)
		case len(p) > event.MaxReferenceBytes:
			return fmt.Errorf("path %d is %d bytes, limit %d", i, len(p), event.MaxReferenceBytes)
		}
		for j := 0; j < len(p); j++ {
			if b := p[j]; b < ' ' || b == 0x7f {
				return fmt.Errorf("path %d holds a control byte at offset %d; git spells a "+
					"staged path on one line and none can carry this", i, j)
			}
		}
		switch {
		case strings.HasPrefix(p, "-"):
			return fmt.Errorf("path %q starts with '-'", p)
		case strings.HasPrefix(p, "/"):
			return fmt.Errorf("path %q is absolute; git names a staged path relative to the "+
				"top of the working tree, so an absolute one can never be the same string", p)
		case strings.Contains(p, `\`):
			return fmt.Errorf("path %q holds a backslash; git spells every staged path with "+
				"forward slashes on every platform", p)
		case strings.HasSuffix(p, "/"):
			return fmt.Errorf("path %q ends in '/'; git stages files and never directories, "+
				"so a directory name matches nothing", p)
		}
		for _, segment := range strings.Split(p, "/") {
			if segment == "" || segment == "." || segment == ".." {
				return fmt.Errorf("path %q is not in normal form; git names a staged path "+
					"from the top of the working tree with no empty, '.' or '..' segment", p)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// The bound on what a commit may carry — #280.
// ---------------------------------------------------------------------------

// checkStagedPaths is #261's rule asked on the commit path: everything that
// would be COMMITTED must be something the caller accounted for.
//
// # Why it is a subset and not an equality
//
// Naming a path the index does not hold is not an error. A caller names the
// paths its change is of; whether each of them actually differs from HEAD is
// git's answer, not the caller's, and a file it edited back to its original
// contents is absent from the index for a perfectly ordinary reason. #261's own
// accounting is the same shape — `set(staged) - wrote` — and for the same
// reason: the question is what gets committed, never what was offered.
//
// # Why the whole commit is refused and nothing is narrowed
//
// Narrowing means unstaging, and the paths that would be unstaged belong to
// somebody else — the writer this refusal exists to protect. #261 reached this
// conclusion first and stated it plainly: under-capturing leaves work unsigned,
// over-capturing signs a lie, and the third option quietly destroys a colleague's
// staging. So the index is left exactly as it was found and the caller is told
// which path is not its own.
func checkStagedPaths(
	ctx context.Context, repos SignCommitRepos, runID, worktree string, named []string,
) error {
	staged, err := repos.StagedPaths(ctx, worktree)
	if err != nil {
		// NOT "no paths are staged". An index that cannot be listed read as an
		// empty one would make this bound vacuous in exactly the state least
		// worth guessing about — the same call #261 makes when a run's record
		// cannot be read: no record, no capture.
		return Errorf(ClassInvariantViolation, runID,
			"what the index of %s would commit cannot be listed, so this call's `paths` "+
				"cannot be held to it: %v", worktree, err)
	}

	accounted := make(map[string]struct{}, len(named))
	for _, p := range named {
		accounted[p] = struct{}{}
	}
	first, count := "", 0
	for _, p := range staged {
		if _, ok := accounted[p]; ok {
			continue
		}
		if count == 0 {
			first = p
		}
		count++
	}
	if count == 0 {
		return nil
	}

	more := ""
	if count > 1 {
		more = fmt.Sprintf(" (and %d more)", count-1)
	}
	return Errorf(ClassInvariantViolation, runID,
		"the index holds %d path(s) this call did not name, the first being %q%s. "+
			"`git commit` commits the index, so signing now would put work this run "+
			"did not do under this run's identity, permanently and verifiably. Name "+
			"the path if it is yours; otherwise it belongs to whoever staged it and "+
			"is theirs to commit",
		count, first, more)
}

// ---------------------------------------------------------------------------
// Errors from the signing wrapper.
// ---------------------------------------------------------------------------

// signingError renders internal/signing's sentinels as IP §4's vocabulary
// (ADR-0028 decision 8: the mapping lives here, not there).
//
// Everything the wrapper can raise that is not one of the named outages is
// INVARIANT_VIOLATION and not retryable, and that is the honest reading:
// a signature that cannot be read back and a certificate that does not attest
// this run are both conditions in which a commit object may already exist, so
// telling a caller to retry would invite a second one.
//
// # Why gitsign's own refusal is re-probed
//
// ErrSigning is `gitsign` or `git` exiting non-zero, and its text is a
// subprocess's prose. It is what a Fulcio or Rekor outage that began AFTER the
// pre-Phase-A probe looks like from here — RM-034 measured the same thing from
// the other side and recorded it in ADR-0032: a Rekor outage can reach this
// layer as ErrSigning, and rendering that as INVARIANT_VIOLATION would tell an
// operator their system has a defect when a dependency is down. So the
// dependency is asked directly, once, and its answer decides the class. No
// prose is pattern-matched, which is the property ADR-0031 decision 2 was
// after when it made the trust-material fetch the discriminator.
//
// The probe runs on a context detached from the caller's cancellation: a
// caller who gave up is still owed the right class, and a cancelled context
// would otherwise make every late failure look like an outage.
func (c *signCommitService) signingError(ctx context.Context, runID string, err error) error {
	// An error that already carries a class keeps it. The credential source is
	// this package's own and classifies its failures itself; re-deriving them
	// from a sentinel would lose IDENTITY_UNAVAILABLE's retryability.
	var classified *Error
	if errors.As(err, &classified) {
		return err
	}
	switch {
	case errors.Is(err, signing.ErrSigningUnavailable):
		return Errorf(ClassSigningUnavailable, runID, "%w", err)
	case errors.Is(err, signing.ErrTransparencyUnavailable):
		return Errorf(ClassTransparencyUnavailable, runID, "%w", err)
	case errors.Is(err, signing.ErrCredentialUnavailable):
		return Errorf(ClassCredentialExpired, runID, "%w", err)
	}
	if errors.Is(err, signing.ErrSigning) {
		probe, cancel := context.WithTimeout(context.WithoutCancel(ctx), signCommitDiagnosisTimeout)
		defer cancel()
		if perr := probeSigstore(probe, c.sigstore); perr != nil {
			return Errorf(Classify(perr).Class, runID,
				"gitsign refused and Sigstore is unavailable: %v; the refusal was: %w", perr, err)
		}
	}
	return Errorf(ClassInvariantViolation, runID, "%w", err)
}

// signCommitDiagnosisTimeout bounds the one probe made on the error path. It is
// short: it exists to name a class, not to wait for a recovery.
const signCommitDiagnosisTimeout = 10 * time.Second

// ---------------------------------------------------------------------------
// The credential source.
// ---------------------------------------------------------------------------

// signCommitSource hands the wrapper this run's credential.
//
// It is primed before Phase A (IP §6.1) and hands the primed credential over
// on the wrapper's FIRST request, so the pre-fetch is not a second issuance. A
// SECOND request means the wrapper judged the credential unusable, which is
// IP §6.2's transparent re-fetch — deliberately not suppressed, because each
// issuance is its own auditable fact (ADR-0004).
type signCommitSource struct {
	run   CredentialRun
	issue func(context.Context, CredentialRun) (signing.Credential, error)

	mu     sync.Mutex
	primed *signing.Credential
}

func (s *signCommitSource) prime(ctx context.Context) error {
	cred, err := s.issue(ctx, s.run)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.primed = &cred
	return nil
}

func (s *signCommitSource) Credential(ctx context.Context) (signing.Credential, error) {
	s.mu.Lock()
	primed := s.primed
	s.primed = nil
	s.mu.Unlock()
	if primed != nil {
		return *primed, nil
	}
	return s.issue(ctx, s.run)
}

// SignCommitThroughGetCredential is the shipped SignCommitCredentials: the
// MCP's own get_credential tool, called in process.
//
// It is the shipped tool and not a second route to SPIRE on purpose. Going
// through get_credential means one audience allowlist, one retirement check,
// one SPIRE entry check and one `credential_issued` append (I3) — and it means
// a run retired a moment ago cannot sign, because the gate that refuses is the
// same gate an agent would have hit.
type SignCommitThroughGetCredential struct{}

// IssueForSigning mints one Sigstore-audience credential for the run.
func (SignCommitThroughGetCredential) IssueForSigning(
	ctx context.Context, run CredentialRun, runToken string,
) (signing.Credential, error) {
	out, err := getCredential(ctx, nil, getCredentialIn{
		RunID:    run.RunID,
		Audience: AudienceSigstore,
		// The token sign_commit authenticated, so this call meets the same
		// gate an agent's own get_credential would (#341).
		RunToken: runToken,
	})
	if err != nil {
		return signing.Credential{}, err
	}
	expiry, err := event.ParseTimestamp(out.ExpiresAt)
	if err != nil {
		return signing.Credential{}, Errorf(ClassInvariantViolation, run.RunID,
			"get_credential returned an expiry that is not a timestamp: %v", err)
	}
	return signing.Credential{
		Token: out.JWTSVID,
		// The identity comes from the run directory, which is what the ledger
		// recorded, and not from the token: a credential is checked against
		// what this run IS, so reading the identity out of the credential
		// would make that check compare a value with itself.
		SPIFFEID:  run.SPIFFEID,
		Audience:  AudienceSigstore,
		ExpiresAt: expiry.Time(),
	}, nil
}

// ---------------------------------------------------------------------------
// The shipped workspace.
// ---------------------------------------------------------------------------

// Workspace maps doc 02 §5's `host/org/name` onto `<root>/host/org/name`.
//
// The mapping is total and it is the only one: a caller names a repository,
// never a path, so there is no argument through which a directory outside the
// root can be reached. `ValidateRepo` is what makes that true rather than
// likely — it admits exactly three segments, each matching
// `[A-Za-z0-9][A-Za-z0-9._-]*`, so no segment can be `..` and no segment can
// contain a separator.
type Workspace struct{ root string }

// NewWorkspace roots a workspace at an absolute directory.
func NewWorkspace(root string) (*Workspace, error) {
	if root == "" {
		return nil, errors.New("a workspace needs a root directory to resolve repositories against")
	}
	if !filepath.IsAbs(root) {
		return nil, fmt.Errorf("workspace root %q is relative; it would resolve against "+
			"whatever directory this process happens to be in", root)
	}
	return &Workspace{root: filepath.Clean(root)}, nil
}

// resolveWorktree resolves an optional LINKED WORKTREE beneath a repository's
// working tree, and refuses everything that is not one.
//
// The empty string means the repository itself, so a caller that never heard of
// this argument signs exactly where it always did.
//
// WHY EVERY FAILURE IS A REFUSAL. The path this returns is where `git commit`
// runs, so it is where a commit gets WRITTEN. signCommitIn.Repo's own comment
// says the point of resolving through a workspace is that "a caller cannot name
// a directory the deployment did not publish" — a `..`, an absolute path or a
// symlink would hand that back. Clamping instead of refusing would sign
// something, report success, and never tell the caller its path was wrong.
//
// Symlinks are resolved before the containment check rather than after, because
// a symlink inside the repository pointing out of it passes a purely lexical
// test: `filepath.Join` and `Clean` operate on text and know nothing about what
// the filesystem will do with it.
func resolveWorktree(root, sub string) (string, error) {
	if sub == "" {
		return root, nil
	}
	if filepath.IsAbs(sub) {
		return "", fmt.Errorf("worktree %q is absolute; it must be a path relative to the "+
			"repository, because the repository is what names where a commit may be written", sub)
	}

	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("resolving the repository at %s: %w", root, err)
	}
	dir := filepath.Clean(filepath.Join(rootReal, filepath.FromSlash(sub)))
	// Best effort: a path that does not exist yet cannot be resolved, and the
	// `.git` check below is what refuses it. Only an existing symlink matters
	// here, and only because it can point out of the repository.
	if resolved, rerr := filepath.EvalSymlinks(dir); rerr == nil {
		dir = resolved
	}

	// filepath.Rel over a string compare: "/a/repo-two" has "/a/repo" as a
	// string prefix and is not inside it.
	rel, err := filepath.Rel(rootReal, dir)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		// SAY WHAT TO DO, not only what was refused. Reported 2026-09-09: this
		// message reads as a permissions boundary, so an agent whose worktree
		// sat beside the repository concluded it was not allowed to sign and
		// stopped. The fix was to move the directory, and nothing here hinted
		// at it. A refusal an operator cannot act on is a dead end with an
		// explanation attached.
		return "", fmt.Errorf("worktree %q is outside %s. A commit is written inside the "+
			"repository the run named, so the worktree has to live there too — create it "+
			"under the repository, for example `git worktree add .worktrees/%s`, and pass "+
			"that path instead", sub, root, filepath.Base(sub))
	}

	// The same check Worktree makes, and for the same reason: `.git` is a
	// directory in an ordinary clone and a FILE in a linked worktree, so its
	// existence is the test and its kind is not. This is the whole point of the
	// argument — an isolated subagent's tree is the file case.
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return "", fmt.Errorf("%s is not a git working tree: %w", dir, err)
	}
	return dir, nil
}

// Worktree returns the working tree for a repository.
func (w *Workspace) Worktree(_ context.Context, repo string) (string, error) {
	if err := event.ValidateRepo(repo); err != nil {
		return "", err
	}
	dir := filepath.Join(w.root, filepath.FromSlash(repo))
	// A working tree, not merely a directory: `.git` is a directory in an
	// ordinary clone and a file in a linked worktree or a submodule, so its
	// existence is the check and its kind is not.
	// G703: dir joins the workspace root and a repository id that
	// event.ValidateRepo admitted, whose grammar has no ".." segment.
	// nolintlint too: gosec's taint analysis reports this on some runs only.
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil { //nolint:gosec,nolintlint // G703, see above
		return "", fmt.Errorf("%s is not a git working tree: %w", dir, err)
	}
	return dir, nil
}

// ---------------------------------------------------------------------------
// The shipped git reader.
// ---------------------------------------------------------------------------

// GitRepos reads git plumbing with a built environment.
//
// It reads and never writes to a ref: `rev-parse` resolves, and `write-tree`
// writes tree objects to the object database and touches nothing reachable.
// That distinction is what keeps IP §6.3's "the repo has no new commit object
// at all" true — a tree written for a signature that never happened is
// unreferenced and is collected, and it is not a commit.
type GitRepos struct {
	// GitPath is the git binary. Empty means a PATH lookup.
	GitPath string
}

// signCommitGitEnv is ADR-0031 decision 3's argument applied to a read: the
// child's environment is built rather than inherited, so no `~/.gitconfig`,
// alias or credential helper can change what a plumbing command answers.
//
// # safe.directory: the two project mounts, and nothing wider (#308)
//
// A container that binds the host projects folder binds it twice: at
// /projects, and at INNSEGL_HOST_PROJECTS so that a linked worktree's `.git`
// file — which names its gitdir by the HOST path — resolves. The shipped core
// binds neither (ADR-0065, ADR-0071). Through that second mount Docker
// Desktop can report `.git` and the gitdir as uid 0, and git then refuses the
// repository as "dubious ownership". The config is isolated above, so the
// only trust it holds is what is written here: each mount root's subtree.
// Never a bare "*", and never a root that is not an absolute directory other
// than "/" itself, which would be "*" by another name.
func signCommitGitEnv(worktree string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + worktree,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=" + filepath.Join(worktree, ".innsegl-no-global-gitconfig"),
		"GIT_TERMINAL_PROMPT=0",
		// A read must never be answered by a pager or an editor.
		"GIT_PAGER=cat",
	}
	env = append(env, signing.SafeDirectoryEnv(ProjectMountRoots())...)
	return env
}

func (g GitRepos) git(ctx context.Context, worktree string, args ...string) (string, error) {
	path := g.GitPath
	if path == "" {
		path = "git"
	}
	cmd := exec.CommandContext(ctx, path, append([]string{"-C", worktree}, args...)...)
	cmd.Env = signCommitGitEnv(worktree)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s",
			strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// StagedTree resolves the tree that `git commit` would create, and refuses
// every state in which that tree is not what the caller asked for.
//
// Three refusals, and each is a failure that would otherwise appear after the
// intent was appended, or worse, after the commit existed:
//
//   - `staged_ref` names no tree. The caller's own reference is wrong.
//   - `staged_ref` names a tree the INDEX does not hold. `git commit` commits
//     the index, so signing would cover something other than what was named.
//   - the index is already the tree at HEAD. `git commit` refuses an empty
//     commit, so no commit object can exist — and this is exactly the state a
//     crash between Phase B and Phase C leaves behind, which is why the
//     message names the reconciler.
func (g GitRepos) StagedTree(ctx context.Context, worktree, stagedRef string) (string, error) {
	named, err := g.git(ctx, worktree, "rev-parse", "--verify", "--quiet", stagedRef+"^{tree}")
	if err != nil {
		return "", fmt.Errorf("staged_ref names no tree in %s: %w", worktree, err)
	}
	index, err := g.git(ctx, worktree, "write-tree")
	if err != nil {
		return "", fmt.Errorf("the index of %s cannot be resolved to a tree: %w", worktree, err)
	}
	if named != index {
		return "", fmt.Errorf(
			"staged_ref names tree %s and the index of %s holds %s; `git commit` commits "+
				"the index, so these must be the same tree", named, worktree, index)
	}
	// A repository with no HEAD has no tree to compare against, which is the
	// ordinary first-commit case and not a refusal.
	head, herr := g.git(ctx, worktree, "rev-parse", "--verify", "--quiet", "HEAD^{tree}")
	if herr == nil && head == index {
		return "", fmt.Errorf(
			"nothing is staged: the index of %s is already the tree at HEAD (%s), so git "+
				"would refuse to create a commit. If a signature for this tree already "+
				"exists, the missing commit_recorded is the reconciler's to append from "+
				"Rekor (IP §6.5)", worktree, index)
	}
	return index, nil
}

// StagedPaths lists every path the index holds against HEAD.
//
// `-z`, and that is not a detail. Without it git QUOTES any path holding a
// space, a quote or a non-ASCII byte — `"a b.txt"`, with the quotes in the
// output — so the comparison against what a caller named would miss exactly
// those paths and report them foreign. A bound that refuses every commit
// touching a file with a space in its name is a bound nobody keeps.
//
// `cmd.Output()` and not CombinedOutput: this answer is PARSED, and a line git
// wrote to stderr arriving in the middle of it would read as a path no caller
// could ever have named. patchIDOf makes the same choice for the same reason.
//
// An empty index is an empty list rather than a refusal. StagedTree has already
// refused that state by the time this is asked, and answering it with an error
// here would give one condition two different refusals.
func (g GitRepos) StagedPaths(ctx context.Context, worktree string) ([]string, error) {
	path := g.GitPath
	if path == "" {
		path = "git"
	}
	cmd := exec.CommandContext(ctx, path, "-C", worktree,
		"diff", "--cached", "--name-only", "-z")
	cmd.Env = signCommitGitEnv(worktree)
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("the staged paths of %s cannot be listed: %w", worktree, err)
	}
	var paths []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return paths, nil
}

// CommitTree returns the tree of one commit.
func (g GitRepos) CommitTree(ctx context.Context, worktree, commit string) (string, error) {
	tree, err := g.git(ctx, worktree, "rev-parse", "--verify", "--quiet", commit+"^{tree}")
	if err != nil {
		return "", fmt.Errorf("no tree for %s in %s: %w", commit, worktree, err)
	}
	return tree, nil
}

// ---------------------------------------------------------------------------
// The shipped signer factory.
// ---------------------------------------------------------------------------

// NewGitsignSigners returns the shipped SignCommitSigners: RM-032's wrapper,
// one Signer per call.
//
// One per call, not one per run. ADR-0031 notes the cost — the credential
// cache degrades into a fetch per commit — and it is the right trade here:
// a Signer holds a work directory and a cached credential, and a map of them
// keyed by run would be state to expire on retirement, which is the shape of
// the cached-credential grace path IP §6.2 forbids. The fetch is the same
// get_credential call an agent would make, and it is recorded (I3).
func NewGitsignSigners(cfg signing.Config) SignCommitSigners { return gitsignSigners{cfg: cfg} }

type gitsignSigners struct{ cfg signing.Config }

// Admits asks the wrapper's own author policy, so there is exactly one
// statement of who may author a commit in this deployment (I6).
func (g gitsignSigners) Admits(name, email string) error {
	return g.cfg.Author.CheckIdentity(name, email)
}

func (g gitsignSigners) Open(src signing.CredentialSource) (SignCommitSigner, error) {
	signer, err := signing.NewSigner(g.cfg, src)
	if err != nil {
		// Returned as a nil interface rather than a typed nil pointer: a
		// caller's `if signer != nil` must mean what it says.
		return nil, err
	}
	return signer, nil
}

const (
	// EnvHostProjects names the host directory a projects mount corresponds
	// to. Since ADR-0071 it is read here and nowhere else: it is one of the
	// two roots git's ownership check trusts.
	EnvHostProjects = "INNSEGL_HOST_PROJECTS"

	// DefaultProjectsMount is where a projects folder was mounted inside the
	// container.
	DefaultProjectsMount = "/projects"
)

// ProjectMountRoots are the two places this container sees the host projects
// folder: /projects, and INNSEGL_HOST_PROJECTS when it is set. They are the
// only roots git's ownership check is told to trust (#308).
func ProjectMountRoots() []string {
	return []string{DefaultProjectsMount, os.Getenv(EnvHostProjects)}
}
