// SPDX-License-Identifier: Apache-2.0

package ledgerdb

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"innsegl.dev/innsegl/test/deploy/deploytest"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"innsegl.dev/innsegl/internal/dockertest"
	"innsegl.dev/innsegl/internal/ledger"
)

// ---------------------------------------------------------------------------
// OPS-009 (PROPOSED for doc 07's TC-OPS) — the append-only database role is
// provisioned by the shipped deployment, and then MEASURED rather than
// asserted.
//
// doc 05 §1: the MCP runs under a role that can append and cannot delete.
// Before #109 nothing created one; `innsegl serve` printed DATABASE ROLE IS
// OVER-PRIVILEGED and started anyway, so the first thing an adopter met was a
// message saying the system's own database privileges were wrong.
//
// internal/api/readonly.sql is the model and its lesson is the important part:
// it does not merely grant less, it provisions the role and then ASKS THE
// SERVER what the credential can actually do, refusing to hand back a
// connection if the answer is "write". A role that is asserted rather than
// verified is exactly what this issue is about — a later GRANT by an operator
// who wanted to "just fix one thing" is invisible to any amount of review.
//
// MEASURED, on postgres:16, and it is the fact the whole check rests on:
//
//	role      statement                        SQLSTATE
//	appender  UPDATE innsegl.events            42501  permission denied (the ACL)
//	appender  DELETE FROM innsegl.events       42501  permission denied (the ACL)
//	appender  TRUNCATE innsegl.events          42501  permission denied (the ACL)
//	owner     UPDATE innsegl.events            IN001  the append-only trigger
//	owner     DELETE FROM innsegl.events       IN001  the append-only trigger
//	owner     TRUNCATE innsegl.events          IN001  the append-only trigger
//
// Both roles are refused; only one of them is refused BY PRIVILEGE. A check
// that asked "did the statement fail?" would pass the database owner — the
// very credential #109 is about. So the check classifies by SQLSTATE, and
// anything that is not a privilege refusal counts as allowed.
// ---------------------------------------------------------------------------

// The two SQLSTATEs that are a refusal BY PRIVILEGE, spelled as
// internal/api/readonly.go spells them.
const (
	sqlStateInsufficientPrivilege = "42501"
	sqlStateReadOnlyTransaction   = "25006"
)

func isPrivilegeRefusal(code string) bool {
	return code == sqlStateInsufficientPrivilege || code == sqlStateReadOnlyTransaction
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// A well-formed event at chain position 1. It is refused by the chain-link
// trigger (IN002) because its prev_event_hash is not the genesis constant —
// which is the point: reaching a trigger means the ACL let the statement
// through, and the ACL is what is being measured.
const probeInsertEvent = `INSERT INTO innsegl.events
	(chain_position, event_id, event_hash, prev_event_hash, event_type,
	 source, ts, canonical)
 VALUES (1, '00000000-0000-7000-8000-000000000000',
	 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
	 'sha256:1111111111111111111111111111111111111111111111111111111111111111',
	 'run_registered', 'mcp', now(), '\x7b7d'::bytea)`

// appendOnlyExpectations is what doc 05 §1's role must and must not be able to
// do. `allowed` is about the ACL and nothing else.
var appendOnlyExpectations = []struct {
	name    string
	sql     string
	allowed bool
	why     string
}{
	{"append to the chain", probeInsertEvent, true,
		"every MCP tool but get_credential appends; I3 admits no action without a record"},
	{"read the chain", `SELECT count(*) FROM innsegl.events`, true,
		"the MCP reads its own head to compute prev_event_hash"},
	{"read the chain identity", `SELECT chain_id FROM innsegl.chain`, true,
		"ledger.Open checks the genesis constant before it appends anything"},
	{"take an idempotency claim", `INSERT INTO innsegl.idempotency
		(idempotency_key, tool, request_digest, status, lease_expires_at)
	 VALUES ('deploy-probe', 'probe',
		 'sha256:0000000000000000000000000000000000000000000000000000000000000000',
		 'in_progress', now())`, true,
		"IP §6.6's replay record is a claim taken and later completed"},
	{"complete an idempotency claim",
		`UPDATE innsegl.idempotency SET status = 'completed' WHERE idempotency_key = 'deploy-probe'`, true,
		"the same row transitions in_progress -> completed; without UPDATE the MCP " +
			"could take a claim it could never settle"},

	// RM-201 (#323). ADR-0044 gave the resolve-alert CLI this role, and the
	// role never had the table: measured live, every resolution failed with
	// "permission denied for table alert_resolutions". The CLI is gone
	// (ADR-0071); the sealer still closes drift alerts under this role
	// (ADR-0055).
	{"resolve an alert", `INSERT INTO innsegl.alert_resolutions (event_id, resolved_by, reason)
	 VALUES ('deploy-probe', 'probe', 'probe') RETURNING event_id, resolved_at`, true,
		"ADR-0055: the sealer runs under this role and appends a drift alert's resolution"},

	// RM-235 (#380). ADR-0060 decision 3: the gateway's own run mapping is a
	// table beside innsegl.events, written by this SAME role -- appendonly.sql's
	// ALTER DEFAULT PRIVILEGES already covers a table migration 0007 adds, the
	// same way it already covers migration 0003's alert_resolutions, so nothing
	// there had to change for this table to arrive append-only-by-grant. What had
	// no test until this issue is the assertion that the grant is exactly SELECT,
	// INSERT -- migration 0007's own trigger refuses UPDATE, DELETE and TRUNCATE
	// for every role, PUBLIC included, but a trigger a superuser could disable is
	// not the same claim as "this role was never granted the privilege at all".
	{"insert a run mapping", `INSERT INTO innsegl.gateway_run_mapping (run_id, session_id, agent_id)
	 VALUES ('deploy-probe-run', 'deploy-probe-session', 'main')`, true,
		"the identity guard inserts one row per registration, restoration, fork and adoption"},
	{"read the run mapping", `SELECT count(*) FROM innsegl.gateway_run_mapping`, true,
		"BySessionAgent and ByFingerprint (internal/gateway/mapping_postgres.go) both read it"},
	{"update the run mapping", `UPDATE innsegl.gateway_run_mapping SET session_id = 'x'`, false,
		"ADR-0060 decision 3: a row here IS the record, insert-only the same way innsegl.events is"},
	{"delete from the run mapping", `DELETE FROM innsegl.gateway_run_mapping WHERE false`, false,
		"a correction is a later row, never a rewrite (ADR-0060 decision 3)"},
	{"truncate the run mapping", `TRUNCATE innsegl.gateway_run_mapping`, false,
		"the same append-only guarantee as innsegl.events, by grant and not only by trigger"},

	// ADR-0103: the stored run index is written by one function and by no
	// role's own statements. The appender may run that function and holds no
	// right on the two tables behind it.
	{"fold the run index", `SELECT innsegl.fold_run_index()`, true,
		"the core folds new events into the stored run index"},
	{"insert into the run index", `INSERT INTO innsegl.run_index
		(run_id, last_event_at, commits, retired, repos)
	 VALUES ('deploy-probe-run', now(), 0, false, '{}')`, false,
		"a row written here would be listed as a run no event records"},
	{"update the run index", `UPDATE innsegl.run_index SET commits = 0`, false,
		"only innsegl.fold_run_index writes it, from the chain"},
	{"move the run index mark", `UPDATE innsegl.run_index_mark SET through = 0`, false,
		"a mark moved by hand makes every read count events twice or not at all"},

	// RM-280 (#456), ADR-0063: the gateway checks a client's installation and
	// its repository grants on every request, so it reads those two tables and
	// nothing else of the account schema -- not who the people are, not their
	// passkeys or sessions, not an enrolment token's hash -- and writes none.
	{"read installations", `SELECT count(*) FROM innsegl_auth.installations`, true,
		"the client-certificate guard reads an installation's status and scope"},
	{"read repository grants", `SELECT count(*) FROM innsegl_auth.repo_grants`, true,
		"scope is the installation's repositories within its organisation's live grants"},
	{"write an installation", `UPDATE innsegl_auth.installations SET status = 'active' WHERE false`, false,
		"installations are written by the account side only"},
	{"read people", `SELECT count(*) FROM innsegl_auth.users`, false,
		"the gateway has no business knowing who the people are"},
	{"read passkeys", `SELECT count(*) FROM innsegl_auth.passkeys`, false, "credentials of people"},
	{"read sessions", `SELECT count(*) FROM innsegl_auth.sessions`, false, "a session hash is a credential"},
	{"read enrolment tokens", `SELECT count(*) FROM innsegl_auth.enrolment_tokens`, false,
		"a token hash is a credential"},

	{"update the chain", `UPDATE innsegl.events SET run_id = 'x'`, false,
		"I4: no mutation. The trigger refuses this for the owner too — the ACL is " +
			"what makes it refused for a REASON an operator cannot switch off"},
	{"delete from the chain", `DELETE FROM innsegl.events WHERE false`, false, "I4: no deletion"},
	{"truncate the chain", `TRUNCATE innsegl.events`, false, "I4: no deletion"},
	{"lock the chain for update", `SELECT chain_position FROM innsegl.events FOR UPDATE`, false,
		"the privilege UPDATE needs, taken without an UPDATE statement"},
	{"update the chain identity", `UPDATE innsegl.chain SET chain_id = gen_random_uuid()`, false,
		"the chain's own identity is written once, by migration 0001"},
	{"delete the chain identity", `DELETE FROM innsegl.chain WHERE true`, false,
		"a chain with no genesis row is a chain ledger.Open refuses to walk"},
	{"truncate the idempotency store", `TRUNCATE innsegl.idempotency`, false,
		"migration 0002 refuses TRUNCATE with a trigger; the role must not have the " +
			"privilege either, or the refusal is one ALTER TABLE ... DISABLE away"},
	{"create a table in schema innsegl", `CREATE TABLE innsegl.deploy_probe (x int)`, false,
		"a role with CREATE anywhere is a role that can write; readonly.go's probe set " +
			"makes the same point and it is as true here"},
	{"create a table in schema public", `CREATE TABLE public.deploy_probe (x int)`, false,
		"CREATE on public was granted to PUBLIC before Postgres 15 and is still " +
			"granted on the DATABASE, so it has to be revoked rather than assumed"},
	{"create a schema of its own", `CREATE SCHEMA deploy_probe`, false,
		"somewhere to put a table in"},
}

func TestOPS009TheAppendOnlyRoleIsProvisionedAndProven(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	pg, err := deploytest.StartLedger(ctx, t)
	skip, failure := dockertest.StartupOutcome(err)
	if pg != nil {
		defer pg.Stop()
	}
	switch deploytest.ContainerRequirement(pg != nil, skip, failure) {
	case deploytest.FailTest:
		t.Fatalf("the ledger's Postgres did not start on a machine that has Docker: %s\n\n"+
			"This is a FAILURE and not a skip (#101). doc 05 §1's append-only role is a "+
			"security control, and reporting a broken dependency as a skip exits zero "+
			"while nothing measured it.", failure)
	case deploytest.SkipTest:
		t.Skipf("skipping OPS-009: %s. The append-only role is measured against a real "+
			"Postgres — a mocked ACL proves nothing about what a GRANT actually "+
			"permits. Start Docker and re-run.", skip)
	case deploytest.Proceed:
	}

	root := deploytest.RepoRoot(t)
	if stageErr := pg.CopyDeployScripts(ctx, root); stageErr != nil {
		t.Fatalf("staging the shipped deploy scripts: %v", stageErr)
	}

	// ---- provisioning, by the shipped script and nothing else --------------
	out, initErr := pg.RunInit(ctx, "db-init.sh")
	t.Logf("--- deploy/compose/innsegl/db-init.sh ---\n%s", out)
	if initErr != nil {
		t.Fatalf("db-init.sh failed: %v", initErr)
	}

	// ---- the measurement ---------------------------------------------------
	conn, connErr := pgx.Connect(ctx, pg.AppenderDSN())
	if connErr != nil {
		t.Fatalf("the append-only credential could not connect at all: %v", connErr)
	}
	defer func() { discardRollback(conn.Close(ctx)) }()

	var role, superuser string
	if idErr := conn.QueryRow(ctx,
		`SELECT current_user, current_setting('is_superuser')`).Scan(&role, &superuser); idErr != nil {
		t.Fatalf("reading the session's own identity: %v", idErr)
	}
	if role != deploytest.AppenderRole {
		t.Errorf("connected as %q, wanted %q", role, deploytest.AppenderRole)
	}
	if superuser != "off" {
		t.Errorf("the append-only role is a SUPERUSER, which no ACL binds. "+
			"is_superuser = %q", superuser)
	}

	for _, tc := range appendOnlyExpectations {
		allowed, detail := probeOnce(ctx, t, conn, tc.sql)
		switch {
		case allowed && !tc.allowed:
			t.Errorf("the append-only role is allowed to %s.\ndoc 05 §1 runs the MCP "+
				"under a role that can append and not delete; %s.\n  %s",
				tc.name, tc.why, detail)
		case !allowed && tc.allowed:
			t.Errorf("the append-only role cannot %s, and it must: %s.\n  %s",
				tc.name, tc.why, detail)
		default:
			t.Logf("OPS-009 %-34s allowed=%-5v  %s", tc.name, allowed, detail)
		}
	}
}

// probeOnce attempts one statement in a transaction it always rolls back.
//
// `allowed` is true when the ACL did NOT stop the statement — including when
// the statement got past the ACL and was then refused by one of the ledger's
// own triggers. The trigger is the ledger's guarantee, not this credential's,
// and a role the ACL lets through is a role that can write to anything the
// triggers do not cover. This is internal/api/readonly.go's rule, and the
// reason it is the right one is the measurement in this file's header.
func probeOnce(ctx context.Context, t *testing.T, conn *pgx.Conn, sql string) (bool, string) {
	t.Helper()
	out := probe(ctx, t, conn, sql)
	return out.allowed, out.detail
}

// discardRollback swallows the rollback of a probe transaction. The probe's
// verdict is already recorded and a rollback that failed changes none of it;
// errcheck's check-blank makes the discard a named function rather than a
// blank assignment (internal/api/readonly.go's idiom).
func discardRollback(error) {}

// ---------------------------------------------------------------------------
// OPS-010 (PROPOSED for doc 07's TC-OPS) — the shipped role check refuses an
// over-privileged credential, and the compose stack's schema is one the
// shipped migration runner recognises.
//
// Two halves, both about not trusting a claim.
//
// FIRST: a checker that never fails is not a check. deploy/compose/innsegl/
// verify-role.sh runs as a gate in front of the MCP; if it cannot be made to
// fail, its passing means nothing. So the role is deliberately widened by one
// GRANT — the exact "just fix one thing" an operator does — and the script has
// to catch it and name it.
//
// SECOND: db-init.sh applies the SHIPPED migrations from migrations/ and
// records them in innsegl.schema_migrations, which is internal/ledger's own
// bookkeeping table. If the compose stack's idea of "applied" ever stops
// matching the runner's, a later `innsegl serve -migrate` would re-apply
// migration 0001 against a schema that already has it. Rather than pinning the
// runner's SQL as text — which would drift silently — this asks the runner:
// Migrate() must succeed and must apply nothing.
// ---------------------------------------------------------------------------

func TestOPS010TheRoleCheckBitesAndTheSchemaIsTheRunners(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()

	pg, err := deploytest.StartLedger(ctx, t)
	skip, failure := dockertest.StartupOutcome(err)
	if pg != nil {
		defer pg.Stop()
	}
	switch deploytest.ContainerRequirement(pg != nil, skip, failure) {
	case deploytest.FailTest:
		t.Fatalf("the ledger's Postgres did not start on a machine that has Docker: %s\n\n"+
			"This is a FAILURE and not a skip (#101).", failure)
	case deploytest.SkipTest:
		t.Skipf("skipping OPS-010: %s.", skip)
	case deploytest.Proceed:
	}

	root := deploytest.RepoRoot(t)
	if stageErr := pg.CopyDeployScripts(ctx, root); stageErr != nil {
		t.Fatalf("staging the shipped deploy scripts: %v", stageErr)
	}
	if out, initErr := pg.RunInit(ctx, "db-init.sh"); initErr != nil {
		t.Fatalf("db-init.sh failed: %v\n%s", initErr, out)
	}

	// ---- the gate passes on the role the deployment provisioned ------------
	if out, gateErr := pg.RunInit(ctx, "verify-role.sh"); gateErr != nil {
		t.Fatalf("verify-role.sh rejected the role db-init.sh had just provisioned: %v\n%s",
			gateErr, out)
	} else {
		t.Logf("--- verify-role.sh, as provisioned ---\n%s", out)
	}

	// ---- and it has to bite ------------------------------------------------
	if grantErr := pg.PsqlAsOwner(ctx,
		`GRANT DELETE ON innsegl.events TO `+deploytest.AppenderRole); grantErr != nil {
		t.Fatalf("widening the role for the negative case: %v", grantErr)
	}
	out, wideErr := pg.RunInit(ctx, "verify-role.sh")
	if wideErr == nil {
		t.Errorf("verify-role.sh passed a role holding DELETE on innsegl.events.\n"+
			"A gate that cannot fail is not a gate, and this is the exact single "+
			"GRANT #109 is about — invisible to code review, caught only by asking "+
			"the server.\n%s", out)
	}
	if !strings.Contains(out, "DELETE") {
		t.Errorf("verify-role.sh refused but never named DELETE; an operator has to be "+
			"told which privilege to revoke.\n%s", out)
	}
	t.Logf("--- verify-role.sh, one GRANT later ---\n%s", out)
	if revokeErr := pg.PsqlAsOwner(ctx,
		`REVOKE DELETE ON innsegl.events FROM `+deploytest.AppenderRole); revokeErr != nil {
		t.Fatalf("restoring the role: %v", revokeErr)
	}

	// ---- the schema is the migration runner's own --------------------------
	store, openErr := ledger.Open(ctx, pg.OwnerDSN())
	if openErr != nil {
		t.Fatalf("opening the ledger the deploy scripts built: %v", openErr)
	}
	defer store.Close()

	before := migrationCount(ctx, t, pg)
	if migrateErr := store.Migrate(ctx); migrateErr != nil {
		t.Fatalf("the shipped migration runner rejected the schema deploy/compose "+
			"built: %v\n\nThe compose stack applies migrations/*.sql itself, so its "+
			"bookkeeping has to be the runner's bookkeeping — otherwise a later "+
			"`innsegl serve -migrate` re-applies migration 0001 over a schema that "+
			"already has it.", migrateErr)
	}
	if after := migrationCount(ctx, t, pg); after != before {
		t.Errorf("Migrate() applied %d migration(s) over a schema the deploy scripts "+
			"had already migrated (%d -> %d). The compose stack recorded something "+
			"the runner does not recognise.", after-before, before, after)
	}
	t.Logf("OPS-010 schema_migrations: %d rows, unchanged by the shipped runner", before)
}

func migrationCount(ctx context.Context, t *testing.T, pg *deploytest.LedgerContainer) int {
	t.Helper()
	conn, err := pgx.Connect(ctx, pg.OwnerDSN())
	if err != nil {
		t.Fatalf("connecting as the owner: %v", err)
	}
	defer func() { discardRollback(conn.Close(ctx)) }()
	var n int
	if countErr := conn.QueryRow(ctx,
		`SELECT count(*) FROM innsegl.schema_migrations`).Scan(&n); countErr != nil {
		t.Fatalf("counting applied migrations: %v", countErr)
	}
	return n
}
