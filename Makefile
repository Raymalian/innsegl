# innsegl - build, test and lint entry points.
#
# Deliberately thin: CI runs exactly the targets a developer runs locally, so a
# green pull request and a green working copy mean the same thing.

BINARY      := innsegl
MODULE      := innsegl.dev/innsegl
CMD         := ./cmd/innsegl
VERSION_PKG := $(MODULE)/internal/version

VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  ?= $(shell git rev-parse HEAD 2>/dev/null || echo unknown)
# The commit date rather than wall-clock time, so a rebuild of the same source
# produces the same binary.
DATE    ?= $(shell git log -1 --format=%cI 2>/dev/null || echo unknown)

LDFLAGS := -X $(VERSION_PKG).version=$(VERSION) \
           -X $(VERSION_PKG).commit=$(COMMIT) \
           -X $(VERSION_PKG).date=$(DATE)

COVERPROFILE := cover.out
RELEASE_BINARY := $(or $(INNSEGL_RELEASE_DIR),/usr/local/libexec/innsegl)/innsegl

.PHONY: all build build-binary install-release client-restart update-client test test-clean lint cover smoke smoke-down spire-up spire-verify \
        spire-down spire-services-up spire-admin-relay-up spire-admin-relay-down \
        sigstore-up rekor-log-up rekor-index-ready sigstore-verify sigstore-down rekor-tlog-id rekor-reindex \
        innsegl-verify innsegl-canary innsegl-init \
        innsegl-verify-commit innsegl-down innsegl-purge innsegl-backup \
        innsegl-trust-volumes innsegl-ca-custody-init innsegl-ca-rotate innsegl-ca-rollback \
        spire-services-state rekor-log-state fulcio-ca-state innsegl-here-state image-publish deploy-gate \
        fulcio-file-ca-up fulcio-file-ca-run test-ids ca-custody-up ca-custody-volumes innsegl-images ca-custody-reset ca-custody-ready \
        ca-custody-stage ca-custody-switch ca-custody-back ca-custody-restore \
        innsegl-stack-clean innsegl-up-here verify-branch \
        install-hooks \
        verify-branch-selftest start backup-freshness update innsegl-here-services link clean \
        image-bundle dev-stack version-skew stack-announce innsegl-ledger-lease innsegl-freeze innsegl-thaw

all: build test lint

## build: compile the single innsegl binary, sign it on macOS if a Developer ID is held, and link it as ~/.local/bin/innsegl
#
# The signature is what lets macOS keep the binary's Local Network permission
# across rebuilds (scripts/codesign-cli.sh; $INNSEGL_CODESIGN_IDENTITY picks
# the identity, =none skips it). Nothing on Linux. The link puts the binary on
# the PATH (scripts/link-bin.sh); a file there that is not a link is left
# alone, as is a link already pointing at the installed release. Use
# update-client to install and restart.
build: build-binary
	@scripts/link-bin.sh "$(CURDIR)/$(BINARY)"

build-binary:
	go build -ldflags '$(LDFLAGS)' -o "$(BINARY)" $(CMD)
	@scripts/codesign-cli.sh "$(BINARY)"

## install-release: install the built binary for hooks and the client service (sudo, hash-checked)
install-release:
	@INNSEGL_SHOW_INSTALL_COMMAND=$(if $(filter 1,$(SHOW_COMMAND)),1,0) scripts/install-release.sh "$(CURDIR)/$(BINARY)"
	@scripts/link-bin.sh "$(RELEASE_BINARY)"

## client-restart: restart this machine's client service if it runs this build
client-restart:
	@scripts/client-restart.sh "$(CURDIR)/$(BINARY)"

## update-client: build, install and restart an enrolled workstation client
##   from what is checked out. It never moves the checkout: `innsegl update
##   client` does that, to an approved commit, and then runs this (ADR-0091).
update-client:
	@echo "Building the Innsegl client…"
	@$(MAKE) --no-print-directory -s build-binary
	@$(MAKE) --no-print-directory -s install-release
	@echo "Restarting the client service…"
	@$(MAKE) --no-print-directory -s client-restart

## test: run the full suite with the race detector
#
# WHAT "THE WHOLE SUITE" IS, ASKED RATHER THAN ASSUMED — RM-170 (#275). This was
# `go test ./...`, and `./...` reaches test/failure, which mints a new
# transparency-log tree, and test/smoke, which ends its teardown in
# `docker compose down -v`. Five call sites each decided that independently and
# three of them ran it against a live deployment inside two days.
#
# scripts/test-suite.sh is the single place that decides, and `run` is it doing
# the whole job: answer the question, refuse what must be refused, then run. On
# a host with no deployment the answer is `./...` and nothing changes.
test:
	@scripts/test-suite.sh run -race

## lint: vet and golangci-lint
# CI runs golangci-lint v2.13.2; another version reports differently. Install it with
#   go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.13.2
lint:
	go vet ./...
	golangci-lint run

## cover: write a coverage profile and print the per-function summary
# Same answer, same one place — see the note on `test` above.
cover:
	@scripts/test-suite.sh run -covermode=atomic -coverprofile=$(COVERPROFILE)
	go tool cover -func=$(COVERPROFILE)

# ---------------------------------------------------------------------------
# THE DURABLE TRUST ROOT (doc 05 §2; OPS-031..OPS-033).
#
# On 2026-09-16 a teardown with volumes removed, in one command, took the
# ledger from 19,595 chain positions to 60 and the transparency log from 525
# entries to 3, and minted a new Fulcio CA key and a new Rekor signing key.
# Every commit signed the previous day stopped verifying — the signature is
# intact and the trailer still matches the certificate; the CA that issued it
# and the log that recorded it are gone, and there is no repair. Four merged
# branches had to be re-signed from scratch to pass the merge gate. It happened
# twice the same day.
#
# The rule that follows is one sentence: THE TRUST ROOT MUST NOT LIVE WHERE THE
# TEARDOWN REACHES. Two lines below are what puts it out of reach.
#
# INNSEGL_TRUST_ENV names the six volumes and turns on their external
# declaration, so every compose invocation in this file resolves them to
# volumes DECLARED OUTSIDE the project: `down -v` can only detach them.
# The names come from the script rather than being repeated here, because a
# second copy of a volume name is a second thing that goes stale, and the one
# it goes stale against is a CA key.
#
# GUARD stands in front of every teardown. It refuses to remove a volume
# holding a key or the chain, names what it would have destroyed, and takes
# INNSEGL_DESTROY_TRUST_ROOT=<volume> from an operator who means it.
# ---------------------------------------------------------------------------
# ---------------------------------------------------------------------------
# LIVE OR DEV (RM-293, #469; ADR-0072; OPS-129).
#
# A machine that develops innsegl runs a stack too, and it ran it under the
# live names and the live trust volumes: a commit it signed carried a
# certificate from whatever CA key `innsegl-trust-fulcio-pki` held there, and
# nothing marked the stack as dev. scripts/stack-mode.sh decides, from an
# explicit marker only (`make dev-stack`, or INNSEGL_STACK=dev); no marker is
# live, and live is byte-for-byte what it was — every variable below expands
# to the text it always had.
#
# In dev, `env` is exported: the innsegl-dev name prefix the host-side scripts
# build container names from, the innsegl-dev-trust volume prefix, and host
# folders under $HOME/.innsegl/dev. The three compose file lists gain the
# deploy/compose/dev/ overlays, which rename projects, containers and networks.
#
# $(shell) is handed the prefixes by name, not by export: make before 4.4 does
# not pass exported variables to $(shell), and macOS ships 3.81.
# ---------------------------------------------------------------------------
INNSEGL_STACK_MODE := $(shell scripts/stack-mode.sh mode)
ifeq ($(filter dev live,$(INNSEGL_STACK_MODE)),)
$(error scripts/stack-mode.sh could not say whether this stack is dev or live; see above)
endif
$(foreach kv,$(shell scripts/stack-mode.sh env),$(eval export $(kv)))
ifeq ($(INNSEGL_STACK_MODE),dev)
unexport INNSEGL_TRUST_LEGACY_PREFIX
DEV_OVERLAY = -f deploy/compose/dev/$(1)
endif
STACK_PREFIX   := $(or $(INNSEGL_STACK_PREFIX),innsegl)
STACK_SHELL_ENV := INNSEGL_STACK_PREFIX='$(INNSEGL_STACK_PREFIX)' INNSEGL_TRUST_VOLUME_PREFIX='$(INNSEGL_TRUST_VOLUME_PREFIX)'
SPIRE_FILES    := -f deploy/compose/spire.yml$(if $(DEV_OVERLAY), $(call DEV_OVERLAY,spire.yml))
SIGSTORE_FILES := -f deploy/compose/sigstore.yml$(if $(DEV_OVERLAY), $(call DEV_OVERLAY,sigstore.yml))

# ADR-0076 (#533): CA key custody, unlocked by the operator's machine. OFF
# unless the compose .env says INNSEGL_CA_CUSTODY=on, so the shipped default is
# the file CA (OPS-051). On, the core runs with innsegl.custody.yml, and the
# store and its custodian run under sigstore.keycustody.yml. Fulcio itself
# moves onto the store only through `make innsegl-ca-rotate TO=custody`, which
# ends the file CA's era in the trust history; until then bring-up leaves it on
# the file CA and says so (OPS-149).
COMPOSE_ENV_FILE ?= deploy/compose/.env
CA_CUSTODY := $(shell grep -qsx 'INNSEGL_CA_CUSTODY=on' '$(COMPOSE_ENV_FILE)' && echo on)
INNSEGL_FILES  := -f deploy/compose/innsegl.yml$(if $(DEV_OVERLAY), $(call DEV_OVERLAY,innsegl.yml))$(if $(CA_CUSTODY), -f deploy/compose/innsegl.custody.yml$(if $(DEV_OVERLAY), $(call DEV_OVERLAY,innsegl.custody.yml)))

INNSEGL_TRUST_ENV := $(shell $(STACK_SHELL_ENV) deploy/compose/trust-volumes.sh env | tr '\n' ' ')
GUARD             := scripts/teardown-guard.sh

# ---------------------------------------------------------------------------
# EVERY `up` GOES THROUGH COMPOSE_UP (OPS-165).
#
# Compose recreates a service only when its own definition changed. A service
# that reads a key, credential or config file once, at start, is not
# recreated when a one-shot rewrites that file or an update changes a config
# it mounts from this checkout. MEASURED on a live core 2026-10-09 (#563):
# innsegl-s3-identities rewrote the object store's identity file with new
# keys, innsegl-s3 (up four days, definition unchanged) kept serving the old
# ones, innsegl-object-init was refused, and the update stopped with the core
# down until the store was restarted by hand.
#
# scripts/compose-up.py runs the one-shots that write such files first,
# hashes every long-running service's start-read inputs into its
# dev.innsegl.inputs label (INNSEGL_INPUTS_<SERVICE> in the compose files),
# then runs the `up`. A changed input is a changed label is a recreated
# service; nothing else moves. test/deploy pins both halves: every such
# service carries the label, and no line here runs a bare `docker compose up`.
# ---------------------------------------------------------------------------
COMPOSE_UP        := scripts/compose-up.py

## version-skew: run this commit's client against the core of commit OLD, and
##   the reverse, each on a development stack of its own (OPS-236)
version-skew:
	@scripts/version-skew.sh $(OLD)

## dev-stack: mark this repository's stack as a DEVELOPMENT stack, once
##   (its own names, its own trust root, loopback only; ADR-0072)
dev-stack:
	@scripts/stack-mode.sh mark-dev

## innsegl-trust-volumes: create the six volumes the trust root lives in
# Inside `make update` the check has already run once, before the steps
# (ADR-0088): INNSEGL_UPDATE_SHARED_DONE makes the steps' own prerequisite a
# no-op. It was once run three times in one update.
ifdef INNSEGL_UPDATE_SHARED_DONE
innsegl-trust-volumes: ; @:
else
innsegl-trust-volumes:
	deploy/compose/trust-volumes.sh ensure
endif

## spire-up: boot the reference SPIRE stack and create its bootstrap entries
spire-up: deploy-gate
	$(COMPOSE_UP) $(SPIRE_FILES) up -d
	deploy/compose/spire/register.sh

# spire-services-up: SPIRE's services brought up again, for `make update`.
# Through COMPOSE_UP, so a changed server.conf, agent.conf or SPIRE key reaches
# the running server and agent (OPS-165); on most updates it changes nothing.
spire-services-up: deploy-gate
	$(COMPOSE_UP) $(SPIRE_FILES) up -d

# The state of each `make update` step (ADR-0088): what its `up` would work
# from, and whether its services are up. Each is the step's own compose
# command with `state` where the step has `up`, so the two never render a
# different definition.
spire-services-state:
	@$(COMPOSE_UP) $(SPIRE_FILES) $(call UPDATE_STATE,spire-services-up)

## spire-verify: prove the SPIRE stack issues an SVID for an agent run
spire-verify:
	deploy/compose/spire/verify.sh

## spire-down: tear the SPIRE stack down, volumes included
spire-down:
	$(GUARD) docker compose $(SPIRE_FILES) --profile verify down -v

# ---------------------------------------------------------------------------
# The admin relay (RM-097, #156). OFF unless asked for: see spire.yml's
# spire-admin-relay service comment and runbooks/spire-admin-access.md for
# what it exposes, for how long, and the two other options this issue tried.
# ---------------------------------------------------------------------------

## spire-admin-relay-up: publish the SPIRE admin API to 127.0.0.1 (off by default)
spire-admin-relay-up: deploy-gate
	$(COMPOSE_UP) $(SPIRE_FILES) --profile adminrelay up -d spire-admin-relay

## spire-admin-relay-down: remove the admin relay — always run this when done
spire-admin-relay-down:
	docker compose $(SPIRE_FILES) --profile adminrelay rm --force --stop spire-admin-relay
	docker network rm $(STACK_PREFIX)-spire-admin-relay >/dev/null 2>&1 || true

# ---------------------------------------------------------------------------
# Self-hosted Sigstore (RM-030, #38). ADR-0010 made this the shipped default,
# not a CI-only convenience.
#
# INNSEGL_SPIRE_JWT_ISSUER is passed to BOTH compose files, and that is the
# whole reason these targets exist rather than a bare `docker compose up`.
# Fulcio believes exactly one issuer; spire-server stamps exactly one `iss`
# claim; spire-oidc advertises exactly one discovery document. All three read
# this variable, and spire.yml's own default (https://oidc.innsegl.dev) is an
# endpoint ADR-0010 decided is never stood up. Setting it in one place is what
# stops the two stacks booting in disagreement.
# ---------------------------------------------------------------------------
INNSEGL_SPIRE_JWT_ISSUER ?= http://spire-oidc:8080
# Exported, so every recipe and sub-make has it: sigstore.yml refuses to
# interpolate without it, for any compose verb, and a call site that forgot
# to pass it is how `make ca-custody-up` once failed on a live core (OPS-156).
export INNSEGL_SPIRE_JWT_ISSUER
# The tag deploy/compose/innsegl.yml builds and register.sh registers.
INNSEGL_IMAGE ?= innsegl:local

# WHICH TREE REKOR SERVES, remembered between boots.
#
# rekor mints a NEW Trillian tree whenever tlog_id is 0, so a restart moved the
# log to an empty tree and left every earlier entry stranded in the database --
# three times in two days, 50 entries. sigstore.yml carries the measurement.
#
# The id is written to a gitignored file on first boot and passed back in on
# every boot after that. A fresh clone has no file, passes 0, gets a tree, and
# records it; there is nothing to do by hand.
# RESOLVED AGAINST THE REPOSITORY, NOT THE TREE THIS RAN FROM (RM-150, #242).
# The pin is gitignored, so a git worktree is a checkout that does not have it —
# and the fallback for "no pin" is 0, which is the value that means MINT A NEW
# TREE. Bring-up from a worktree therefore re-pointed Rekor at an empty log:
# measured 2026-09-16, 74 entries became 1 and every commit ever signed answered
# `unavailable`. Nothing was destroyed and everything stopped being findable,
# which reads the same from outside.
REKOR_TLOG_FILE = $(shell $(STACK_SHELL_ENV) scripts/rekor-tlog-pin.sh path 2>/dev/null || echo deploy/compose/.rekor-tlog-id)
INNSEGL_REKOR_TLOG_ID ?= $(shell $(STACK_SHELL_ENV) scripts/rekor-tlog-pin.sh read 2>/dev/null || echo 0)

## rekor-tlog-id: print the tree rekor is serving and pin it for later boots
rekor-tlog-id:
	@scripts/rekor-tlog-pin.sh record http://127.0.0.1:$(INNSEGL_REKOR_PORT)

## sigstore-up: boot SPIRE and the local Fulcio/Rekor pair, wired to each other
#
# The trust volumes are ensured FIRST and not as a convenience: compose will
# not create an external volume, so a machine that has never run this needs
# them made before anything is brought up. `ensure` is a no-op on the second
# run and refuses rather than adopt a set stamped for another deployment.
sigstore-up: deploy-gate innsegl-trust-volumes
	@# RULE 1 above puts the pin back where a worktree can find it. This is rule
	@# 2, and it is the one that covers the CLASS: any way of losing the pin — a
	@# `git clean -x`, a clone beside an existing deployment — puts 0 back in
	@# front of a live log. Minting is only ever right when there is no log yet.
	@test -n '$(INNSEGL_REKOR_ALLOW_NEW_TREE)' || scripts/rekor-tlog-pin.sh guard
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(COMPOSE_UP) $(SPIRE_FILES) up -d
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  deploy/compose/spire/register.sh
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_REKOR_TLOG_ID='$(INNSEGL_REKOR_TLOG_ID)' \
	  INNSEGL_REKOR_PORT='$(INNSEGL_REKOR_PORT)' \
	  $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(SIGSTORE_FILES) up -d$(if $(CA_CUSTODY), $(SIGSTORE_UP_EXCEPT_FULCIO))
	@# The log is pinned BEFORE custody comes up (#622, OPS-233). It was
	@# after, so a custody failure stopped the bring-up with the log unpinned,
	@# and the next start was refused by the guard above.
	@$(MAKE) --no-print-directory rekor-index-ready
	$(if $(CA_CUSTODY),@$(MAKE) --no-print-directory ca-custody-up)

# Both this and innsegl-here-services ensure the trust volumes first: compose
# will not create an external volume, so a release that adds one broke the next
# `make update` on an existing host (#533).
# rekor-log-up: the log's own services brought up again, for `make update`.
# Compose recreates only what changed, so on most updates this does nothing;
# when sigstore.yml changed the log (#451 did) it is how the change reaches a
# running host. Fulcio is NOT named: on a host that runs it under
# sigstore.keycustody.yml, an `up` of fulcio from sigstore.yml alone would
# put the file CA back. `make start` brings Fulcio up as it always has.
# On such a host the step names the custody overlay too (#753): the custody
# services belong to this compose project, and given sigstore.yml alone
# compose reported them as orphan containers on every update.
REKOR_LOG_SERVICES := trillian-db trillian-log-server trillian-log-signer rekor
REKOR_LOG_COMPOSE = INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_REKOR_TLOG_ID='$(INNSEGL_REKOR_TLOG_ID)' \
	  INNSEGL_REKOR_PORT='$(INNSEGL_REKOR_PORT)' \
	  $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(if $(CA_CUSTODY),$(CA_CUSTODY_COMPOSE),$(SIGSTORE_FILES))
rekor-log-up: deploy-gate innsegl-trust-volumes
	@test -n '$(INNSEGL_REKOR_ALLOW_NEW_TREE)' || scripts/rekor-tlog-pin.sh guard
	$(REKOR_LOG_COMPOSE) up -d $(REKOR_LOG_SERVICES)
	@$(MAKE) --no-print-directory rekor-index-ready

rekor-log-state:
	@$(REKOR_LOG_COMPOSE) $(call UPDATE_STATE,rekor-log-up) $(REKOR_LOG_SERVICES)

# fulcio-file-ca-up: Fulcio brought up again from sigstore.yml, for
# `make update`, on a host that runs the file CA. #533 changed how Fulcio
# gets its CA key's password: from serve.yaml, which the bootstrap writes,
# instead of a command-line value. The bootstrap runs on every update (rekor
# depends on it), and may re-lock a key that was on the old public default;
# a Fulcio left on its old command line would then fail on its next restart.
# So the update recreates it. Compose recreates only what changed, so on most
# updates this does nothing. A host that runs Fulcio under
# sigstore.keycustody.yml is left alone: an `up` of fulcio from sigstore.yml
# alone would put the file CA back there (see rekor-log-up).
# Make chooses the branch, not a shell `if`: a failed ca-custody-up stops the
# update with its own error (it was once `make ca-custody-up; exit 0`, which
# hid the failure), and `make -n` shows the branch instead of running it.
fulcio-file-ca-up: innsegl-trust-volumes $(if $(CA_CUSTODY),ca-custody-up,fulcio-file-ca-run)

## fulcio-file-ca-run: Fulcio on the file CA, unless it already runs under custody
fulcio-file-ca-run: deploy-gate innsegl-trust-volumes
	@cmd=$$(docker inspect -f '{{json .Config.Cmd}}' $(STACK_PREFIX)-sigstore-fulcio 2>/dev/null); \
	 case "$$cmd" in \
	   *--ca=kmsca*) echo "make update: Fulcio runs under key custody; left as it is" ;; \
	   *) INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	        INNSEGL_REKOR_TLOG_ID='$(INNSEGL_REKOR_TLOG_ID)' \
	        $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(SIGSTORE_FILES) up -d fulcio ;; \
	 esac

# The CA step's state, for whichever of the two CAs this host runs.
fulcio-ca-state:
	@$(if $(CA_CUSTODY),INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	   $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) $(call UPDATE_STATE,fulcio-file-ca-up) innsegl-ca-store innsegl-ca-custodian innsegl-ca-bootstrap fulcio,INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	   INNSEGL_REKOR_TLOG_ID='$(INNSEGL_REKOR_TLOG_ID)' \
	   $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(SIGSTORE_FILES) $(call UPDATE_STATE,fulcio-file-ca-up) fulcio)

# rekor-index-ready: the log pinned and its search index complete, before
# anything that verifies starts. sigstore-up and rekor-log-up both end here.
#
# The old rekor-redis container (#451) is removed BY NAME. `up` leaves a
# container whose service is gone running, and --remove-orphans is NOT the
# answer: innsegl-ca-store is a service of this same compose project,
# declared in sigstore.keycustody.yml, and an `up` of sigstore.yml alone with
# --remove-orphans would remove the CA store on every host using key custody.
# Its volume is left; nothing mounts it.
#
# THE SEARCH INDEX IS NOT REBUILT AT EVERY START, and that is the point of
# #451. The index was Redis on a volume of its own, `down -v` removed it while
# the log kept every entry, and `innsegl verify` then accused good commits
# (OPS-036), so bring-up walked the whole log every time. Since ADR-0010's
# 2026-10-05 amendment it is a table in trillian-db, on the trust volume the
# log lives on. --if-behind asks the index how many of this tree's entries it
# holds and backfills only when that is fewer than the log: ONCE on a host
# whose log predates the move, and never after. It FAILS the bring-up when it
# cannot finish, because the core must not start verifying against an index
# that would call good commits never logged.
rekor-index-ready:
	@docker rm -f $(STACK_PREFIX)-sigstore-rekor-redis >/dev/null 2>&1 || true
	@# Waits for the log, and a bring-up that cannot pin it FAILS (#345): an
	@# unpinned log is refused by the guard on the next start.
	@$(MAKE) --no-print-directory rekor-tlog-id
	@INNSEGL_REKOR_URL='$(or $(INNSEGL_REKOR_URL),http://127.0.0.1:$(INNSEGL_REKOR_PORT))' \
	  scripts/rekor-reindex.sh --if-behind

## rekor-reindex: backfill Rekor's search index from the whole log, always
##   (bring-up does it only when the index is behind; this is the repair)
rekor-reindex:
	@INNSEGL_REKOR_URL='$(or $(INNSEGL_REKOR_URL),http://127.0.0.1:$(INNSEGL_REKOR_PORT))' \
	  scripts/rekor-reindex.sh

## sigstore-verify: obtain a real Fulcio certificate for a real JWT-SVID
sigstore-verify:
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  deploy/compose/sigstore/verify.sh

## sigstore-down: tear the Sigstore stack down, volumes included
sigstore-down:
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_TRUST_ENV) $(GUARD) docker compose $(SIGSTORE_FILES) down -v

# ---------------------------------------------------------------------------
# The fresh-clone contract (RM-054, #62).
#
# `make smoke` is not a convenience target. VERSIONING.md and doc 08 put the
# compose reference stack and this command inside the COMPATIBILITY SURFACE:
# if `make smoke` from the previous minor's README fails on a new minor, that
# is a breaking change misfiled as a minor and the release is blocked. Renaming
# this target, or changing what it runs, is a release decision.
#
# It runs OPS-004, which boots the reference stack from a copy of the
# repository's tracked-and-not-ignored files, drives a session through the
# gateway, and verifies the signed commit from a container with the ledger
# network detached. This proves VER-001's independence property.
#
# IT OWNS THE SHIPPED COMPOSE PROJECTS FOR THE LENGTH OF A RUN. To boot from
# nothing it first takes `innsegl-spire` and `innsegl-sigstore` down WITH THEIR
# VOLUMES, and it does so again at the end. A stack you brought up with
# `make sigstore-up` will be removed. That is what "fresh clone" means, and it
# is said here rather than discovered.
#
# Takes a few minutes and needs Docker, git and a Go toolchain. Set
# INNSEGL_TEST_KEEP_STACK=1 to leave everything running afterwards for
# inspection; `make smoke-down` then removes it.
# ---------------------------------------------------------------------------

## smoke: the fresh-clone contract — boot, run a gateway session, verify detached
#
# THE GUARD RUNS FIRST, AND IT IS INSIDE THE RECIPE RATHER THAN A PREREQUISITE —
# RM-170 (#275). `innsegl-stack-clean` is itself the `down -v` that #168 is
# about, so it must not run before the question is asked; make orders
# prerequisites left to right only while it is not running in parallel, and a
# gate that holds on a good day is the shape of defect this repository keeps
# finding. A sub-make is the ordering that does not depend on -j.
smoke:
	@scripts/test-suite.sh guard test/smoke
	@$(MAKE) --no-print-directory innsegl-stack-clean
	go test -tags destructive ./test/smoke -run TestOPS004 -count=1 -v -timeout 40m

# `make smoke` owns the shipped compose projects for the length of a run, and
# since RM-076 (#109) there are THREE of them rather than two.
#
# MEASURED, and it is why this prerequisite exists: `innsegl-core` mounts
# spire.yml's Workload API socket volume, because doc 05 §1 makes it an
# attested workload. A container holding that volume — running or merely
# stopped — makes the SPIRE project's `down -v` unable to remove it, and
# OPS-004 then fails, correctly and confusingly:
#
#   volumes from a previous run survived `down -v`:
#   [innsegl-spire_spire-agent-socket]
#
# OPS-004 itself removes only the two projects it knows about, and it is
# test/smoke's file. Removing the third here is what keeps `make smoke` the one
# command an adopter can always run — the promise doc 08 measures a release
# against. Errors are ignored: on a machine with no Docker, or with no innsegl
# stack, there is nothing to remove and that is not a failure.
innsegl-stack-clean:
	-@INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_SPIRE_PARENT_ID=unset \
	  $(INNSEGL_TRUST_ENV) $(GUARD) docker compose -f deploy/compose/innsegl.yml \
	  --profile canary down -v \
	  --remove-orphans >/dev/null 2>&1 || true

## smoke-down: remove what a kept `make smoke` stack left behind
smoke-down: innsegl-stack-clean
	-docker rm --force --volumes innsegl-smoke-core innsegl-smoke-ledger-relay innsegl-smoke-postgres
	-docker network rm innsegl-smoke-ledger
	-INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_TRUST_ENV) $(GUARD) docker compose -f deploy/compose/sigstore.yml down -v
	-$(GUARD) docker compose -f deploy/compose/spire.yml --profile verify down -v

# ---------------------------------------------------------------------------
# The components this project IS (RM-076, #109).
#
# spire.yml and sigstore.yml are doc 05 §1's dependency rows; innsegl.yml is
# the rest — postgres, the object store, the MCP, the reconciler, the sealer,
# the dashboard (innsegl-api) and the demo agent — and until #109 none of them existed as a
# compose service. The object store is one of those services (#451): one
# process whose S3 layer alone enforces object lock and alone is reachable.
#
# These targets sit on top of the sigstore ones rather than replacing them: the
# innsegl stack attaches to networks and a volume the other two own, so it
# cannot be brought up on its own and says so if you try.
# ---------------------------------------------------------------------------

INNSEGL_COMPOSE := $(INNSEGL_TRUST_ENV) docker compose $(INNSEGL_FILES)
# The same files through scripts/compose-up.py, the only way this file runs
# `up` (OPS-165): see COMPOSE_UP.
INNSEGL_COMPOSE_UP := $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(INNSEGL_FILES)

# Default repository identifier for verifying commits in the legacy workspace.
DEMO_REPO ?= github.com/innsegl-demo/scratch

# ---------------------------------------------------------------------------
# innsegl-up-here: the stack, built from THIS working tree.
#
# The core reads repositories only from its mirror, which clients push to
# (ADR-0065). It mounts no folder of the host's projects: on a core host that
# folder is the core's own disk, not any client's.
#
# REPO defaults to this checkout's identifier, read from git rather than
# assumed: the identifier comes from `origin`, so a fork or a rename is
# followed instead of hardcoded.
# ---------------------------------------------------------------------------
# The sed delimiter is `|` and not `#`, and that is the whole trick: `#` starts
# a comment in a Makefile even inside $(shell ...), so make never sees the
# closing parenthesis and reports "unterminated call to function `shell'" from
# a line that looks perfectly balanced. Escaped parentheses are avoided for the
# same class of reason -- make counts them.
#
# git@host:org/name.git and https://host/org/name.git both become host/org/name.

# INNSEGL_BUILD_SERVICES builds each image the stack runs exactly once. Several
# services share one image, and `compose build` with no names builds and
# unpacks that image once per service (measured: the same image exported
# seven times, about 30s each, on every update). One service per image:
# test/deploy/buildonce_test.go holds this list to the compose file.
# innsegl-api has an image of its own (the runtime plus the built UI, #475),
# so a dashboard change rebuilds and restarts it alone.
INNSEGL_BUILD_SERVICES := innsegl-core innsegl-backup innsegl-api

# DEPLOY_COMMIT names what a checkout is: HEAD, with "-dirty" when the
# tracked files differ from it. `make update` records the one it deployed in
# $(DEPLOYED_FILE) and does nothing when the checkout still matches it; a
# dirty tree never matches, so it is always built.
DEPLOY_COMMIT := $(shell git rev-parse --short=12 HEAD 2>/dev/null)$(shell git diff --quiet HEAD -- 2>/dev/null || echo -dirty)
# DEPLOY_STATE is what the marker holds: the commit and a checksum of the
# compose .env, which git does not track. Turning a profile on is a change to
# .env alone, and an update that compared only the commit started nothing
# (OPS-135). COMPOSE_ENV_FILE is set above, beside CA_CUSTODY.
DEPLOY_STATE := $(DEPLOY_COMMIT) env:$(shell if [ -f '$(COMPOSE_ENV_FILE)' ]; then cksum < '$(COMPOSE_ENV_FILE)' | cut -d' ' -f1; else echo none; fi)
DEPLOYED_FILE := .innsegl/deployed-commit$(if $(DEV_OVERLAY),-dev)
# The marker above is on the host, where no container sees it. DEPLOYED_REPORT
# copies its content to the volume the core mounts read-only, so `innsegl
# status` can say which commit the deployment is at (#868). It runs the core's
# own image, which is already here, with no network. It never fails an update:
# what status can show is no reason for an update to stop.
DEPLOYED_VOLUME := $(STACK_PREFIX)-core_innsegl-deployed
DEPLOYED_REPORT = { img=$$(docker inspect -f '{{.Image}}' $(STACK_PREFIX)-core 2>/dev/null) && [ -n "$$img" ] && docker run --rm --network none --user 0:0 --entrypoint /bin/sh -v $(DEPLOYED_VOLUME):/d "$$img" -c 'printf "%s\n" "$$1" > /d/deployed-commit && chmod 0644 /d/deployed-commit' sh '$(DEPLOY_STATE)' >/dev/null 2>&1 || echo "make update: the deployed commit was not written for the core to report; innsegl status will not show it"; }

# GO_IMAGE_COMMIT stamps the Go image (dev.innsegl.commit): the last commit
# that touched what that image is built from. Stamped with HEAD instead, every
# commit -- a dashboard or README change too -- made a new image, and compose
# restarted every service running it. The Dockerfile copies these paths and
# nothing else; test/deploy/buildonce_test.go holds the two lists together.
GO_IMAGE_INPUTS := cmd internal migrations go.mod go.sum Dockerfile

# No default build attestations. They record the build's own time, so every
# build -- even of unchanged sources, every layer cached -- had a new image
# ID, and compose restarted every service on it. Measured 2026-10-03: two
# compose builds of one commit, two IDs; with this set, one. The images are
# local and never pushed, so the attestation was read by nothing.
export BUILDX_NO_DEFAULT_ATTESTATIONS := 1
GO_IMAGE_COMMIT := $(shell git log -1 --format=%h --abbrev=12 -- $(GO_IMAGE_INPUTS) 2>/dev/null)$(shell git diff --quiet HEAD -- $(GO_IMAGE_INPUTS) 2>/dev/null || echo -dirty)
# A workstation's build carries the same commit as its source (CLI-062), so
# `innsegl status` can tell a client and a core built from different code: a
# client at a merge commit and a core built from the commit before it are the
# same code. LDFLAGS is defined at the top; this adds to it here, where the
# commit is known.
LDFLAGS += -X $(VERSION_PKG).source=$(GO_IMAGE_COMMIT)

# The other two images, stamped the same way (ADR-0070). innsegl-api's image is
# the runtime plus the built UI, so it carries GO_IMAGE_COMMIT and this one;
# the ui-build stage copies web/ alone (test/deploy/buildonce_test.go). The
# backup stage copies nothing from the build context.
UI_IMAGE_INPUTS := web Dockerfile
UI_IMAGE_COMMIT := $(shell git log -1 --format=%h --abbrev=12 -- $(UI_IMAGE_INPUTS) 2>/dev/null)$(shell git diff --quiet HEAD -- $(UI_IMAGE_INPUTS) 2>/dev/null || echo -dirty)
BACKUP_IMAGE_INPUTS := Dockerfile
BACKUP_IMAGE_COMMIT := $(shell git log -1 --format=%h --abbrev=12 -- $(BACKUP_IMAGE_INPUTS) 2>/dev/null)$(shell git diff --quiet HEAD -- $(BACKUP_IMAGE_INPUTS) 2>/dev/null || echo -dirty)

# BUILD ONCE, DEPLOY A VERIFIED IMAGE (ADR-0070). `make image-bundle` builds
# the three images on another machine for the deployment host's platform and
# saves them into dist/ as one file with its .sha256. innsegl-here-services
# loads that file instead of building when it is there for this commit, and
# refuses it -- starting nothing -- unless every image carries the commits
# above. INNSEGL_IMAGE_BUNDLE names a file elsewhere.
INNSEGL_IMAGE_PLATFORM ?= linux/amd64
INNSEGL_IMAGE_BUNDLE ?=
IMAGE_BUNDLE_ENV := INNSEGL_DEPLOY_COMMIT='$(DEPLOY_COMMIT)' INNSEGL_GO_IMAGE_COMMIT='$(GO_IMAGE_COMMIT)' INNSEGL_UI_IMAGE_COMMIT='$(UI_IMAGE_COMMIT)' INNSEGL_BACKUP_IMAGE_COMMIT='$(BACKUP_IMAGE_COMMIT)' INNSEGL_IMAGE_INPUTS='$(sort $(GO_IMAGE_INPUTS) $(UI_IMAGE_INPUTS) $(BACKUP_IMAGE_INPUTS))' INNSEGL_IMAGE_BUNDLE='$(INNSEGL_IMAGE_BUNDLE)' INNSEGL_IMAGE_PLATFORM='$(INNSEGL_IMAGE_PLATFORM)'
# PUBLISHED IMAGES (ADR-0087, ADR-0090). A host opts in by naming the registry
# in its settings file. Then the published images are its one source, each
# verified before it is used: it does not look for a bundle, and it builds
# only when the operator says INNSEGL_IMAGE_SOURCE=build. The signer and issuer
# a host verifies against are fixed in scripts/image-registry.sh and are not
# passed from here. cosign is installed from scripts/cosign.pin.
INNSEGL_IMAGE_REGISTRY ?= $(shell sed -n 's/^INNSEGL_IMAGE_REGISTRY=//p' '$(COMPOSE_ENV_FILE)' 2>/dev/null | tail -n 1)
INNSEGL_IMAGE_SOURCE ?=
COSIGN_BIN := $(CURDIR)/.innsegl/tools/cosign
IMAGE_REGISTRY_ENV = $(IMAGE_BUNDLE_ENV) INNSEGL_IMAGE_REGISTRY='$(INNSEGL_IMAGE_REGISTRY)' INNSEGL_IMAGE_SOURCE='$(INNSEGL_IMAGE_SOURCE)'
REPO      ?= $(shell git remote get-url origin 2>/dev/null | sed -e 's|^git@||' -e 's|^https://||' -e 's|^http://||' -e 's|:|/|' -e 's|\.git$$||')

# THE IDENTITY LISTENER IS OFF (ADR-0083, #604). Nothing shipped calls it: the
# gateway registers and records in process and `innsegl retire` runs on the core
# (ADR-0077). With it off the identity lifecycle is served on no listener at
# all. Setting it is an operator's opt-in, reachable on the compose network only.

# THE REAPER IS BACK ON (#180 fixed, 2026-09-09).
#
# It was turned on here for one minute on 2026-09-08 and expired two subagents
# that were alive and working -- 183 and 130 tool calls, last activity in the
# same second it killed them:
#
#   reap at 13:15:52Z: 2 entries in the agent subtree, 0 live, 2 expired
#
# It judged a run by its AGE, and a subagent works for hours on one registration
# and re-registers never. It now asks the ledger whether the run is still doing
# anything and reaps only a run that is past its TTL AND has gone quiet for the
# grace on top (internal/spire/silence.go). SPI-013 holds it to that against a
# real SPIRE and a real ledger: two runs, same agent type, same TTL, registered
# in the same second, both past the same deadline at the sweep -- one appends a
# tool_call and keeps its identity, the other is reaped.
#
# WHY THE SIGNAL CAN BE TRUSTED HERE. What registers a run is also what records
# every tool call it makes: the gateway, from the run's own traffic (ADR-0057,
# ADR-0058). A working run keeps appending, while a run that finished or died
# goes quiet. No traffic means no registration, so there is no run for the
# reaper to get wrong.
#
# It runs inside the MCP, with the sealer and the reconciler: compose's own
# default for INNSEGL_CORE_ALSO is seal,reconcile,reap,gateway (ADR-0056, ADR-0060), and empty
# here leaves that default alone. Set it only for the separate topology.
INNSEGL_CORE_ALSO ?=

# ADR-0047 decision 4, and the reason it is on here.
#
# PR #200 merged on 2026-09-10 by rebase, which is the only strategy `main`
# permits: required_linear_history forbids a merge commit and squash is
# disabled. All fifteen commits were rewritten, every gitsign signature
# destroyed, every Agent-* trailer intact. Nothing recorded the new SHAs,
# because nothing was configured to -- so `main` now carries fifteen commits
# that claim an identity with nothing on the object to back it, and no record
# tying them to the changes that were signed.
#
# Those fifteen cannot be recovered: they were signed before schema 2, so no
# patch_id was ever recorded for them. Everything signed from the cutover
# onwards can be, and this is what does it.
#
# OFF by default since the core reads repositories only from its mirror
# (ADR-0065): a mirror holds the commits clients push and the signed commits
# the core keeps, and no branch until clients push their branches (#465).
# Pointed at `main` it would report the branch unreadable every cycle and
# record nothing. Name a branch here once clients push it.
# Both or neither: the reconciler refuses one without the other, and it runs
# inside the core (test/deploy TestTheRebaseDefaultsAreSetTogether).
INNSEGL_REBASE_BRANCH ?=
INNSEGL_REBASE_REPOS ?=
# RM-104 (#169): where the reconciler finds the retained bodies INSIDE the
# container. innsegl.yml mounts the host path read-only at /harness-log.
# RM-104 (#169). Safe to enable because the check now only COUNTS: it appends
# nothing to the chain and therefore cannot accuse anyone. It was briefly
# enabled while it still appended and wrote 617 findings from 1121 claims —
# every one an honest write whose content a squash, a rebase or a later edit
# had moved. What is worth watching is the corroboration RATE, not any single
# uncorroborated write.
INNSEGL_WRITES_LOG_DIR ?= /harness-log
# The repositories RM-104's check may read, read from the core's mirror. Name
# the repositories agents WORK in: empty falls back to the rebase list, which
# is this repository alone and the wrong set — measured: 0 of 66 tool-call
# runs were in it.
INNSEGL_WRITES_REPOS ?=

## test-clean: remove containers a killed test run left behind
#
# A test package brings up its own Postgres (and sometimes a SPIRE or a
# Sigstore) in TestMain and removes it when the package finishes. A run that is
# KILLED never gets there, and Ctrl-C during a long suite is normal.
#
# Measured 2026-09-10: seven throwaway databases still running, two of them
# fourteen hours old, indistinguishable from a real one except by the random
# name Docker had given them. They are labelled now, so this is one line and it
# cannot touch the deployment -- innsegl-postgres carries no such label.
test-clean:
	@ids="$$(docker ps -aq --filter label=dev.innsegl.test 2>/dev/null)"; \
	if [ -z "$$ids" ]; then echo "test-clean: nothing left behind"; else \
	  echo "test-clean: removing $$(printf '%s\n' "$$ids" | grep -c .) container(s) from killed test runs"; \
	  docker rm --force --volumes $$ids >/dev/null; fi
	@docker network prune -f >/dev/null 2>&1 || true

## innsegl-up-here: bring the stack up, built from this working tree
innsegl-up-here: deploy-gate stack-announce sigstore-up innsegl-here-services

# stack-announce: the one line that says which stack this is, and the refusals
# a dev stack makes before anything starts (ADR-0072). `start` says it first
# itself, so its sub-make does not say it twice.
stack-announce:
	@test -n '$(INNSEGL_STACK_ANNOUNCED)' || scripts/stack-mode.sh announce

## innsegl-images: load this checkout's image bundle, or build the images here.
##   Everything that runs innsegl:local depends on it, the CA custodian
##   included: it once provisioned a store with the previous build's policy
##   because the store came up before the build (OPS-160).
# Inside `make update` the images are loaded or built once, before the steps
# (ADR-0088); two steps each asked for them and the build ran twice.
#
# The CA bootstrap is the fourth image (#622, OPS-235): built here with the
# others, custody on or off, so the four are this checkout's or none is.
# Nothing built it before: `compose up` reused whatever a host first built.
ifdef INNSEGL_UPDATE_SHARED_DONE
innsegl-images: ; @:
else
innsegl-images: deploy-gate
	@if $(IMAGE_BUNDLE_ENV) scripts/image-bundle.sh current; then exit 0; fi; \
	 source="$$($(IMAGE_REGISTRY_ENV) scripts/image-registry.sh source)" || exit $$?; \
	 case "$$source" in \
	 registry) \
	   echo "innsegl: taking the published images from $(INNSEGL_IMAGE_REGISTRY)"; \
	   scripts/cosign-install.sh '$(COSIGN_BIN)' && \
	   $(IMAGE_REGISTRY_ENV) COSIGN='$(COSIGN_BIN)' scripts/image-registry.sh fetch ;; \
	 *) \
	   bundle="$$($(IMAGE_BUNDLE_ENV) scripts/image-bundle.sh find)" || exit $$?; \
	   if [ -n "$$bundle" ]; then \
	     $(IMAGE_BUNDLE_ENV) scripts/image-bundle.sh load "$$bundle"; \
	     exit $$?; \
	   fi; \
	   echo "innsegl: no image bundle for $(DEPLOY_COMMIT); building here"; \
	   INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' INNSEGL_COMMIT='$(GO_IMAGE_COMMIT)' INNSEGL_UI_COMMIT='$(UI_IMAGE_COMMIT)' INNSEGL_BACKUP_COMMIT='$(BACKUP_IMAGE_COMMIT)' $(INNSEGL_COMPOSE) build $(INNSEGL_BUILD_SERVICES) && \
	   docker build --target ca-bootstrap --build-arg COMMIT='$(GO_IMAGE_COMMIT)' -t "$${INNSEGL_CA_BOOTSTRAP_IMAGE:-innsegl-ca-bootstrap:local}" -f Dockerfile . ;; \
	 esac
endif

# innsegl-here-services: innsegl's own services in THIS working tree, built
# and brought up; the trust services (SPIRE, Fulcio, Rekor) are left as they
# are. innsegl-up-here starts those first; `make update` assumes they run.
#
# --remove-orphans: a service removed from innsegl.yml leaves its container
# running, and compose does not stop it. The old innsegl-dashboard (nginx)
# held the dashboard's ports, so innsegl-api could not bind them (#475). The
# trust services are other compose projects and are not touched.
#
# The images come from a verified bundle when one is there for this commit
# (ADR-0070), and are built here when none is. A bundle that fails its checks
# stops this target before anything starts; it never falls back to a build.
# --no-build: the start that follows uses the images just loaded or built,
# and never builds one of its own.
INNSEGL_HERE_COMPOSE = INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_COMMIT='$(GO_IMAGE_COMMIT)' \
	  INNSEGL_UI_COMMIT='$(UI_IMAGE_COMMIT)' \
	  INNSEGL_BACKUP_COMMIT='$(BACKUP_IMAGE_COMMIT)' \
	  INNSEGL_CORE_ALSO='$(INNSEGL_CORE_ALSO)' \
	  INNSEGL_REBASE_BRANCH='$(INNSEGL_REBASE_BRANCH)' \
	  INNSEGL_REBASE_REPOS='$(INNSEGL_REBASE_REPOS)' \
	  INNSEGL_WRITES_LOG_DIR='$(INNSEGL_WRITES_LOG_DIR)' \
	  INNSEGL_WRITES_REPOS='$(INNSEGL_WRITES_REPOS)' \
	  INNSEGL_LOG_DIR='$(INNSEGL_LOG_DIR)' \
	  $(INNSEGL_COMPOSE_UP)
innsegl-here-services: deploy-gate innsegl-trust-volumes innsegl-images
	@scripts/stack-mode.sh check
	@test -n "$(REPO)" || { echo 'innsegl-up-here: no origin remote; pass REPO=host/org/name'; exit 2; }
	@# The stack's host folders are made here, as the user running make, for
	@# the reason innsegl-backup gives: a bind-mount source that does not exist
	@# is created by the runtime, and on Linux that means owned by root and
	@# unwritable by the uid-1000 services. Measured on a Linux core host
	@# 2026-10-02: the gateway could not write its CA certificate.
	@# host-dirs.sh also names a folder that exists and cannot be written:
	@# one the runtime made earlier, which mkdir passes over in silence.
	@# The log folder is needed: without it the gateway does not start, and
	@# the core with it (#805). That is refused here, before anything starts.
	@scripts/host-dirs.sh "$${INNSEGL_GATEWAY_CA_HOST_DIR:-$$HOME/.innsegl/ca}" --needed "$${INNSEGL_LOG_DIR:-$$HOME/.innsegl/log}" \
	  "$${INNSEGL_BACKUP_HOST_DIR:-$$HOME/innsegl-backups}"
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  deploy/compose/spire/register.sh
	$(INNSEGL_HERE_COMPOSE) up -d --remove-orphans --no-build

innsegl-here-state:
	@$(INNSEGL_HERE_COMPOSE) $(call UPDATE_STATE,innsegl-here-services)

# ---------------------------------------------------------------------------
# link: install the commit hook in one repository on this machine.
#
# It is `innsegl link <dir>` (ADR-0059): the repository's prepare-commit-msg
# hook, and nothing else about it. The core needs nothing per repository; a
# repository reaches it when the client pushes it to the mirror (ADR-0065).
# ---------------------------------------------------------------------------

# ===========================================================================
# The two commands.
#
# Everything below this line is one deployment's worth of settings that an
# operator should not have to know about. The targets above are the reference
# stack, documented and unchanged; these are the easy path onto it.
#
#   make start                      bring it up, ready to sign
#   make link DIR=~/Applications/x  install the commit hook in a project
#
# Agents' commits are signed through the gateway (ADR-0059); a human commits
# with plain git.
#
# The opinions baked in here, and each is a real choice rather than a default
# nobody thought about:
#
#   - the admin listener is OFF (ADR-0083). The gateway registers each run in
#     process, so nothing needs the identity lifecycle on the wire.
#   - the sealer and the reconciler run inside the MCP. That is innsegl.yml's
#     own default (ADR-0056), not a setting of this target.
#   - Rekor's host port is chosen at run time from what is free. 3000 is the
#     compose default and is taken by a great many development servers; the
#     failure is a bind error during bring-up that reads like a broken stack.
# ===========================================================================

## start: bring the whole thing up, ready to sign, with no setup
start: deploy-gate
	@scripts/stack-mode.sh announce
	@port=$$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'); \
	 echo "innsegl: rekor on 127.0.0.1:$$port"; \
	 INNSEGL_REKOR_PORT=$$port \
	 INNSEGL_STACK_ANNOUNCED=1 \
	 $(MAKE) --no-print-directory innsegl-up-here
	@echo
	@echo "ready. Next:"
	@echo "   make link DIR=~/Applications/<project>     install the commit hook in a project"
	@# #445, ADR-0062's 2026-10-01 amendment: while no account exists yet,
	@# print the one-time setup link rather than making the operator run the
	@# enrol-code command and build the URL by hand. The script reads the
	@# published address (INNSEGL_BIND, INNSEGL_DASHBOARD_PORT) itself, waits
	@# up to two minutes for innsegl-api, and then stops with one message that
	@# says how to get the link later (RM-325); a failure here never fails start.
	@scripts/setup-link.sh || true
	@# The transparency log's pinned tree is still there; if not, nothing
	@# signed now can be anchored (OPS-034). A fault, so it fails the start. A
	@# host with no pin yet passes. The backup's age is NOT checked here: a
	@# fresh install has no verified backup, and install.sh runs this target.
	@INNSEGL_REKOR_PORT="$${INNSEGL_REKOR_PORT:-$$(scripts/rekor-port.sh)}" scripts/rekor-tlog-health.sh

## backup-freshness: how old is the last VERIFIED backup, and did its host copy land
backup-freshness:
	@scripts/backup-freshness.sh

# SIGNING_ENV: what scripts/update-signing.sh needs to name the core and the repair.
SIGNING_ENV = INNSEGL_STACK_PREFIX='$(STACK_PREFIX)' INNSEGL_CA_CUSTODY='$(CA_CUSTODY)'
# A direct $(MAKE) reference makes GNU Make execute the entire compound
# recipe even under -n. Indirection keeps the probes and marker write in
# an ordinary recipe so Make itself handles dry runs (OPS-135).
UPDATE_SUBMAKE = $(MAKE)

# AN UPDATE RUNS A STEP ONLY WHEN WHAT THAT STEP READS HAS CHANGED (ADR-0088).
#
# A step's state is its rendered compose definition, its images, its
# start-read volumes, and two things named here (ADR-0092):
#   - $(call UPDATE_STATE,<target>): the recipe of the step's own target as
#     make renders it, the scripts that names and the scripts those name.
#     Not this whole file and not all of scripts/: a change to a target or a
#     script the step does not run is not a change to the step (OPS-224).
#   - UPDATE_STEP_READS: what every step reads besides — the compose
#     directory with its settings file and every config a service mounts.
#     Its Markdown files are not inputs. OPS-219 fails when a service mounts
#     a path of this checkout that is not under it.
UPDATE_STEP_READS := deploy/compose
UPDATE_STATE      = state --recipe $(1) $(foreach p,$(UPDATE_STEP_READS),--reads $(p))
UPDATE_STEPS_DIR  := .innsegl/update-steps$(if $(DEV_OVERLAY),-dev)
# UPDATE_STEP,<name>,<target>,<state target>: skip the step when its state is
# the one recorded after it last succeeded and its services are up; run it
# otherwise, and record its state once it has succeeded. A step that
# replaced a long-running container makes every step after it run: the
# order is the dependency. One that replaced nothing does not (ADR-0092):
# the steps after it are judged by their own state. FULL=1 runs them all. The shared work is already done, so the step is told not to
# repeat it.
UPDATE_STEP_STATE = INNSEGL_STATE_DETAIL='$(CURDIR)/$(UPDATE_STEPS_DIR)/$(1).now' INNSEGL_STATE_RUNNING='$(CURDIR)/$(UPDATE_STEPS_DIR)/$(1).running.now' \
	      $(UPDATE_SUBMAKE) -s --no-print-directory $(2)
UPDATE_STEP = { if [ -z '$(FULL)' ] && [ -z "$$ran" ] && \
	      scripts/update-step.sh unchanged '$(UPDATE_STEPS_DIR)' $(1) $$($(call UPDATE_STEP_STATE,$(1),$(3))); then :; \
	   else \
	     if [ -n '$(FULL)' ]; then echo "update: $(1): FULL=1; it runs"; \
	     elif [ -n "$$ran" ]; then echo "update: $(1): a step before it replaced a service; it runs"; fi; \
	     scripts/update-step.sh forget '$(UPDATE_STEPS_DIR)' $(1); \
	     $(UPDATE_SUBMAKE) $(if $(filter 1,$(VERBOSE)),,-s )--no-print-directory INNSEGL_UPDATE_SHARED_DONE=1 $(2) && \
	     { scripts/update-step.sh record '$(UPDATE_STEPS_DIR)' $(1) $$($(call UPDATE_STEP_STATE,$(1),$(3))) || true; \
	       if scripts/update-step.sh replaced '$(UPDATE_STEPS_DIR)' $(1); then ran=1; fi; }; \
	   fi; }
UPDATE_SIGNING = $(SIGNING_ENV) scripts/update-signing.sh

## update: rebuild and restart innsegl's own services only, for a stack that
##   is already up (`make start` once). SPIRE and Fulcio keep running; the
##   log's services are brought up again, which recreates only what changed
##   in them, and the log's search index is backfilled if it is behind
##   (#451). A code update takes the build and a
##   restart of what changed, not a full start. `docker compose up -d`
##   recreates only the services whose image or settings changed. With a
##   bundle from `make image-bundle` in dist/ for this commit, it loads and
##   checks that instead of building (ADR-0070). It waits for every service
##   it restarted and exits non-zero, naming one that does not come up (#573).
##   Once they are up it runs the signing probe in the core and exits non-zero
##   with the reason and the repair when the CA cannot sign; a probe that
##   already failed before the update is said so first (#587).
update: deploy-gate
	@scripts/stack-mode.sh check
	@if ! containers=$$(docker ps --format '{{.Names}}' 2>&1); then \
	   cause="Docker could not list containers."; \
	   fix="Check that Docker is running and that you selected the core host's Docker context."; \
	   case "$$containers" in \
	     *"dial unix "*"no such file or directory"*) \
	       cause="Docker socket is missing."; \
	       fix="Start Docker, or switch to the core host's Docker context." ;; \
	     *"permission denied"*) \
	       cause="Docker denied access."; \
	       fix="Check your access to the current Docker context." ;; \
	   esac; \
	   printf 'Core update blocked\n  Cause    %s\n  Fix      %s\n  Retry    make update\n' "$$cause" "$$fix" >&2; \
	   if [ "$(if $(filter 1,$(VERBOSE)),1,0)" = 1 ]; then \
	     printf '\nDocker diagnostic\n%s\n' "$$containers" >&2; \
	   else \
	     printf '  Details  make update VERBOSE=1\n' >&2; \
	   fi; \
	   exit 2; \
	 fi; \
	 missing=""; \
	 for service in $(STACK_PREFIX)-spire-server $(STACK_PREFIX)-sigstore-rekor; do \
	   if ! printf '%s\n' "$$containers" | grep -Fqx "$$service"; then \
	     missing="$${missing}$${missing:+, }$$service"; \
	   fi; \
	 done; \
	 if [ -n "$$missing" ]; then \
	   printf 'Core update blocked\n  Cause    Required services are stopped.\n  Missing  %s\n  Fix      Run make start on the core host.\n  Retry    make update\n' \
	     "$$missing" >&2; \
	   exit 2; \
	 fi
	@deployed=$$(cat '$(DEPLOYED_FILE)' 2>/dev/null); \
	 down=""; for c in $(STACK_PREFIX)-core $(if $(CA_CUSTODY),$(STACK_PREFIX)-ca-store $(STACK_PREFIX)-ca-custodian); do \
	   st=$$(docker inspect -f '{{.State.Status}} restarting={{.State.Restarting}}' $$c 2>/dev/null); \
	   [ "$$st" = "running restarting=false" ] || down="$$down $$c"; \
	 done; \
	 for pair in $$(cat '$(UPDATE_STEPS_DIR)'/*.running.now 2>/dev/null | tr ' ' '='); do \
	   st=$$(docker inspect -f '{{.State.Status}} restarting={{.State.Restarting}}' "$${pair#*=}" 2>/dev/null); \
	   [ "$$st" = "running restarting=false" ] || down="$$down $${pair%%=*}"; \
	 done; \
	 if [ -z '$(FULL)' ] && [ "$$deployed" = "$(DEPLOY_STATE)" ] && [ -z "$$down" ]; then \
	   $(DEPLOYED_REPORT); echo "make update: already up to date ($(DEPLOY_STATE)); nothing to do"; exit 0; fi; \
	 [ "$$deployed" = "$(DEPLOY_STATE)" ] && [ -n "$$down" ] && echo "make update: not running:$$down; starting again"; \
	 echo "make update: deployed $${deployed:-an unrecorded checkout}, checkout is $(DEPLOY_STATE)"; \
	 $(UPDATE_SIGNING) before; before=$$?; \
	 $(UPDATE_SUBMAKE) --no-print-directory innsegl-trust-volumes innsegl-images && \
	 ran="" && \
	 $(call UPDATE_STEP,spire,spire-services-up,spire-services-state) && \
	 $(call UPDATE_STEP,log,rekor-log-up,rekor-log-state) && \
	 $(call UPDATE_STEP,ca,fulcio-file-ca-up,fulcio-ca-state) && \
	 $(call UPDATE_STEP,innsegl,innsegl-here-services,innsegl-here-state) && \
	 INNSEGL_SIGNING_BEFORE=$$before $(UPDATE_SIGNING) after && \
	 mkdir -p "$$(dirname '$(DEPLOYED_FILE)')" && echo '$(DEPLOY_STATE)' > '$(DEPLOYED_FILE)' && \
	 $(DEPLOYED_REPORT) && \
	 { $(IMAGE_BUNDLE_ENV) scripts/image-bundle.sh prune || true; } && \
	 { $(IMAGE_REGISTRY_ENV) scripts/image-registry.sh prune || true; } && \
	 { docker image prune -f --filter label=dev.innsegl.commit >/dev/null 2>&1 || true; } && \
	 if [ -n "$$ran" ]; then \
	   printf '\n%s\n' "updated: a step ran only when what it reads had changed; within it, only the services whose image or settings changed were restarted"; \
	 else \
	   printf '\n%s\n' "updated: nothing a step reads has changed; nothing was started"; \
	 fi

## deploy-gate: refuse to start anything from a commit that is not approved
##   (ADR-0089, ADR-0090). Every target that starts a container passes
##   through it, so there is one answer however the stack is started. On a
##   host with no approvers file it says so and passes.
# Quiet in a sub-make: the first one said it. It still decides every time.
deploy-gate:
	@scripts/deploy-approval.sh check HEAD $(if $(filter 0,$(MAKELEVEL)),,>/dev/null)

## image-bundle: build the images once, here, for the deployment host
##   (INNSEGL_IMAGE_PLATFORM, default linux/amd64), into one file in dist/
##   with its .sha256 (ADR-0070). Refuses a dirty tree. Copy both files to
##   the host's dist/ and run `make update` there: it loads and checks them
##   instead of building.
image-bundle:
	@$(IMAGE_BUNDLE_ENV) scripts/image-bundle.sh create

## image-publish: for the image workflow — build and push the images of this
##   commit that are not yet published and signed, and write what was pushed
##   into OUT=<file> (ADR-0087). The workflow signs exactly those. Needs
##   INNSEGL_IMAGE_REGISTRY, INNSEGL_IMAGE_SIGNER and INNSEGL_IMAGE_ISSUER.
image-publish:
	@test -n "$(OUT)" || { echo 'image-publish: pass OUT=<file>'; exit 2; }
	@$(IMAGE_BUNDLE_ENV) scripts/image-registry.sh publish '$(OUT)'

## link: install the commit hook in a project — make link DIR=<project>
# The innsegl binary `link` runs: the one `make build` writes here, the same
# default install.sh uses.
INNSEGL_BIN_PATH ?= $(CURDIR)/$(BINARY)

link:
	@test -n "$(DIR)" || { echo 'link: pass DIR=<path to a git repository>'; exit 2; }
	@d="$$(cd '$(DIR)' && pwd -P)"; \
	 main="$$($(CURDIR)/scripts/repo-main-worktree.sh "$$d" || true)"; \
	 if [ -n "$$main" ] && [ "$$main" != "$$d" ]; then \
	   echo "link: $$d is a linked worktree, not a repository."; \
	   echo "  A worktree shares its repository's hooks, so the hook belongs to the"; \
	   echo "  repository; linking the worktree path names the wrong tree."; \
	   echo "  Link the repository instead:  make link DIR=$$main"; \
	   exit 2; \
	 fi; \
	 '$(INNSEGL_BIN_PATH)' link "$$d"

# ---------------------------------------------------------------------------
# The CA's key custody — rung 3 (RM-147, #238). OPT-IN, and nothing above
# changes because of it: the default stack is the file CA it has always been,
# which is what OPS-051 asserts.
#
# The store starts SEALED and there is no unseal key in this repository. That
# is the design and not a rough edge: a store that unseals itself holds a key
# something on this machine can read, which is the property this rung exists to
# remove. Losing the unseal key loses the CA exactly as losing a key file would
# — the same loss, a different custodian, and the custodian is now a person.
#
# A DEV STACK RUNS CUSTODY UNDER ITS OWN NAMES (#585). The compose files gain
# the dev overlays, and every container and trust volume named here follows
# STACK_PREFIX: innsegl-ca-store, innsegl-trust-ca-store and the rest on a live
# core, exactly as before; innsegl-dev-* on a dev stack, which can then never
# open, unlock or empty a live store (test/deploy OPS-129).
CA_CUSTODY_COMPOSE = $(SIGSTORE_FILES) -f deploy/compose/sigstore.keycustody.yml$(if $(DEV_OVERLAY), $(call DEV_OVERLAY,sigstore.keycustody.yml))
CA_CUSTODY_STORE_VOLUME   = $(STACK_PREFIX)-trust-ca-store
CA_CUSTODY_DATA_VOLUME    = $(STACK_PREFIX)-trust-ca-custody
CA_CUSTODY_CUSTODIAN      = $(STACK_PREFIX)-ca-custodian
CA_CUSTODY_STORE          = $(STACK_PREFIX)-ca-store

# Every service of sigstore.yml but Fulcio: with custody on, Fulcio is brought
# up by ca-custody-up, under the overlay or left on the file CA.
SIGSTORE_UP_EXCEPT_FULCIO = sigstore-bootstrap trillian-db trillian-log-server trillian-log-signer rekor

## ca-custody-up: ADR-0076 — the CA key store and its custodian; Fulcio on the
##   store once `make innsegl-ca-rotate TO=custody` has moved it there
ca-custody-up: deploy-gate innsegl-trust-volumes ca-custody-volumes innsegl-images
	$(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d innsegl-ca-store innsegl-ca-custodian
	@cmd=$$(docker inspect -f '{{json .Config.Cmd}}' $(STACK_PREFIX)-sigstore-fulcio 2>/dev/null); \
	 case "$$cmd" in \
	   *--ca=fileca*) echo "ca custody: on in .env, and Fulcio still runs the file CA."; \
	                  echo "  Finish the switch: make innsegl-ca-rotate CONFIRM=rotate TO=custody MODE=retire REASON='CA key custody'"; \
	                  echo "  (runbooks/ca-custody.md). Until then nothing about signing changes." ;; \
	   *) INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	        $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d innsegl-ca-bootstrap fulcio ;; \
	 esac

## ca-custody-volumes: ADR-0076 — the store's data and the sealed unlock
##   material, trust-root volumes the teardown guard refuses to remove
ca-custody-volumes: deploy-gate
	@for v in $(CA_CUSTODY_STORE_VOLUME) $(CA_CUSTODY_DATA_VOLUME); do \
	   docker volume inspect "$$v" >/dev/null 2>&1 || \
	   docker volume create --label dev.innsegl.trust-root="the CA key store and its sealed unlock material (ADR-0076)" "$$v" >/dev/null || exit 1; \
	 done
	@# The custodian runs as the CA's uid and writes the sealed material here.
	@docker run --rm -v $(CA_CUSTODY_DATA_VOLUME):/d $(CA_CUSTODY_CHOWN_IMAGE) chown 65532:65532 /d

CA_CUSTODY_CHOWN_IMAGE = alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce
# The volume the store's root and Fulcio's issuer config live in under custody.
CA_CUSTODY_KMS_VOLUME = $(STACK_PREFIX)-sigstore_sigstore-fulcio-kms

# The steps `make innsegl-ca-rotate TO=custody` runs (scripts/ca-rotate.sh).
## ca-custody-reset: remove a CA key store nothing depends on, so `make update`
##   provisions a fresh one (CONFIRM=reset; refuses while Fulcio runs on it or
##   the trust history holds its root)
ca-custody-reset:
	@INNSEGL_STACK_PREFIX='$(STACK_PREFIX)' scripts/ca-custody-reset.sh

## ca-custody-ready: exit 0 when the store is unlocked and the CA has a token
ca-custody-ready:
	@docker exec $(CA_CUSTODY_CUSTODIAN) innsegl ca-custodian ready

## ca-custody-stage: mint the store's root, if there is none, and print it
ca-custody-stage: deploy-gate innsegl-trust-volumes
	@$(INNSEGL_TRUST_ENV) docker compose $(CA_CUSTODY_COMPOSE) create --no-recreate innsegl-ca-bootstrap >&2
	@docker run --rm -v $(CA_CUSTODY_KMS_VOLUME):/k $(CA_CUSTODY_CHOWN_IMAGE) chown 65532:65532 /k
	@$(INNSEGL_TRUST_ENV) docker compose $(CA_CUSTODY_COMPOSE) run --rm --no-deps innsegl-ca-bootstrap >&2
	@docker run --rm -v $(CA_CUSTODY_KMS_VOLUME):/k:ro $(CA_CUSTODY_CHOWN_IMAGE) cat /k/chain.pem

## ca-custody-restore: the store and its sealed material from a trust-key
##   backup extracted with `innsegl trust-backup drill --extract DIR`.
##   FROM=DIR CONFIRM=restore. The store comes back sealed under its original
##   keys; the operator's machine unlocks it (runbooks/ca-custody.md).
ca-custody-restore: deploy-gate innsegl-trust-volumes
	@test '$(CONFIRM)' = restore || { echo 'ca-custody-restore: set CONFIRM=restore; it replaces the CA key store with the backup'"'"'s'; exit 2; }
	@test -s '$(FROM)/ca-store/store.snap' && test -s '$(FROM)/ca-custody/unlock.age' || \
	  { echo 'ca-custody-restore: FROM must be an extracted backup holding ca-store/store.snap and ca-custody/unlock.age'; exit 2; }
	@# The custodian initialises any new store it finds, so it is stopped first.
	-$(INNSEGL_TRUST_ENV) docker compose $(CA_CUSTODY_COMPOSE) stop innsegl-ca-custodian innsegl-ca-store
	-$(INNSEGL_TRUST_ENV) docker compose $(CA_CUSTODY_COMPOSE) rm -f innsegl-ca-custodian innsegl-ca-store
	docker volume rm $(CA_CUSTODY_STORE_VOLUME)
	@$(MAKE) --no-print-directory ca-custody-volumes
	docker run --rm -v $(CA_CUSTODY_DATA_VOLUME):/c -v '$(abspath $(FROM))/ca-custody:/in:ro' $(CA_CUSTODY_CHOWN_IMAGE) \
	  sh -c 'mkdir -p /c/material && cp /in/unlock.age /c/material/unlock.age && chown -R 65532:65532 /c && chmod 0600 /c/material/unlock.age'
	$(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d --no-deps innsegl-ca-store
	$(INNSEGL_TRUST_ENV) docker compose $(CA_CUSTODY_COMPOSE) run --rm --no-deps \
	  -v '$(abspath $(FROM))/ca-store:/restore:ro' innsegl-ca-custodian restore /restore/store.snap
	$(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d --no-deps innsegl-ca-custodian
	@echo 'ca-custody-restore: done. Unlock it from the operator'"'"'s machine: innsegl ca-custody unlock'

## innsegl-acme-credential: store the DNS provider's credential for a public server
##   certificate (#473) — make innsegl-acme-credential FILE=<file holding only the token>
# The token goes into its own volume, read-only to the core and to nothing else
# (ADR-0078's per-host credential). A changed token recreates a running core
# at once (scripts/compose-up.py hashes the volume; see the recipe).
ACME_CREDENTIAL_VOLUME = $(STACK_PREFIX)-core_innsegl-credential-acme-dns
innsegl-acme-credential: deploy-gate
	@test -s '$(FILE)' || { echo 'innsegl-acme-credential: FILE=<a file holding only the DNS provider token>'; exit 2; }
	@docker volume create $(ACME_CREDENTIAL_VOLUME) >/dev/null
	@docker run --rm -i --network none -v $(ACME_CREDENTIAL_VOLUME):/c $(CA_CUSTODY_CHOWN_IMAGE) \
	  sh -c 'umask 077 && cat > /c/dns-token.new && mv /c/dns-token.new /c/dns-token && chown 1000:1000 /c /c/dns-token && chmod 0400 /c/dns-token' < '$(FILE)'
	@# The core reads the credential at start, and `make update` does nothing for
	@# an unchanged checkout: bring the services up here, so the changed volume
	@# recreates the core now (scripts/compose-up.py). A stack that is not up
	@# is left alone; `make start` reads it.
	@if docker ps --format '{{.Names}}' | grep -qx $(STACK_PREFIX)-core; then \
	   $(MAKE) --no-print-directory innsegl-here-services; fi
	@echo 'innsegl-acme-credential: stored; with INNSEGL_ACME=on and the INNSEGL_ACME_* settings in the compose .env, the core uses it'

## ca-custody-switch: Fulcio onto the store
ca-custody-switch: deploy-gate innsegl-trust-volumes
	@INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d --no-deps fulcio >&2

## ca-custody-back: Fulcio onto the file CA again, which custody left untouched
ca-custody-back: deploy-gate innsegl-trust-volumes
	@INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(SIGSTORE_FILES) up -d --no-deps fulcio >&2

## innsegl-ca-custody-init: once — start the store and mint its keys
innsegl-ca-custody-init: deploy-gate innsegl-trust-volumes
	$(INNSEGL_TRUST_ENV) $(COMPOSE_UP) $(CA_CUSTODY_COMPOSE) up -d innsegl-ca-store
	@INNSEGL_CA_STORE_CONTAINER='$(CA_CUSTODY_STORE)' scripts/ca-custody.sh init

## innsegl-ca-rotate: replace the Fulcio CA; the old root stays trusted for what
##   it signed. CONFIRM=rotate MODE=retire|revoke REASON='...'
##   [BACKUP_MAX_AGE_HOURS=N] [TO=custody]. Read runbooks/trust-rotation.md
##   first; TO=custody moves Fulcio onto the CA key store (runbooks/ca-custody.md).
innsegl-ca-rotate:
	@INNSEGL_STACK_PREFIX='$(STACK_PREFIX)' INNSEGL_STACK_MODE='$(INNSEGL_STACK_MODE)' \
	  INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_REKOR_PORT="$${INNSEGL_REKOR_PORT:-$$(scripts/rekor-port.sh)}" \
	  TO='$(TO)' \
	  scripts/ca-rotate.sh rotate

## innsegl-ca-rollback: put an archived Fulcio CA back, keeping the current one
##   in the archive. CONFIRM=rollback STAMP=<archive name>
innsegl-ca-rollback:
	@INNSEGL_STACK_PREFIX='$(STACK_PREFIX)' scripts/ca-rotate.sh rollback '$(STAMP)'

## install-hooks: refuse a commit that would track a local-only spec
# The gate in CI is the enforcement; this is the fast answer. Hooks do not
# travel with a clone, so this has to be run per checkout — and a subagent on a
# checkout that never ran it is exactly why the gate exists as well.
#
# IT DOES NOT COPY INTO .git/hooks, and that is the whole lesson. This
# repository sets core.hooksPath to scripts/hooks, so .git/hooks is never
# consulted — a hook installed there is silently dead and nothing reports it.
# Measured on 2026-09-17 by installing one, watching a commit that should have
# been refused succeed, and finding the threat model committed onto main.
#
# `git rev-parse --git-path hooks/pre-commit` answers where git will ACTUALLY
# look, honouring core.hooksPath, so the check at the end is the real question
# rather than a restatement of what was just done.
install-hooks:
	@dest="$$(git config core.hooksPath 2>/dev/null)"; \
	 if [ -n "$$dest" ]; then \
	   echo "core.hooksPath is $$dest; the hook is tracked there already"; \
	 else \
	   git config core.hooksPath scripts/hooks; \
	   echo "core.hooksPath set to scripts/hooks, where the tracked hooks live"; \
	 fi
	@chmod +x scripts/hooks/pre-commit 2>/dev/null || true
	@# THE ONLY QUESTION WORTH ASKING is where git will actually look, which
	@# --git-path answers by honouring core.hooksPath. Reporting "installed"
	@# because a file was copied is what put a hook in .git/hooks and let the
	@# threat model through.
	@live="$$(git rev-parse --git-path hooks/pre-commit)"; \
	 if [ -x "$$live" ]; then \
	   echo "active: $$live"; \
	   echo "a commit tracking anything under docs/ except docs/adr/ is refused"; \
	 else \
	   echo "NOT ACTIVE: git looks at $$live and there is no executable hook there." >&2; \
	   echo "  core.hooksPath is an absolute path, so a linked worktree uses the" >&2; \
	   echo "  main checkout's directory — this hook becomes live once it is merged." >&2; \
	   echo "  The CI gate is the enforcement in any case; this is only the fast answer." >&2; \
	   exit 1; \
	 fi

## test-ids: every test id in the code has a row in doc 07
# LOCAL ONLY, and not a CI gate, because doc 07 is local only: `docs/*` is
# gitignored and never pushed, so a runner has no catalog to check against.
# #167 and #169 both record the reason it is wanted — "nothing in this
# repository enforces test-ID uniqueness, and three collisions have already been
# caught by hand this week."
test-ids:
	@scripts/test-ids.sh

## innsegl-verify: ask the two servers what this deployment's credentials can do
#
# doc 05 §1 requires a database role that appends and cannot delete. This does
# not read the GRANTs, it attempts the writes and classifies the refusals by
# SQLSTATE — see deploy/compose/innsegl/verify-role.sh for why a check that
# asked "did it fail?" would pass the database owner. It writes nothing: every
# probe runs in a transaction that is rolled back.
#
# The second half asks the object store the same kind of question about the
# sealer's credential (#228): it must be able to read the bucket's object-lock
# rule and must not be able to set it. Both run at provisioning time already;
# this is how an operator re-asks a stack that has been up for a year, because
# an identity file written once lives in somebody's deployment and one line
# changed in it later — a bucket-wide write grant in place of the prefix-scoped
# one — leaves no trace in this repository.
innsegl-verify: innsegl-trust-volumes
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_COMPOSE) run --rm --entrypoint sh innsegl-db-init \
	  /innsegl/init/verify-role.sh
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_COMPOSE) run --rm --entrypoint sh innsegl-object-init \
	  /innsegl/init/verify-object-scope.sh

## innsegl-canary: SEG-005 — prove the object store refuses to delete a segment
innsegl-canary: innsegl-trust-volumes
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_COMPOSE) --profile canary run --rm innsegl-canary

## innsegl-retire: end a run an operator knows is over (RUN=<run_id>)
#
# ADR-0077: `innsegl retire` runs inside the core's container, under the
# core's own SPIRE admin identity and ledger credential. `compose exec` finds
# the container by service, so this works on a development stack too.
innsegl-retire:
	@test -n "$(RUN)" || { echo 'usage: make innsegl-retire RUN=<run_id>'; exit 2; }
	@INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_COMPOSE) exec -T innsegl-core innsegl retire '$(RUN)'

## innsegl-ledger-lease: say which core holds the writer lease, and whether the ledger is frozen
#
# RM-326: run inside the core's container, with its own ledger credential. A
# core waiting for the lease or for a thaw is still running, so this reaches it.
innsegl-ledger-lease:
	@$(INNSEGL_COMPOSE) exec -T innsegl-core innsegl ledger lease

## innsegl-freeze: freeze the ledger before copying it (REASON=<why>); no core serves it until thawed
innsegl-freeze:
	@test -n "$(REASON)" || { echo 'usage: make innsegl-freeze REASON=<why>'; exit 2; }
	@$(INNSEGL_COMPOSE) exec -T innsegl-core innsegl ledger freeze -reason '$(REASON)'

## innsegl-thaw: end a freeze; the waiting core takes the writer lease and serves
innsegl-thaw:
	@$(INNSEGL_COMPOSE) exec -T innsegl-core innsegl ledger thaw

## innsegl-init: run `innsegl init` as a one-shot workload on the admin network
#
# RM-097 (#156), option 2. REPO=<host path> is required — it is bind-mounted
# read-write at /target, because the repository `init` sets up is the
# operator's, not this deployment's. ARGS carries the rest of `innsegl init`'s
# own flags verbatim (-trust-root, -gitsign-path, the identity questions —
# all yours to answer; nothing here defaults -trust-root for you). See the
# innsegl-init service comment in innsegl.yml and
# runbooks/spire-admin-access.md for what this costs.
#
#   make innsegl-init REPO=/path/to/repo ARGS='-trust-root self-hosted \
#     -gitsign-path /usr/local/bin/gitsign -non-interactive -identity-mode pseudonymous'
innsegl-init: innsegl-trust-volumes
	@test -n "$(REPO)" || { \
	  echo "usage: make innsegl-init REPO=/path/to/repo ARGS='[innsegl init flags]'"; \
	  exit 2; }
	INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_COMPOSE) --profile init run --rm \
	  --volume '$(REPO)':/target \
	  innsegl-init init -repo /target $(ARGS)

## innsegl-verify-commit: verify a commit with NO route to the ledger
#
# COMMIT=<sha> identifies the commit to verify.
#
# This is VER-001's independence property, run the way doc 05 §1's smoke
# describes it: a container joined ONLY to the Sigstore stack's published
# network, holding a read-only copy of the working tree and no database
# credential of any kind. It is on none of the three ledger networks, so the
# ledger is not merely unused — it is unreachable.
innsegl-verify-commit:
	@test -n "$(COMMIT)" || { \
	  echo 'usage: make innsegl-verify-commit COMMIT=<sha> [DEMO_REPO=host/org/name]'; \
	  exit 2; }
	docker run --rm \
	  --network $(STACK_PREFIX)-sigstore-published \
	  --user 1000:1000 \
	  --volume $(STACK_PREFIX)-core_innsegl-workspace:/work:ro \
	  --env INNSEGL_FULCIO_URL=http://fulcio:5555 \
	  --env INNSEGL_REKOR_URL=http://rekor:3000 \
	  --env INNSEGL_OIDC_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  $(INNSEGL_IMAGE) verify $(COMMIT) -repo /work/$(DEMO_REPO)

## innsegl-down: stop the innsegl stack, keeping the ledger and the segments
# No -v, and that is the whole point. The ledger's event bodies — agent_type,
# task_ref, run_id, every tool_call — live in Postgres and NOWHERE ELSE.
# runbooks/index-rebuild.md §0 is explicit: a sealed segment adjudicates a
# backup, it does not supply one, and "there is no rebuild-from-segments-alone".
# So `down -v` here does not stop a deployment, it destroys the only copy of
# what the agents actually did. What survives is attribution — every commit
# still verifies from git, Fulcio and Rekor — and not the history behind it.
#
# Use innsegl-purge when destroying the data is what you mean.
innsegl-down:
	-INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_SPIRE_PARENT_ID=unset \
	  $(INNSEGL_COMPOSE) --profile canary --profile separate down

## innsegl-purge: tear the innsegl stack down AND delete its data volumes
# Everything innsegl-down's comment says will happen, on purpose.
innsegl-purge:
	-INNSEGL_SPIRE_JWT_ISSUER='$(INNSEGL_SPIRE_JWT_ISSUER)' \
	  INNSEGL_SPIRE_PARENT_ID=unset \
	  $(INNSEGL_TRUST_ENV) $(GUARD) docker compose $(INNSEGL_FILES) \
	  --profile canary --profile separate down -v

# ---------------------------------------------------------------------------
# The ledger backup (issue #160, RM-099).
#
# runbooks/index-rebuild.md §0: losing Postgres loses the event bodies -- the
# agent_type, task_ref, run_id and every tool_call a sealed segment cannot
# give back -- and nothing else in this repository holds a second copy. This
# is why innsegl-down (above) takes the stack down WITHOUT -v: a backup is the
# only other thing standing between an operator and permanent loss, and
# nothing shipped here took one before now.
#
# scripts/backup-ledger.sh does not call itself done on "pg_dump exited 0".
# It restores the dump into a private Postgres it starts itself (RM-356) and
# checks the restored chain against the sealed segments with
# runbooks/verify-rebuilt-index.sh before writing anything to
# $(INNSEGL_BACKUP_DIR) (default ./backups) -- the adjudication
# runbooks/index-rebuild.md §0 describes for a restore, run here at backup
# time instead. See that script's header for the exit-status contract and
# scripts/backup-ledger-selftest.sh for BAK-001..004, which prove it red on a
# chain that disagrees with a sealed segment and green on one that matches.
# ---------------------------------------------------------------------------
INNSEGL_BACKUP_DIR ?= backups

## innsegl-backup: pg_dump the ledger and verify it against the sealed segments
# THROUGH THE SERVICE'S OWN IMAGE, so this is the same command on both
# platforms and needs nothing installed on the machine. The script became a
# network client and wants a Postgres client wherever it runs; the service
# carries one, and the alternative — "install postgresql-client first" — is the
# host dependency this issue exists to remove.
#
# The host folder the copy lands in (RM-190, #310) is made here first, as the
# user running make: a bind-mount source that does not exist is created by the
# runtime, and on Linux that means owned by root and unwritable by the backup.
#
# THE SERVICE'S OWN ENTRYPOINT AND COMMAND (#623). The service's `command` is
# where the object store's endpoint, bucket, prefix, identity and secret-key
# file are. This target used to override the entrypoint with backup-ledger.sh
# and pass `--out /backups`, and compose dropped that command both ways, so
# every manual backup read the store with no credential and was UNVERIFIED.
# Now nothing replaces either: INNSEGL_BACKUP_ONCE=1 makes backup-loop.sh run
# one backup with the service's arguments and exit with its status.
# --no-deps: the ledger is already up, and a dependency brought up again under
# this target's environment would be recreated. test/deploy BAK-040.
innsegl-backup: innsegl-trust-volumes
	@scripts/host-dirs.sh "$${INNSEGL_BACKUP_HOST_DIR:-$$HOME/innsegl-backups}"
	$(INNSEGL_COMPOSE) run --rm --no-deps -e INNSEGL_BACKUP_ONCE=1 innsegl-backup

# THE SCHEDULE IS NOT HERE ANY MORE (RM-146, #237). It was a host scheduler —
# launchd on one platform, systemd on the other, two unit layouts, and a
# scheduler that has to exist at all; three CI failures in one day came from
# that split, every one of them in the harness rather than in the thing being
# tested. It also reached the ledger through the container runtime, so the
# thing taking backups held a socket that is root on the machine.
#
# `innsegl-backup` in deploy/compose/innsegl.yml is the schedule now: it starts
# and stops with the stack, holds no socket, and reports through its own
# healthcheck when a backup has not happened inside its window. The target
# above stays for the one-off run an operator wants to take by hand.
#
# It needs a Postgres client, because it stopped reaching into containers and
# became a network client. The service carries one; on a machine that does not,
# run it the way the service does:
#
#   docker compose -f deploy/compose/innsegl.yml run --rm --no-deps \
#     -e INNSEGL_BACKUP_ONCE=1 innsegl-backup

# ---------------------------------------------------------------------------
# The merge gate for agent-signed commits (#173, RM-108).
#
# Until this existed, `innsegl verify` was a command nobody ran: agents signed
# commits, Rekor logged them, and no merge path checked one. The decision on
# #173 is that main does not have to carry signatures -- squash-merge detaches
# them, and that is accepted -- because verification happens HERE, before the
# merge, while the deployment that issued the identity is still reachable.
#
# It runs locally and not in CI on purpose: commits signed by a local
# deployment are logged in that deployment's Rekor, which a GitHub runner
# cannot reach. A gate that returned "inconclusive" on every commit forever
# would be an absent gate that looks present.
#
# Exit statuses are cmd/innsegl/verify.go's: 3 an attribution claim does not
# hold, 4 Fulcio or Rekor unreachable so nothing was proved either way. 4 fails
# the gate too -- doc 06 P2 and AB-08 forbid reading "could not check" as
# "checked" -- and the remedy is `make start` and run it again.
# ---------------------------------------------------------------------------

# The compose default, so the two targets below resolve to a real URL when
# nothing is exported. Without it $(INNSEGL_REKOR_PORT) is empty, the URL is
# `http://127.0.0.1:` and the gate returns 4 for a reason that has nothing to
# do with the commits -- honest, since 4 is inconclusive rather than green, but
# a poor thing to hand someone running this for the first time. Override it the
# same way the runbook does when 3000 is taken.
# 23000 and not rekor's own 3000. Host port 3000 is among the most contested on
# a developer's machine -- a Node dev server, Grafana and OWASP Juice Shop all
# take it by default -- and a collision does not degrade gracefully: compose
# fails to bind, the recreate leaves rekor in `Created`, and signing stops until
# someone reads the error. MEASURED 2026-09-10: an unrelated container holding
# 3000 broke `innsegl-up-here` exactly that way. The MCP moved off 8080 for the
# same reason and landed on 280xx; this is the same move. The port INSIDE the
# container is still 3000 -- only the host binding moved.
INNSEGL_REKOR_PORT ?= $(shell $(STACK_SHELL_ENV) scripts/rekor-port.sh)

## verify-branch: verify every agent-signed commit on this branch before merging
verify-branch:
	INNSEGL_FULCIO_URL='$(or $(INNSEGL_FULCIO_URL),http://127.0.0.1:5555)' \
	  INNSEGL_REKOR_URL='$(or $(INNSEGL_REKOR_URL),http://127.0.0.1:$(INNSEGL_REKOR_PORT))' \
	  scripts/verify-branch.sh $(BASE)

## verify-branch-selftest: the gate, watched failing -- green, forged, unreachable
verify-branch-selftest:
	INNSEGL_FULCIO_URL='$(or $(INNSEGL_FULCIO_URL),http://127.0.0.1:5555)' \
	  INNSEGL_REKOR_URL='$(or $(INNSEGL_REKOR_URL),http://127.0.0.1:$(INNSEGL_REKOR_PORT))' \
	  scripts/verify-branch-selftest.sh

## clean: remove build and coverage artefacts
clean:
	rm -f $(BINARY) $(COVERPROFILE)
