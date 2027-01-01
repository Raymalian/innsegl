# Client service and connect

## Purpose

A client machine enrols with a core once (`innsegl connect`). After that a
user service, `innsegl client serve`, holds the machine's certificate and
forwards the harness's, the hooks' and git's requests to the core over it
(ADR-0063). `innsegl status` says what is up and down.

## Commands

```
innsegl connect <core-url> --token <ie_…> (--ca <file> | --ca-fingerprint sha256:<hex>)
                [--hardened] [--name <n>] [--listen 127.0.0.1:28195] [--managed-settings <path>] [--no-service] [DIR…]
innsegl connect --update [--hardened] [--managed-settings <path>]
innsegl connect --pause | --resume | --disconnect [--managed-settings <path>]
innsegl client serve [--listen 127.0.0.1:28195]
innsegl status [-v]
```

On Linux and macOS, connect detects an installed Codex CLI and configures its
system managed defaults, so normal `codex` and `codex resume` use the enrolled
client. Existing machines gain this through `innsegl connect --update`; no new
enrollment token is required. See [Codex capture](codex.md).

`make install-release` links `~/.local/bin/innsegl` to the installed copy.
`make build` preserves that link across checkout builds. Run `./innsegl`
in the checkout to try a local build.

### The installed copy

Hooks run on every agent prompt and tool call, and the client service runs
with nobody watching. So they never run a build in a checkout, which any agent
working there can rebuild. They run `/usr/local/libexec/innsegl/innsegl`, owned
by root in a folder owned by root, on macOS and Linux (#599).

```sh
innsegl update client
```

`make update-client` builds, installs and restarts the enrolled client.
`innsegl update client` first moves the checkout forward: on a workstation
with `~/.innsegl/client/approvers`, to the newest approved commit of
`origin/main` and no further (see [deploy-approval.md](deploy-approval.md));
otherwise to its head. Then it runs `make update-client`. Run
`make update-client` on its own to use the current checkout as it is. Enrollment and managed settings stay in place.

`make install-release` displays the source, destination and SHA-256 before
asking for sudo. It verifies a private copy and renames the staged release
into place. A checksum mismatch stops the install. Without a terminal the
installer exits 3. `SHOW_COMMAND=1` also prints the privileged command.
In a terminal that option still runs the installer.

`innsegl connect` (enrolment and `--update`) names only a binary the user
cannot change: this binary, when it is owned by root and so is every folder
above it, or else the installed copy, when it holds this binary's bytes.
Otherwise it refuses before writing anything, says which file or folder the
user can change, and names `make install-release`. That holds whenever it
writes the system managed settings, which every session loads, or a client
service. Settings of your own (`--managed-settings <path>`) with
`--no-service` run nothing on their own and name this binary when no
installed copy of it is there. This exception applies only when no Codex system
settings are being configured: those hooks always require the installed copy.
`--disconnect` is never refused for it.
`innsegl link` writes the same binary into a repository's git hooks, under
the same rule. A repository linked earlier, whose hooks name another binary,
is rewritten onto the installed copy the next time the session hook runs in
it; with no installed copy of this build there, its hooks stay as they are. `--update` also moves a client service that starts another
binary (an earlier connect's checkout build) onto the installed copy and
restarts it. `make build` says when the installed copy is another build; until
it is installed again, the hooks and the service run the old one.
`make client-restart` restarts a service that runs the installed copy of this
build, and leaves alone one that runs the installed copy of another.

Until #237 an older innsegl scheduled the ledger backup on the host
(LaunchAgent `dev.innsegl.backup-ledger`, or the systemd user timer of that
name), running `scripts/backup-ledger.sh` from the checkout. The backup now
runs in the deployment. `innsegl connect` names that job when it is still
installed, with the one command that removes it, and removes nothing itself.

`innsegl connect` flags:

| Flag | Meaning |
|---|---|
| `-token` | the single-use enrolment token (`ie_…`), from `innsegl accounts enrol-token` |
| `-ca` | a file holding the core's CA certificate |
| `-ca-fingerprint` | the core CA's `sha256:<hex>`; the CA is fetched once and checked against it |
| `-name` | this installation's display name (default: the host name) |
| `-listen` | loopback address of the client service (default `127.0.0.1:28195`) |
| `-managed-settings` | write Claude Code's managed settings here instead of its system path; Codex still uses its own system managed file |
| `-codex-api` | select the existing API-key authentication route for ordinary Codex launches; `=false` selects ChatGPT login |
| `-codex-sign-commits` | opt into direct-shell signing for ordinary Codex launches; `=false` restores capture only; updates preserve the prior choice |
| `-hardened` | also lock the harness down: managed hooks only, bypass mode off, the sandbox |
| `-egress-control` | with `--hardened`, limit the sandbox's network to the hosts in this file |
| `-no-service` | do not install or remove the user service |
| `-update` | rewrite this machine's managed settings to the chosen mode; no token |
| `-service` | with `--update`, also rewrite and reload the client service (rewritten without it when it starts another binary than the hooks run) |
| `-pause` / `-resume` | set the managed settings aside, or put them back |
| `-disconnect` | remove what connect wrote: settings keys, the service, `~/.innsegl/client`; asks you to confirm on the terminal (below) |

`innsegl client serve` takes only `-listen` (default: the address connect
wrote). `innsegl status` takes `-v`: print each finding (unrouted sessions,
branches the mirror is behind on) whole, with what to do. Without it a
finding is one short line, and the last line names `-v`.

`innsegl status`, `innsegl doctor` and the client service's certificate
refusal (the 403 a harness prints) show times in this machine's time zone,
with the offset: `2026-12-29T10:57:12+01:00`. Nothing is configured. What
innsegl records, and what it sends to the core, stays in UTC. The two commands
read the zone each time; the service reads it once, so restart it after the
machine's zone changes.

A core whose server certificate is publicly trusted (ACME, ADR-0081) is
recorded in `core.json` as `"server_certificate": "public"`; the client then
trusts the system's roots for it as well as the core's own CA. `innsegl
connect` records it when it enrols, and `innsegl connect --update` checks it
again (restart the client service after a change). A core on its own CA is
trusted through that CA alone. `innsegl status` shows the core's `server
certificate` line.

`innsegl status` also prints a `mirror WARN` line for each repository with a
branch the core's mirror refused as a rewrite
([commit-path.md](commit-path.md)): the count and the branch names. With `-v`
it is one line per branch, with the reason and what to do. A warning, not an
outage, so the exit status is unchanged.

`innsegl status` names two commits apart. The `core` line says `program`
and the build the core's program was made from: that commit moves only when
the program's own sources change. The `deployment` line says `at commit`
and the commit the deployment was last updated to, which moves with every
update; a core that has no such record says `not reported by this core`. So
an update that changed only the dashboard or a script moves `deployment` and
leaves `core` as it was.

`innsegl status` prints one line per part of the core: its readiness checks
(`spire`, `ledger`, `sigstore`) and its scheduled controls. The scheduled
WORM canary is `worm canary`: `up` with when it last passed, or `DOWN` with
the check that failed, `stale` (no run in twice the interval), or `no run
recorded` ([ledger-and-segments.md](ledger-and-segments.md)). The signing
probe is `signing`: when it fails, one line, `signing: FAILING since <time>
— <reason>`, counted as down ([signing-probe.md](signing-probe.md)). The
`sigstore` line means only that Fulcio and Rekor answer.

The client service reads the signing probe from the core every minute and
shows a desktop notification on the first failure of an outage, and a log
line; nothing more until signing has worked again. On macOS the notification
comes from Notification Centre; on Linux from `notify-send`, with the text as
arguments. Without `notify-send` nothing is shown, and the log says so once.
Elsewhere only the log line is written. `GET /_client/status` carries
the last reading as `signing` (`up`, `detail`, and while it fails `since` and
`reason`); it is absent before the first reading and while the core does not
answer. The commit hook reads it to say in a refusal since when signing is
down ([commit-path.md](commit-path.md)). It also carries `version`, the
build the service runs: `innsegl doctor` restarts a service whose build is
not its own ([doctor.md](doctor.md)).

## Settings

Codex setup checks configuration syntax before enrollment, completes the shared
client service setup, and negotiates required gateway capabilities before writing
or staging active Codex settings. With `--no-service`, a manually running enrolled
client must answer this check too. A missing client, an unsupported core, or a
Codex configuration failure is reported as incomplete setup; the valid enrollment
and shared service are retained. Resolve the reported error and use `connect
--update`, rather than spending another enrollment token. A settings write that
needs an administrator prints the normal hash-checked install command; run it
and repeat `connect --update`.

The shared service remains available to Claude when Codex setup fails. Removing
Codex from PATH retains existing Codex configuration until it can be updated or
explicitly removed by disconnect. User configuration and authentication files
are not edited. Existing Codex runtimes must restart to load managed defaults;
after exiting active sessions, `codex app-server daemon restart` refreshes an
already running shared Codex server.

The managed settings connect writes point the harness at the client service
(`internal/client/settings.go`):

| Key | Value |
|---|---|
| `INNSEGL_CORE_URL` | the client service's local URL |
| `HTTPS_PROXY`, `HTTP_PROXY` (both spellings) | the same URL; the client is the harness's HTTPS proxy (ADR-0069) |
| `NO_PROXY` | `127.0.0.1,localhost,::1` |
| `NODE_EXTRA_CA_CERTS` | the client's proxy CA |
| `OTEL_*`, `CLAUDE_CODE_ENABLE_TELEMETRY` | telemetry sent to the client service |
| provider switches | pinned to `0` so traffic goes through the recorded API |
| `hooks` | `innsegl hook pre-tool-use` (Bash), `innsegl hook post-tool-use` (every tool), `innsegl hook session` (session events); see [commit-path.md](commit-path.md). A machine connected before a hook was added gains it with `innsegl connect --update` |

Default managed-settings path: `/Library/Application Support/ClaudeCode/managed-settings.json`
on macOS, `/etc/claude-code/managed-settings.json` elsewhere
(`cmd/innsegl/connect.go:130`).

An innsegl hook entry is any command hook whose program is named `innsegl`,
at any path and whether or not the file is still there, followed by `hook
pre-tool-use`, `hook post-tool-use` or `hook session`. `connect` keeps one
entry per event, the one it writes for this binary, and removes every other
innsegl entry, saying each one it removes (an older binary's path, a
duplicate, an event it no longer uses). `--disconnect` removes every innsegl
entry. Hooks that are not innsegl's stay in place.

When this user cannot write the managed settings, connect stages the new file
in the temporary directory and prints one command to run as an administrator:

```sh
sudo sh -c 'set -e; t=$(mktemp); …; cat <staged> > "$t"; echo "<sha256>  $t" | shasum -a 256 -c -; mkdir -p <dir>; install -m 0644 "$t" <managed-settings>'
```

It copies the staged file to a temporary file owned by root, checks that copy
against the SHA-256 the file had when staged, and installs only that copy. A
staged file changed after staging fails the check and nothing is installed.
On Linux the check is `sha256sum -c -`.

## Files, volumes, containers

Under `~/.innsegl/client/` (`internal/client/files.go:50`):

| File | Holds |
|---|---|
| `key.se` | macOS: the Secure Enclave's handle to the machine key (below), 0600 |
| `key.pem` | the machine key as a file, 0600: Linux, a macOS build without cgo, or a Mac not yet renewed since the key moved to the Enclave |
| `cert.pem`, `bundle.pem` | the machine's certificate and trust bundle |
| `gateway-ca.pem` | the core's gateway CA |
| `core.json` | core URL, installation id, listen address, provider URL |
| `revoked` | present when the core revoked this installation |
| `outbox/` | the signed client journal, for what the core could not record (ADR-0068) |
| `recovery-key` | the device proof for certificate recovery, 0600; sealed on macOS (below) |
| `seal.se` | macOS: the Secure Enclave's handle to the key that seals `recovery-key` and `proxy-ca-key.pem`, 0600 |
| `proxy-ca.pem`, `proxy-ca-key.pem` | the local proxy CA; its key sealed on macOS (below) |
| `session-processes.json` | the harness process of each watched session |
| `client.sock` | the CLI socket (0600; the folder is 0700): the CLI's calls to the core, and the service's status (below) |
| `unrouted-sessions.json` | sessions whose model traffic bypassed innsegl (below) |
| `age-plugins.json` | each pinned age plugin: name, absolute path, SHA-256 (below) |

Also `~/.innsegl/trust-backups/` and `~/.innsegl/trust-backup/identity.txt`
(see [trust-key-backup.md](trust-key-backup.md)).

The user service: LaunchAgent `dev.innsegl.client` on macOS, systemd user
unit `innsegl-client.service` on Linux (`internal/client/service.go`). Its
log: `~/Library/Logs/innsegl-client.log` on macOS; `journalctl --user -u
innsegl-client.service` on Linux.

The service unlocks the CA key store itself (ADR-0076), with the age plugin
the identity file names (`age-plugin-<name>`).

**The plugin is pinned.** `innsegl connect` (enrolment and `--update`)
resolves each plugin once, on its own PATH, to an absolute path with symlinks
resolved, and records that path and the file's SHA-256 in
`~/.innsegl/client/age-plugins.json`. Every use runs the plugin only while all
of these hold, and checks them again just before the plugin starts: the CLI's
`ca-custody unlock`, `trust-backup drill`, `doctor`, and the service's own
unlock.

- PATH still finds the pinned file, not another copy.
- Neither the file nor its directory is writable by group or others.
- Both are owned by root or this user.
- The hash is unchanged.

Otherwise the plugin is refused with the reason and the repair: check that
it is the plugin you installed, then run `innsegl connect --update`. Connect
also refuses to pin a plugin that fails these checks, and names it. A plain
X25519 identity needs no pin.

age finds a plugin by name on PATH only. So the service's PATH stays: a
service manager gives a short default (launchd: `/usr/bin:/bin:/usr/sbin:/sbin`),
and connect adds the pinned file's own directory after it, not the shared bin
directory that links to it (`EnvironmentVariables` in the plist,
`Environment="PATH=…"` in the unit). It writes no PATH when the default already
finds every plugin. When `--update` finds a plugin in a new directory (an
upgrade), it rewrites and restarts the installed service itself.

### Host dependencies

`innsegl connect` (enrolment and `--update`) checks the host first and names
everything missing in one run, each with one install command for this OS. It
installs nothing. A missing required tool stops it before anything is
written. `innsegl doctor`'s first line is the same check: `host: ok`, or one
`host: MISSING` line per tool. The core host's tools are checked by
`install.sh` ([stack-and-make.md](stack-and-make.md)).

| Tool | Needed for | macOS | Debian/Ubuntu | Fedora |
|---|---|---|---|---|
| git 2.31 or later | hooks, linking, signing (required) | `xcode-select --install` | `sudo apt-get install -y git` | `sudo dnf install -y git` |
| `age-plugin-<name>` named in the identity file | the CA unlock and backup restore | `brew install age-plugin-se` | `cargo install age-plugin-yubikey` | `cargo install age-plugin-yubikey` |
| `notify-send` | the signing-down notification (optional) | — | `sudo apt-get install -y libnotify-bin` | `sudo dnf install -y libnotify` |

A Secure Enclave identity (`age-plugin-se`) works on macOS only. A missing
or refused plugin does not stop connect: it is named, and the CA unlock fails
until it is installed and pinned.

Local routes: on the loopback TCP address, `GET /_client/status` and the
harness's traffic; on the CLI socket, `GET /_client/status` and
`/_client/core/<core path>` (below). Core routes it calls: `/_core/enrol`, `/_core/renew`,
`/_core/status`, `/_core/disconnect`, `/_core/journal`, `/_core/git/`,
`/_core/trust-backup`, `/_core/ca-custody`, `/_core/operator-author`,
`/_core/unrouted-session`.

The certificate is renewed at half-life.

### The machine key

The machine key signs every TLS handshake to the core and seals every
journal entry. `GET /_client/status` says where it is: `"machine_key":
"secure-enclave"` or `"file"`.

**On macOS it is in the Secure Enclave.** `innsegl connect` generates a
P-256 key there that cannot be exported. On disk is only `key.se`, the
Enclave's wrapped handle to the key. Only this Mac's Enclave can use it, so
copying the file copies nothing usable. `--disconnect` deletes the folder,
and with it the only handle: the key is gone.

- **No Touch ID per use.** The client service runs unattended and signs a
  handshake for every connection to the core; a prompt each time would stop
  recording. The key is usable after the first unlock since boot and never
  on another device.
- **No keychain item, no entitlement.** The key is not stored in a keychain,
  so the binary needs no keychain entitlement or provisioning profile. The
  Developer ID signature that `make build` adds (`scripts/codesign-cli.sh`)
  is enough, and so is an unsigned build.
- **It needs cgo.** `make build` on a Mac uses cgo. A macOS build without cgo
  (`CGO_ENABLED=0`, as the release workflow cross-compiles) has no Enclave
  support: it enrols with a file key, and refuses to start on a machine whose
  key is already in the Enclave, saying to build with `make build`.
- A Mac with no Secure Enclave (an Intel Mac without a T2 chip) keeps a file
  key.

**On Linux it is a file**, `key.pem`, 0600 in a 0700 folder. The service
refuses a key file that group or other can read. A TPM is not used.

**A Mac enrolled before this moves by itself.** At the next renewal (half the
certificate's life, about 6 hours) the service makes a new key in the
Enclave, asks the core for a certificate for it, writes `key.se` and the new
certificate, then overwrites and deletes `key.pem`. Its log says
`the machine key is now in the Secure Enclave`.
Nothing changes for the operator, and the core needs no change: it renews
whatever key the request is from, for the same installation.

- If the renewal fails, the file key stays in use and the next try moves it.
- A certificate got back by device recovery is for the key in use: a
  recovery moves nothing, and the next ordinary renewal does.
- An enrolment written over an earlier one leaves one machine key: the other
  kind's file is removed in the same step.
- While the outbox holds journal entries sealed by the file key, the move
  waits: the core checks each entry against the certificate the delivery
  presents. The log says so; the key moves at a renewal after they are
  delivered.
- A move cut short is finished at the next start: the service uses whichever
  key the certificate names and removes the other.
- On an SSD, overwriting `key.pem` does not guarantee its old blocks are gone.

### Sealed secrets

Two more files in the folder are worth as much as the key: `recovery-key`,
which alone gets a certificate for the installation from the core, and
`proxy-ca-key.pem`. On macOS the client service keeps both sealed by a
second Secure Enclave key (ADR-0100). `seal.se` is the Enclave's handle to
it. A sealed file opens only on the Mac that sealed it. `GET /_client/status`
says `"secrets_sealed": true` when both are.

- **An enrolled Mac moves by itself.** The service seals both files when it
  starts. A new enrolment writes `recovery-key` sealed.
- **The secrets do not change.** The device proof is the one the core holds;
  the proxy CA is the one running sessions trust. Nothing restarts.
- **If the Enclave refuses**, the plain file stays in use and the log says
  `stays a plain file`. The service starts either way.
- **On another Mac, or after a restore onto other hardware:** recovery is
  refused with `account-owner recovery required`, and the service makes a
  new proxy CA and logs to restart running Claude Code sessions. Enrol the
  machine again.
- **What it does not stop:** a program running as you on the same Mac can ask
  the Enclave to open a sealed file. There is no Touch ID per use, because
  the service runs unattended.
- **A backup made before sealing** still holds the plain files. A fresh
  enrolment replaces the device proof.
- On Linux both stay private files, 0600.

### A client and a core on different code

The client and the core are updated by separate commands, so one can be
ahead of the other. They are compared by the last commit that changed the
runtime's sources: `make build-binary` stamps the client with it and the
core's image carries it, so a merge commit or a change to documentation
alone is not a difference.

| Where | What is said |
|---|---|
| `innsegl status` | one line, `versions  WARN  this client is built from <commit> and the core from <commit>: run …`. The exit status does not change |
| a session | the same line, once: shown to the person by the harness, and given to the agent as context so it can say it. Again only when either commit has changed. Never a stop |
| `GET /_client/status` | `"source"` and `"core_source"` |

The client service reads the core's commit with the status it already
reads each minute, and the session hook asks the service on its loopback
address (`POST /_client/skew?session=<id>`). What the hook prints is fixed
text and two names checked to be commits. Nothing is said when either side
cannot be known: a build with no stamp, a build from changed files, a core
that has not answered.

That the two still work together is tested on every change:
`scripts/version-skew.sh <previous-commit>` (`make version-skew OLD=…`,
OPS-236, PROPOSED) starts the previous commit's core with this commit's
client, then the reverse. Each side enrols a machine, starts the client
service, reads the core's status through it, renews the certificate and
unlocks the key store. Then one session runs through the client: its model
request is recorded by the core, its commit is signed, the core's own image
verifies the commit, and the run is read back from the ledger. The model is
a stand-in the run gives the development core for its own length; nothing
is sent to a real one.

### Sessions that bypass innsegl

The service never locks the machine down, so a session can reach the
provider without passing through it (its own base URL, a proxy setting left
out). Once a minute it reads the harness's transcripts
(`$CLAUDE_CONFIG_DIR/projects`, else `~/.claude/projects`) changed since it
started. A session with model replies there since the service started, in a
repository innsegl records (one with an origin), whose model traffic never
reached the service, is a finding (RM-319). It is kept in
`unrouted-sessions.json`, shown in `GET /_client/status` as
`unrouted_sessions`, and reported to the core at `/_core/unrouted-session`,
again whenever its activity moves on; a report the core does not take is
sent again later. `innsegl status` prints one `unrouted WARN` line for each,
naming the session, its repository and its last activity; `-v` adds the
remedy. It does not change
the exit status, and nothing is refused: the remedy is to start the session
again after `innsegl connect`. A session outside any repository is not a
finding. The dashboard overview lists the findings
([dashboard-api.md](dashboard-api.md)).

### The CLI reaches the core through the service

`innsegl status`, `ca-custody`, `trust-backup fetch`, `author` and
`connect --disconnect` never dial the core. They send their calls to the
client service on its CLI socket, `~/.innsegl/client/client.sock`, under
`/_client/core`, and the service sends them on over its own certificate
(`internal/client/corepass.go`, `socket.go`). On macOS a binary started from
a terminal without the Local Network permission cannot reach a core on the
LAN ("no route to host"); the launchd service can.

Only the service's own user may use the socket (#600). The folder is 0700
and the socket 0600, and the service asks the kernel for each caller's uid
(`LOCAL_PEERCRED` on macOS, `SO_PEERCRED` on Linux). A connection from any
other uid is closed before a byte is read, and the service's log says so
(CLI-043). The loopback TCP address no longer passes these calls: a
`/_client/core` request there gets 410 naming the socket, and the core is
not asked (CLI-044). The harness's traffic, the hooks and git stay on the
TCP address, and so does `GET /_client/status`, which the hooks read.
`innsegl doctor` and `innsegl status` read the service's status on the
socket. A socket the service cannot open is said in its log; the TCP
address serves on.

The service passes exactly these, and refuses anything else itself, without
asking the core (CLI-018):

| Method | Core path | Used by |
|---|---|---|
| GET | `/_core/status` | `status` |
| GET | `/_core/ca-custody`, `/_core/ca-custody/material` | `ca-custody status`, `ca-custody unlock` |
| POST | `/_core/ca-custody/unlock` | `ca-custody unlock` |
| GET | `/_core/trust-backup`, `/_core/trust-backup/latest` | `trust-backup fetch` |
| GET, POST | `/_core/operator-author` | `author` |
| POST | `/_core/disconnect` | `connect --disconnect` |

A call names its installation (`X-Innsegl-Installation`, from `core.json`);
the service refuses one for another installation (409), and a revoked
installation's service refuses every call (403). Every answer it gives
carries `X-Innsegl-Client-Pass`.

What the CLI says when the way is not there:

| Situation | The CLI says |
|---|---|
| the service does not answer | the client service is not answering at `<socket>`; start it: `launchctl kickstart -k gui/$(id -u)/dev.innsegl.client` (macOS) or `systemctl --user restart innsegl-client.service` |
| the service predates this route (the binary was rebuilt, the service not restarted) | the client service is older than this command; restart it so it runs this build (the same command), or `make client-restart` |
| the service could not reach the core | the core did not answer the client service |
| the core does not know a route or method (405, or a path its gateway refuses as an unrecognised harness shape) | the core is older than this client; update the core |

`connect --disconnect` alone dials the core itself when the service is down
or older: a disconnect is the last thing the machine does with its key and
must not depend on the service it removes. Where that dial is refused too, it
says to revoke the machine from the Account page.

### Disconnect asks the person at the machine

On an enrolled machine, `connect --disconnect` revokes the installation on
the core, so it first asks for the person at the machine (CLI-045). innsegl
has no Touch ID prompt of its own, so this is a typed confirmation: it opens
the terminal (`/dev/tty`) directly, says which installation on which core it
revokes, and goes on only when `disconnect` is typed. A process without a
terminal (an agent's shell, a pipe) cannot answer it. Anything else, or no
terminal, changes nothing: the command says so and exits 24.

## Exit codes and error classes

| Command | Code | Meaning |
|---|---|---|
| `connect` | 24 | enrolment or a settings change failed, or this binary is one the user can change and no installed copy of it is there |
| `scripts/install-release.sh` | 3 | no terminal for sudo. Run `make install-release` in a terminal |
| `client serve` | 25 | the service could not run |
| `status` | 1 | something is down; the output names it. With the client service down, both it and the core are down: the core is asked through it |

## Tests

- `cmd/innsegl/connect_test.go` (EGR-001, ENF-006), `connectmode_test.go`
  (BAK-025), `connectsudo_test.go`
- `cmd/innsegl/enrol_test.go` (GW-016 to GW-019, KEY-001 to KEY-005, SPI-020)
- `cmd/innsegl/twomachine_test.go` (OPS-174): a second machine, the shipped
  binary under a home of its own, enrols, works through `innsegl client
  serve` and `innsegl status`, and is refused with 401 on requests and
  renewal once revoked
- `cmd/innsegl/clientcore_test.go` (OPS-176): the same client and core in one process
- `cmd/innsegl/sealcanary_test.go` (OPS-172, PROPOSED: the canary's line in status)
- `cmd/innsegl/clientserve_test.go`, `status_test.go` (CLI-019, PROPOSED),
  `disconnect_core_test.go`, `clientjournal_test.go`, `connect_test.go`
  (CLI-020, PROPOSED), `authorcli_test.go` (ENF-016, PROPOSED)
- `internal/client/*_test.go` (JRN-002, JRN-008, JRN-009, BAK-025 to BAK-028);
  `corepass_test.go` (CLI-017 to CLI-019, PROPOSED: the pass-through over a
  real socket, its refusals, and what the CLI says);
  `socket_test.go` (CLI-043, CLI-044, PROPOSED: another uid refused by the
  kernel's peer credentials; the TCP pass-through gone; the socket serves
  only the CLI)
- `cmd/innsegl/disconnectpresence_test.go` (CLI-045, PROPOSED: disconnect
  asks the person on the terminal, and changes nothing without them)
  `operatorauthor_test.go` (ENF-016, PROPOSED)
- `scripts/codesign-cli-selftest.sh` (OPS-169, PROPOSED),
  `scripts/client-restart-selftest.sh` (OPS-170, PROPOSED),
  `scripts/link-bin-selftest.sh` (OPS-171, PROPOSED)
- `internal/clientjournal/entry_test.go` (JRN-001)
- `internal/client/unrouted_test.go`, `cmd/innsegl/status_test.go` (HAR-022)
- `cmd/innsegl/devicetime_test.go`, `internal/client/requestrecovery_test.go`:
  times on this machine's clock
- `internal/client/signingwatch_test.go`, `cmd/innsegl/status_test.go` (SIG-015, PROPOSED)
- `internal/accounts/enrol_test.go` (KEY-001 to KEY-005)
- `internal/client/hostos_test.go` (CLI-024, CLI-026, PROPOSED: the log hint
  per OS; `notify-send` on Linux, and said once when it is absent)
- `internal/client/servicepath_test.go`, `cmd/innsegl/connectpath_test.go`
  (CLI-025, PROPOSED: the plugin's directory in the service's PATH)
- `internal/trustbackup/pin_test.go`, `internal/client/servicepath_test.go`,
  `cmd/innsegl/connectpath_test.go` (CLI-046, CLI-047, PROPOSED: a plugin
  writable by others, changed, or not the one PATH finds is refused with the
  repair; `--update` pins it again)
- `internal/hostdeps/hostdeps_test.go`, `cmd/innsegl/preflight_test.go`
  (CLI-027, PROPOSED: every missing tool named in one run, with this OS's
  command; connect refuses before writing anything)
- `cmd/innsegl/connectrelease_test.go`, `linkrelease_test.go` (CLI-041, CLI-042, PROPOSED: connect and link
  refuses a binary the user can change unless the installed copy holds it;
  hooks, plist and unit name the installed copy; `--update` moves the service
  onto it; the leftover host backup job is named with its removal)
- `scripts/install-release-selftest.sh` (OPS-211, PROPOSED: one hash-checked
  sudo line, a changed build refused, nothing run without a terminal);
  `scripts/client-restart-selftest.sh` (OPS-170h, PROPOSED: the installed
  copy of this build counts as it)
- `internal/client/machinekey_test.go` (CLI-056 to CLI-058, PROPOSED: a
  0600 file key where there is no Enclave, and a group-readable one refused;
  on a Mac the key in the Secure Enclave, reloaded from its handle, signing
  the mutual TLS handshake and journal entries; a file key moved into the
  Enclave at renewal, held back by waiting journal entries, finished after a
  crash, the old file overwritten). CLI-057 and the Enclave half of CLI-058
  are in `machinekey_darwin_test.go`, built only on a Mac with cgo.
- `internal/client/machinekeyparts_test.go` (CLI-059, PROPOSED:
  `--disconnect` revokes with a key in the hardware store; an enrolment
  written over another leaves one machine key)
- `internal/client/sealed_test.go` (CLI-061, PROPOSED: the service seals
  the device proof and the proxy CA's key and still uses them; a new
  enrolment writes the proof sealed; another machine opens neither; no
  store, or one that refuses, leaves private files; `connect` leaves a
  sealed proxy CA alone). The Secure Enclave half is in
  `machinekey_darwin_test.go`.
- `internal/client/skew_test.go`, `internal/client/skewtell_test.go`,
  `cmd/innsegl/statusskew_test.go`, `cmd/innsegl/hookskew_test.go`,
  `test/deploy/clientsource_test.go` (CLI-062, PROPOSED: different code is
  found and the same code, an unstamped build and an older core are not;
  `status` warns and still exits 0; the service tells a session once and
  again when a commit changes; the hook prints the harness's JSON and is
  silent for subagents; the client build carries the images' commit)
- `internal/client/settingshooks_test.go` (CLI-034, CLI-035, CLI-036,
  PROPOSED: connect replaces stale innsegl hook entries and keeps foreign
  ones; disconnect removes every innsegl entry; the administrator command
  refuses a staged file changed after staging)

## Decisions

- [ADR-0063](../docs/adr/0063-the-core-runs-on-its-own-host-and-every-client-machine-holds-its-own-enrolled-certificate.md) enrolled client certificates
- [ADR-0064](../docs/adr/0064-the-client-derives-the-workspace-and-the-core-binds-it-to-the-installations-scope.md) workspace and scope
- [ADR-0065](../docs/adr/0065-a-per-repository-mirror-on-the-core-is-the-evidence-store.md) the mirror clients push to
- [ADR-0066](../docs/adr/0066-one-name-one-certificate.md) one name, one certificate
- [ADR-0068](../docs/adr/0068-the-client-journals-what-the-core-cannot-record-the-core-imports-it.md) the client journal
- [ADR-0069](../docs/adr/0069-claude-code-reaches-the-client-as-its-https-proxy.md) the client as HTTPS proxy

## Runbooks

- [client-update.md](../runbooks/client-update.md) covers `make update-client`,
  verification and rollback.
- [cutover.md](../runbooks/cutover.md)
