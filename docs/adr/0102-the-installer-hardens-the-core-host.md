# ADR-0102: The installer hardens the core host

- Status: accepted
- Date: 2026-12-30
- Deciders: the operator

## Context

The core holds the signing authority and the ledger. The host under it is
part of that trust: an account that can log in to the host can reach both.

The installer checked the host's tools and changed nothing else (ADR-0063).
Whether the host accepted password logins, let root log in, or filtered
inbound connections at all was left to whoever installed it, with no step
that said so. A first install is the moment those settings are most likely
still at their defaults.

A script that changes an SSH server and a firewall can also lock its user
out of a machine they reach only over SSH. That risk is the reason this was
left to the person before, and it shapes every rule below.

## Decision

1. **`install.sh` hardens the host before it brings the stack up,** by
   running `scripts/harden-host.sh`, and prints each change as it is made.
   `--no-harden` skips the step and says the host was not hardened.
   `--dry-run` prints what the step would change.

2. **SSH: password login and root login are turned off,** by one drop-in in
   the SSH server's `sshd_config.d` that sorts first. The server checks the
   file before it is loaded; a file it refuses is removed. It is loaded with
   a reload, which ends no session.

3. **Password login is never turned off for an account with no SSH key.**
   The step warns, names the file to add a key to, and goes on.

4. **Firewall: inbound is denied by default and outbound allowed,** with
   SSH allowed from the private networks the host is on and from the address
   the installing session came from. A session from a public address gets a
   rate-limited rule from anywhere, because a rule for one public address
   locks its owner out when that address changes. `--ssh-from` names the
   networks instead. This is done with ufw, on Debian and Ubuntu.

5. **A firewall that is already there is never rewritten:** ufw already on,
   firewalld running, or rules somebody wrote by hand. The step reports what
   it found. On any other system it warns that no firewall was set up.

6. **Over SSH the firewall arms its own undo before it goes on.** An open
   session keeps working under any rule, so it proves nothing; only a new
   session does. The step schedules the firewall to turn itself off, turns
   it on, and asks the person to open a second session and confirm. The
   undo is cancelled only on that confirmation. With no terminal to confirm
   from, the firewall is not turned on.

7. **The step lists the container ports published on a network address.**
   The container runtime publishes those ahead of the firewall, so the
   firewall does not filter them. Which address a port is published on is a
   setting of the stack; the step reports it and does not change it.

8. **The step never fails the install.** What it could not safely do is a
   `WARNING` line. A core on a host it could not harden still records.

9. **It does not manage keys or accounts.** It adds, removes and reads no
   key, and creates no user.

## Consequences

- A first install on Debian or Ubuntu ends with key-only SSH and a
  deny-inbound firewall, with nothing for the installer to remember.
- A host that is already hardened is left exactly as it was.
- Other accounts on the host that logged in with a password need a key
  from then on. The step says so when it writes the file.
- The step needs root for its changes and asks through `sudo`.
- Fedora and other systems get the SSH change and a warning about the
  firewall, not a firewall.
- Ports the stack publishes on a network address stay reachable from that
  network. Narrowing them is a rule in the runtime's own chain, which this
  step does not write.
- `install.sh` no longer only reads the host. ADR-0063's rule that it writes
  no harness settings is unchanged.

## Tests

OPS-240 to OPS-253 (PROPOSED): `scripts/harden-host-selftest.sh` and
`scripts/install-selftest.sh`.
