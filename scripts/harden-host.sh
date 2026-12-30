#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Hardens the host the core runs on: its SSH server and its inbound
# firewall. install.sh runs this before it brings the stack up (ADR-0102).
#
# WHAT IT DOES
#   SSH       turns password login and root login off, with one drop-in in
#             sshd_config.d that sorts first. The SSH server checks the file
#             before it is loaded, and loading it ends no session.
#   Firewall  on Debian and Ubuntu, turns ufw on: deny inbound, allow
#             outbound, SSH allowed from the networks this host is on and
#             from the address this session came from.
#   --ports   lists the container ports Docker publishes on a network
#             address. Docker publishes ahead of the firewall, so those are
#             open to that network whatever the firewall says.
#
# WHAT IT NEVER DOES
#   - Turn password login off for an account that has no SSH key.
#   - Change a firewall that is already on, or one somebody else manages
#     (firewalld, hand-written rules).
#   - Turn the firewall on over SSH with nobody to confirm. Over SSH it arms
#     its own undo first: the firewall turns itself off again unless the
#     person confirms that a second session still gets in.
#   - Add, remove or read a key, create a user, or touch the stack.
#
# Every line it prints starts "host hardening:". It exits 0 when it has done
# what it safely could; what it left undone is a WARNING line. It exits 2 on
# a usage error.
#
# USAGE
#   scripts/harden-host.sh [--dry-run] [--ssh-from CIDR]... [--ports]
#
# Tested by scripts/harden-host-selftest.sh (OPS-240 to OPS-251, OPS-253).

set -euo pipefail

DROPIN_NAME="00-innsegl-hardening.conf"
ROLLBACK_UNIT="innsegl-firewall-rollback"

# Overridable so the self-test never reads or changes this machine.
SSHD_DIR="${INNSEGL_HARDEN_SSHD_DIR:-/etc/ssh/sshd_config.d}"
SSHD_CONFIG="${INNSEGL_HARDEN_SSHD_CONFIG:-/etc/ssh/sshd_config}"
OS_RELEASE="${INNSEGL_HARDEN_OS_RELEASE:-/etc/os-release}"
CONFIRM_SECONDS="${INNSEGL_HARDEN_CONFIRM_SECONDS:-300}"
SUDO="${INNSEGL_HARDEN_SUDO-sudo}"
KERNEL="${INNSEGL_HARDEN_UNAME:-$(uname -s 2>/dev/null || echo unknown)}"

# sshd, ufw and iptables live in the sbin folders, which an ordinary
# account's PATH leaves out on Debian. Appended, so nothing already on PATH
# is shadowed.
PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin"

DRY_RUN=0
PORTS_ONLY=0
SSH_FROM=()

say()  { printf 'host hardening: %s\n' "$*"; }
warn() { printf 'host hardening: WARNING: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
usage: harden-host.sh [--dry-run] [--ssh-from CIDR]... [--ports]

Hardens this host's SSH server and inbound firewall. A host that is already
hardened is left as it is.

  --dry-run         say what would change; change nothing
  --ssh-from CIDR   allow SSH from this network only (repeatable); the
                    default is the networks this host is on, and the address
                    this session came from
  --ports           only list the container ports published on a network
                    address, which the firewall does not filter
EOF
}

parse_args() {
  while [ $# -gt 0 ]; do
    case "$1" in
      --dry-run) DRY_RUN=1; shift ;;
      --ports) PORTS_ONLY=1; shift ;;
      --ssh-from)
        [ $# -ge 2 ] || { echo "harden-host.sh: --ssh-from needs a network" >&2; exit 2; }
        SSH_FROM+=("$2"); shift 2 ;;
      -h|--help) usage; exit 0 ;;
      *) echo "harden-host.sh: unrecognised argument: $1" >&2; usage >&2; exit 2 ;;
    esac
  done
}

as_root() {
  if [ -z "$SUDO" ] || [ "$(id -u)" -eq 0 ]; then
    "$@"
  else
    "$SUDO" "$@"
  fi
}

have() { command -v "$1" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

# The SSH server's effective value for one setting, lower case, or nothing.
sshd_value() {
  # awk reads to the end: leaving early would end sshd with a broken pipe,
  # which `pipefail` turns into this script's own failure.
  as_root sshd -T 2>/dev/null | awk -v k="$1" 'tolower($1)==k && !seen{print tolower($2); seen=1}'
}

login_user() { printf '%s' "${SUDO_USER:-$(id -un)}"; }

authorized_keys_file() {
  if [ -n "${INNSEGL_HARDEN_AUTHORIZED_KEYS:-}" ]; then
    printf '%s' "$INNSEGL_HARDEN_AUTHORIZED_KEYS"
    return
  fi
  local user home
  user="$(login_user)"
  home="$(getent passwd "$user" 2>/dev/null | cut -d: -f6)"
  [ -n "$home" ] || home="$HOME"
  printf '%s/.ssh/authorized_keys' "$home"
}

# The account has at least one key the SSH server would accept.
has_ssh_key() {
  local file
  file="$(authorized_keys_file)"
  [ -r "$file" ] && grep -Eq '(^|[[:space:]])(ssh-(ed25519|rsa)|ecdsa-sha2-[a-z0-9-]+|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]]+[A-Za-z0-9+/]' "$file"
}

harden_ssh() {
  if ! have sshd; then
    say "SSH: this host runs no SSH server; nothing to do"
    return 0
  fi

  local pw kbd root user lines=()
  pw="$(sshd_value passwordauthentication)"
  kbd="$(sshd_value kbdinteractiveauthentication)"
  root="$(sshd_value permitrootlogin)"
  user="$(login_user)"

  local want_keys_only=0
  [ "$pw" = no ] || want_keys_only=1
  [ "$kbd" = no ] || want_keys_only=1

  if [ "$want_keys_only" -eq 1 ]; then
    if has_ssh_key; then
      [ "$pw" = no ]  || lines+=("PasswordAuthentication no")
      [ "$kbd" = no ] || lines+=("KbdInteractiveAuthentication no")
    else
      warn "SSH: password login left on. The account $user has no SSH key, and turning passwords off would lock it out. Add a key to $(authorized_keys_file), then run scripts/harden-host.sh."
    fi
  fi

  if [ "$root" = yes ]; then
    if [ "$user" = root ]; then
      # Root is the account in use: keep it, by key only, and only once a
      # key is there to log in with.
      if has_ssh_key; then lines+=("PermitRootLogin prohibit-password"); fi
    else
      lines+=("PermitRootLogin no")
    fi
  fi

  if [ "${#lines[@]}" -eq 0 ]; then
    if [ "$want_keys_only" -eq 0 ]; then
      say "SSH: already key-only (password login: off, root login: $root); nothing changed"
    fi
    return 0
  fi

  if ! grep -Eqi '^[[:space:]]*Include[[:space:]]+.*sshd_config\.d/' "$SSHD_CONFIG" 2>/dev/null; then
    warn "SSH: not changed. $SSHD_CONFIG does not read $SSHD_DIR, so a drop-in there would do nothing."
    return 0
  fi

  local dropin="$SSHD_DIR/$DROPIN_NAME" line
  if [ "$DRY_RUN" -eq 1 ]; then
    say "SSH: would write $dropin:"
    for line in "${lines[@]}"; do say "  $line"; done
    say "SSH: would check it (sshd -t) and load it without ending any session"
    return 0
  fi

  say "SSH: writing $dropin:"
  for line in "${lines[@]}"; do say "  $line"; done
  say "SSH: from now on every account on this host logs in with a key, not a password"
  {
    echo "# Written by innsegl's scripts/harden-host.sh. Remove this file and"
    echo "# reload the SSH server to undo it."
    for line in "${lines[@]}"; do echo "$line"; done
  } | as_root tee "$dropin" >/dev/null

  if ! as_root sshd -t; then
    as_root rm -f "$dropin"
    warn "SSH: not changed. The SSH server refused the new file, so it was removed again."
    return 0
  fi
  # A reload, never a restart: sessions that are open stay open.
  as_root systemctl reload ssh 2>/dev/null || as_root systemctl reload sshd

  pw="$(sshd_value passwordauthentication)"
  kbd="$(sshd_value kbdinteractiveauthentication)"
  root="$(sshd_value permitrootlogin)"
  if [ "$pw" = no ] && [ "$kbd" = no ]; then
    say "SSH: password login: off"
  elif has_ssh_key; then
    warn "SSH: password login is still on. Another file in $SSHD_DIR or $SSHD_CONFIG sets it before $DROPIN_NAME."
  fi
  say "SSH: root login: $root"
  say "SSH: to undo, remove $dropin and reload the SSH server"
}

# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

os_is_debian() {
  local k v ids=""
  [ -r "$OS_RELEASE" ] || return 1
  while IFS='=' read -r k v; do
    case "$k" in
      ID|ID_LIKE) v="${v//\"/}"; ids="$ids ${v//\'/}" ;;
    esac
  done < "$OS_RELEASE"
  for v in $ids; do
    case "$v" in debian|ubuntu) return 0 ;; esac
  done
  return 1
}

is_private_v4() {
  case "$1" in
    10.*|192.168.*) return 0 ;;
    172.1[6-9].*|172.2[0-9].*|172.3[01].*) return 0 ;;
  esac
  return 1
}

# network_of 192.168.7.60/24 -> 192.168.7.0/24
network_of() {
  local addr="${1%/*}" bits="${1#*/}" a b c d ip mask net
  IFS=. read -r a b c d <<EOF
$addr
EOF
  ip=$(( (a << 24) | (b << 16) | (c << 8) | d ))
  if [ "$bits" -eq 0 ]; then mask=0; else mask=$(( (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF )); fi
  net=$(( ip & mask ))
  printf '%d.%d.%d.%d/%d' $(( (net >> 24) & 255 )) $(( (net >> 16) & 255 )) $(( (net >> 8) & 255 )) $(( net & 255 )) "$bits"
}

# The private networks this host is on, one per line. Container bridges and
# their peers are not networks a person logs in from.
local_networks() {
  have ip || return 0
  ip -o -4 addr show scope global 2>/dev/null | while read -r _ iface _ cidr _; do
    case "$iface" in docker*|br-*|veth*|cni*|virbr*) continue ;; esac
    is_private_v4 "${cidr%/*}" || continue
    network_of "$cidr"
    echo
  done
}

# Where SSH is allowed from, one source per line; "any" means rate-limited
# from anywhere.
ssh_sources() {
  if [ "${#SSH_FROM[@]}" -gt 0 ]; then
    printf '%s\n' "${SSH_FROM[@]}"
    return 0
  fi
  local client="${SSH_CONNECTION:-}" nets
  client="${client%% *}"
  if [ -n "$client" ] && [ "${client#*:}" = "$client" ] && ! is_private_v4 "$client"; then
    # This session came from a public address. A rule for that one address
    # locks its owner out the day it changes.
    echo any
    return 0
  fi
  nets="$(local_networks)"
  [ -z "$nets" ] || printf '%s\n' "$nets"
  [ -z "$client" ] || echo "$client"
  if [ -z "$nets" ] && [ -z "$client" ]; then echo any; fi
}

harden_firewall() {
  if as_root systemctl is-active --quiet firewalld 2>/dev/null; then
    say "firewall: firewalld is running on this host; left as it is"
    return 0
  fi
  if ! os_is_debian; then
    warn "firewall: not set up. This script sets up ufw on Debian and Ubuntu only. Set a deny-inbound policy with this host's own firewall."
    return 0
  fi

  local status=""
  if have ufw; then status="$(as_root ufw status verbose 2>/dev/null || true)"; fi

  if grep -q '^Status: active' <<<"$status"; then
    if grep -Eq '^Default: (deny|reject) \(incoming\)' <<<"$status"; then
      say "firewall: already on, inbound denied by default; nothing changed"
    else
      warn "firewall: ufw is on but allows incoming connections by default. Not changed: its rules are yours. Run: sudo ufw default deny incoming"
    fi
    return 0
  fi

  local input_rules=""
  if have iptables; then input_rules="$(as_root iptables -S INPUT 2>/dev/null || true)"; fi
  if grep -q '^-A' <<<"$input_rules"; then
    say "firewall: this host has its own rules for inbound traffic; left as they are"
    return 0
  fi

  local port sources src over_ssh=0
  port=""
  if have sshd; then port="$(sshd_value port)"; fi
  [ -n "$port" ] || port=22
  sources="$(ssh_sources)"
  [ -z "${SSH_CONNECTION:-}" ] || over_ssh=1

  if [ "$DRY_RUN" -eq 1 ]; then
    have ufw || say "firewall: would install ufw"
    say "firewall: would deny inbound and allow outbound"
    for src in $sources; do
      if [ "$src" = any ]; then say "firewall: would allow SSH (port $port) from anywhere, rate-limited"
      else say "firewall: would allow SSH (port $port) from $src"; fi
    done
    say "firewall: would turn ufw on, now and at boot"
    return 0
  fi

  if [ "$over_ssh" -eq 1 ]; then
    if [ "${INNSEGL_HARDEN_TTY:-}" != 1 ] && [ ! -t 0 ]; then
      warn "firewall: not turned on. This is an SSH session with no terminal to confirm from, and a wrong rule would lock you out. Run scripts/harden-host.sh from a terminal."
      return 0
    fi
    if ! have systemd-run; then
      warn "firewall: not turned on. Over SSH it needs systemd-run to undo itself if you are locked out. Run scripts/harden-host.sh at the console."
      return 0
    fi
  fi

  if ! have ufw; then
    say "firewall: installing ufw"
    if ! as_root apt-get install -y ufw; then
      warn "firewall: not set up. ufw could not be installed."
      return 0
    fi
  fi

  say "firewall: deny inbound, allow outbound"
  as_root ufw default deny incoming >/dev/null
  as_root ufw default allow outgoing >/dev/null
  for src in $sources; do
    if [ "$src" = any ]; then
      say "firewall: allow SSH (port $port) from anywhere, rate-limited"
      as_root ufw limit "$port/tcp" >/dev/null
    else
      say "firewall: allow SSH (port $port) from $src"
      as_root ufw allow from "$src" to any port "$port" proto tcp >/dev/null
    fi
  done

  if [ "$over_ssh" -eq 0 ]; then
    as_root ufw --force enable >/dev/null
    say "firewall: on, now and at boot. To undo: sudo ufw disable"
    return 0
  fi

  # Over SSH. A session that is already open keeps working under any rule,
  # so it proves nothing: only a NEW session does. The undo is armed first.
  as_root systemd-run --on-active="${CONFIRM_SECONDS}s" --unit="$ROLLBACK_UNIT" ufw disable >/dev/null 2>&1
  say "firewall: armed its own undo: it turns itself off in $CONFIRM_SECONDS seconds unless you confirm"
  as_root ufw --force enable >/dev/null
  say "firewall: on. Open a SECOND SSH session to this host now."
  say "firewall: if it gets in, press Enter here to keep the firewall."
  if read -r -t "$CONFIRM_SECONDS" _; then
    as_root systemctl stop "$ROLLBACK_UNIT.timer"
    say "firewall: kept, now and at boot. To undo: sudo ufw disable"
  else
    warn "firewall: no answer, so it turns itself off when the $CONFIRM_SECONDS seconds are up. Run scripts/harden-host.sh to try again."
  fi
}

# ---------------------------------------------------------------------------
# Published container ports
# ---------------------------------------------------------------------------

report_ports() {
  have docker || return 0
  local open
  open="$(docker ps --format '{{.Names}}\t{{.Ports}}' 2>/dev/null | awk -F'\t' '
    {
      n = split($2, parts, ", ")
      for (i = 1; i <= n; i++) {
        p = parts[i]
        if (p !~ /->/) continue
        if (p ~ /^127\./ || p ~ /^\[::1\]/) continue
        sub(/->.*/, "", p)
        print "  " p "  (" $1 ")"
      }
    }')"
  if [ -z "$open" ]; then
    say "ports: no container port is published on a network address"
    return 0
  fi
  say "ports: Docker publishes these on a network address, ahead of the firewall."
  say "ports: The firewall does not filter them; each is open to that network:"
  printf '%s\n' "$open" | while IFS= read -r line; do say "$line"; done
}

main() {
  parse_args "$@"

  if [ "$KERNEL" != Linux ]; then
    say "skipped: this host runs $KERNEL, and this step hardens a Linux server"
    return 0
  fi
  if [ "$PORTS_ONLY" -eq 1 ]; then
    report_ports
    return 0
  fi

  say "checking this host's SSH server and firewall (ADR-0102)"
  harden_ssh
  harden_firewall
}

main "$@"
