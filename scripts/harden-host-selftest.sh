#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for scripts/harden-host.sh, the installer's host-hardening step
# (ADR-0102). Test ids OPS-240 to OPS-251, OPS-253.
#
# Every case runs the script against stand-ins on PATH: sshd, systemctl, ufw,
# systemd-run, apt-get, ip, iptables and docker each record how they were
# called and answer from files in a scratch state folder. Nothing here reads
# or changes this machine's SSH server or firewall.
#
# USAGE
#   scripts/harden-host-selftest.sh

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
HARDEN="$ROOT/scripts/harden-host.sh"
BASH_BIN="$(command -v bash)"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/harden-selftest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

BIN="$WORK/bin"
mkdir -p "$BIN"

# sshd: `-T` prints the base settings with the drop-in's lines laid over
# them, as a real sshd reads a drop-in that sorts first; `-t` exits as told.
cat > "$BIN/sshd" <<'EOF'
#!/usr/bin/env bash
echo "sshd $*" >> "$STATE/calls"
case "${1:-}" in
  -t) exit "$(cat "$STATE/sshd-t-rc" 2>/dev/null || echo 0)" ;;
  -T)
    dropin="$INNSEGL_HARDEN_SSHD_DIR/00-innsegl-hardening.conf"
    while read -r key value; do
      if [ -f "$dropin" ] && [ ! -f "$STATE/dropin-loses" ]; then
        over="$(awk -v k="$key" 'tolower($1)==k{print tolower($2)}' "$dropin")"
        [ -n "$over" ] && value="$over"
      fi
      echo "$key $value"
    done < "$STATE/sshd-base"
    ;;
esac
EOF

cat > "$BIN/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >> "$STATE/calls"
if [ "${1:-}" = is-active ]; then
  for a in "$@"; do [ "$a" = firewalld ] && [ -f "$STATE/firewalld-active" ] && exit 0; done
  exit 3
fi
exit 0
EOF

# ufw: `status verbose` answers from a file; `--force enable` turns it on.
cat > "$BIN/ufw" <<'EOF'
#!/usr/bin/env bash
echo "ufw $*" >> "$STATE/calls"
case "$*" in
  "status verbose") cat "$STATE/ufw-status" ;;
  "--force enable") printf 'Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n' > "$STATE/ufw-status" ;;
esac
exit 0
EOF

for t in systemd-run apt-get; do
  # shellcheck disable=SC2016  # $* and $STATE are for the stand-in to expand
  printf '#!/usr/bin/env bash\necho "%s $*" >> "$STATE/calls"\nexit 0\n' "$t" > "$BIN/$t"
done

cat > "$BIN/ip" <<'EOF'
#!/usr/bin/env bash
echo "ip $*" >> "$STATE/calls"
cat "$STATE/ip-addr"
EOF

cat > "$BIN/iptables" <<'EOF'
#!/usr/bin/env bash
echo "iptables $*" >> "$STATE/calls"
cat "$STATE/iptables-input"
EOF

cat > "$BIN/docker" <<'EOF'
#!/usr/bin/env bash
echo "docker $*" >> "$STATE/calls"
cat "$STATE/docker-ps"
EOF
chmod +x "$BIN"/*

# A fresh host for one case: password login on, root login allowed, no
# firewall, one LAN interface and two container bridges.
new_host() {
  STATE="$WORK/state-$1"
  rm -rf "$STATE"
  mkdir -p "$STATE/sshd_config.d" "$STATE/account/.ssh"
  : > "$STATE/calls"
  printf 'port 22\npasswordauthentication yes\nkbdinteractiveauthentication yes\npermitrootlogin yes\n' > "$STATE/sshd-base"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\n' > "$STATE/sshd_config"
  printf 'Status: inactive\n' > "$STATE/ufw-status"
  printf -- '-P INPUT ACCEPT\n' > "$STATE/iptables-input"
  cat > "$STATE/ip-addr" <<'EOF'
2: ens18    inet 192.168.7.60/24 brd 192.168.7.255 scope global ens18\       valid_lft forever preferred_lft forever
3: docker0    inet 172.17.0.1/16 brd 172.17.255.255 scope global docker0\       valid_lft forever preferred_lft forever
4: br-95479c92e330    inet 172.18.0.1/16 brd 172.18.255.255 scope global br-95479c92e330\       valid_lft forever preferred_lft forever
EOF
  printf 'ID=debian\n' > "$STATE/os-release"
  : > "$STATE/docker-ps"
  printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexamplekeyexamplekeyexamplekeyexamplekeyex someone\n' > "$STATE/account/.ssh/authorized_keys"
}

# run <args...>: the script against the current host. Extra environment is
# given as NAME=value words before `--`.
run() {
  local extra=()
  while [ $# -gt 0 ] && [ "$1" != "--" ]; do extra+=("$1"); shift; done
  [ "${1:-}" = "--" ] && shift
  OUT="$(env -i PATH="$BIN:/usr/bin:/bin" HOME="$STATE/account" STATE="$STATE" \
    INNSEGL_HARDEN_SUDO="" INNSEGL_HARDEN_UNAME=Linux \
    INNSEGL_HARDEN_SSHD_DIR="$STATE/sshd_config.d" \
    INNSEGL_HARDEN_SSHD_CONFIG="$STATE/sshd_config" \
    INNSEGL_HARDEN_OS_RELEASE="$STATE/os-release" \
    INNSEGL_HARDEN_AUTHORIZED_KEYS="$STATE/account/.ssh/authorized_keys" \
    INNSEGL_HARDEN_CONFIRM_SECONDS=1 \
    ${extra[@]+"${extra[@]}"} \
    "$BASH_BIN" "$HARDEN" "$@" 2>&1 </dev/null)"
  RC=$?
}

called()     { grep -qF -- "$1" "$STATE/calls"; }
said()       { grep -qF -- "$1" <<<"$OUT"; }
DROPIN_NAME="00-innsegl-hardening.conf"

echo "harden-host.sh self-test"

# OPS-240 ---------------------------------------------------------------
new_host 240
printf 'port 22\npasswordauthentication no\nkbdinteractiveauthentication no\npermitrootlogin no\n' > "$STATE/sshd-base"
printf 'Status: active\nDefault: deny (incoming), allow (outgoing), deny (routed)\n' > "$STATE/ufw-status"
run
if [ "$RC" -eq 0 ] && [ ! -e "$STATE/sshd_config.d/$DROPIN_NAME" ] \
  && ! called "ufw default" && ! called "ufw allow" && ! called "ufw --force enable" && ! called "systemctl reload" \
  && said "SSH: already" && said "firewall: already"; then
  ok "OPS-240: a host that is already hardened is left exactly as it is, and told so"
else
  bad "OPS-240: a host that is already hardened is left exactly as it is, and told so" "rc=$RC out=$OUT"
fi

# OPS-241 ---------------------------------------------------------------
new_host 241
run
d="$STATE/sshd_config.d/$DROPIN_NAME"
if [ "$RC" -eq 0 ] && [ -f "$d" ] \
  && grep -qx 'PasswordAuthentication no' "$d" && grep -qx 'KbdInteractiveAuthentication no' "$d" \
  && grep -qx 'PermitRootLogin no' "$d" \
  && called "sshd -t" && called "systemctl reload" \
  && ! called "systemctl restart" \
  && said "password login: off" && said "root login: no"; then
  ok "OPS-241: password and root login are turned off by a drop-in, checked, then loaded without ending sessions"
else
  bad "OPS-241: password and root login are turned off by a drop-in, checked, then loaded without ending sessions" "rc=$RC out=$OUT"
fi

# OPS-242 ---------------------------------------------------------------
new_host 242
: > "$STATE/account/.ssh/authorized_keys"
run
d="$STATE/sshd_config.d/$DROPIN_NAME"
if [ "$RC" -eq 0 ] && { [ ! -f "$d" ] || ! grep -q 'PasswordAuthentication' "$d"; } \
  && said "WARNING" && said "has no SSH key"; then
  ok "OPS-242: password login stays on for an account with no SSH key, with a warning that says why"
else
  bad "OPS-242: password login stays on for an account with no SSH key, with a warning that says why" "rc=$RC out=$OUT"
fi

# OPS-243 ---------------------------------------------------------------
new_host 243
echo 1 > "$STATE/sshd-t-rc"
run
if [ "$RC" -eq 0 ] && [ ! -e "$STATE/sshd_config.d/$DROPIN_NAME" ] && ! called "systemctl reload" && said "WARNING"; then
  ok "OPS-243: a drop-in the SSH server refuses is removed again and never loaded"
else
  bad "OPS-243: a drop-in the SSH server refuses is removed again and never loaded" "rc=$RC out=$OUT"
fi

# OPS-244 ---------------------------------------------------------------
new_host 244
run
enable_line="$(grep -n 'ufw --force enable' "$STATE/calls" | head -1 | cut -d: -f1)"
allow_line="$(grep -n 'ufw allow from 192.168.7.0/24 to any port 22 proto tcp' "$STATE/calls" | head -1 | cut -d: -f1)"
if [ "$RC" -eq 0 ] && called "ufw default deny incoming" && called "ufw default allow outgoing" \
  && [ -n "$allow_line" ] && [ -n "$enable_line" ] && [ "$allow_line" -lt "$enable_line" ] \
  && ! grep -q 'ufw allow from 172\.' "$STATE/calls" \
  && ! called "systemd-run" && said "firewall: on"; then
  ok "OPS-244: at the console the firewall goes on: deny inbound, SSH from the local network, never from a container bridge"
else
  bad "OPS-244: at the console the firewall goes on: deny inbound, SSH from the local network, never from a container bridge" "rc=$RC out=$OUT calls=$(cat "$STATE/calls")"
fi

# OPS-245 ---------------------------------------------------------------
# Over SSH, with a terminal, and the person confirms a second session works.
new_host 245
OUT="$(printf '\n' | env -i PATH="$BIN:/usr/bin:/bin" HOME="$STATE/account" STATE="$STATE" \
  INNSEGL_HARDEN_SUDO="" INNSEGL_HARDEN_UNAME=Linux INNSEGL_HARDEN_SSHD_DIR="$STATE/sshd_config.d" \
  INNSEGL_HARDEN_SSHD_CONFIG="$STATE/sshd_config" INNSEGL_HARDEN_OS_RELEASE="$STATE/os-release" \
  INNSEGL_HARDEN_AUTHORIZED_KEYS="$STATE/account/.ssh/authorized_keys" INNSEGL_HARDEN_CONFIRM_SECONDS=5 \
  INNSEGL_HARDEN_TTY=1 SSH_CONNECTION="10.8.0.10 50000 192.168.7.60 22" \
  "$BASH_BIN" "$HARDEN" 2>&1)"
RC=$?
arm_line="$(grep -n 'systemd-run .*ufw disable' "$STATE/calls" | head -1 | cut -d: -f1)"
enable_line="$(grep -n 'ufw --force enable' "$STATE/calls" | head -1 | cut -d: -f1)"
stop_line="$(grep -n 'systemctl stop innsegl-firewall-rollback.timer' "$STATE/calls" | head -1 | cut -d: -f1)"
if [ "$RC" -eq 0 ] && [ -n "$arm_line" ] && [ -n "$enable_line" ] && [ -n "$stop_line" ] \
  && [ "$arm_line" -lt "$enable_line" ] && [ "$enable_line" -lt "$stop_line" ] \
  && called "ufw allow from 10.8.0.10 to any port 22 proto tcp" \
  && called "ufw allow from 192.168.7.0/24 to any port 22 proto tcp"; then
  ok "OPS-245: over SSH the firewall's own undo is armed before it goes on, and cancelled only after the person confirms"
else
  bad "OPS-245: over SSH the firewall's own undo is armed before it goes on, and cancelled only after the person confirms" "rc=$RC out=$OUT calls=$(cat "$STATE/calls")"
fi

# OPS-246 ---------------------------------------------------------------
# Over SSH, with a terminal, and nobody answers.
new_host 246
run INNSEGL_HARDEN_TTY=1 "SSH_CONNECTION=10.8.0.10 50000 192.168.7.60 22" --
if [ "$RC" -eq 0 ] && called "systemd-run" && called "ufw --force enable" \
  && ! called "systemctl stop innsegl-firewall-rollback.timer" && said "WARNING" && said "turns itself off"; then
  ok "OPS-246: with no answer the undo is left armed, and the person is told the firewall turns itself off"
else
  bad "OPS-246: with no answer the undo is left armed, and the person is told the firewall turns itself off" "rc=$RC out=$OUT"
fi

# OPS-247 ---------------------------------------------------------------
# Over SSH with no terminal: nobody could confirm, so nothing is turned on.
new_host 247
run "SSH_CONNECTION=10.8.0.10 50000 192.168.7.60 22" --
if [ "$RC" -eq 0 ] && ! called "ufw --force enable" && ! called "ufw default" && said "WARNING" && said "no terminal"; then
  ok "OPS-247: over SSH with no terminal the firewall is not turned on"
else
  bad "OPS-247: over SSH with no terminal the firewall is not turned on" "rc=$RC out=$OUT"
fi

# OPS-248 ---------------------------------------------------------------
new_host 248a
: > "$STATE/firewalld-active"
run
a_ok=0
[ "$RC" -eq 0 ] && ! called "ufw --force enable" && ! called "apt-get" && said "firewalld" && a_ok=1
new_host 248b
printf -- '-P INPUT DROP\n-A INPUT -p tcp --dport 22 -j ACCEPT\n' > "$STATE/iptables-input"
run
b_ok=0
[ "$RC" -eq 0 ] && ! called "ufw --force enable" && ! called "ufw default" && said "its own rules" && b_ok=1
new_host 248c
printf 'Status: active\nDefault: allow (incoming), allow (outgoing), deny (routed)\n' > "$STATE/ufw-status"
run
c_ok=0
[ "$RC" -eq 0 ] && ! called "ufw default" && said "WARNING" && said "allows incoming" && c_ok=1
if [ "$a_ok$b_ok$c_ok" = 111 ]; then
  ok "OPS-248: a firewall somebody else set up is never rewritten: firewalld, hand-written rules, or ufw with another policy"
else
  bad "OPS-248: a firewall somebody else set up is never rewritten: firewalld, hand-written rules, or ufw with another policy" "firewalld=$a_ok rules=$b_ok policy=$c_ok out=$OUT"
fi

# OPS-253 ---------------------------------------------------------------
# An ordinary account's PATH has no sbin folder, where sshd and ufw live.
new_host 253
mkdir -p "$STATE/sbin"; mv "$BIN/sshd" "$STATE/sbin/sshd"
# shellcheck disable=SC2016  # the pattern is the script's own literal line
src="$(sed 's|^PATH="\$PATH:/usr/local/sbin:/usr/sbin:/sbin"$|PATH="$PATH:'"$STATE"'/sbin"|' "$HARDEN")"
if ! grep -qF "PATH=\"\$PATH:$STATE/sbin\"" <<<"$src"; then
  bad "OPS-253: the script adds the sbin folders to its PATH" "the PATH line was not found in harden-host.sh"
else
  printf '%s\n' "$src" > "$STATE/harden.sh"
  OUT="$(env -i PATH="$BIN:/usr/bin:/bin" HOME="$STATE/account" STATE="$STATE" INNSEGL_HARDEN_SUDO="" INNSEGL_HARDEN_UNAME=Linux \
    INNSEGL_HARDEN_SSHD_DIR="$STATE/sshd_config.d" INNSEGL_HARDEN_SSHD_CONFIG="$STATE/sshd_config" \
    INNSEGL_HARDEN_OS_RELEASE="$STATE/os-release" INNSEGL_HARDEN_AUTHORIZED_KEYS="$STATE/account/.ssh/authorized_keys" \
    "$BASH_BIN" "$STATE/harden.sh" 2>&1 </dev/null)"; RC=$?
  if [ "$RC" -eq 0 ] && [ -f "$STATE/sshd_config.d/$DROPIN_NAME" ] && ! said "no SSH server"; then
    ok "OPS-253: an SSH server that is only in an sbin folder is still found and hardened"
  else
    bad "OPS-253: an SSH server that is only in an sbin folder is still found and hardened" "rc=$RC out=$OUT"
  fi
fi
mv "$STATE/sbin/sshd" "$BIN/sshd"

# OPS-249 ---------------------------------------------------------------
new_host 249
run INNSEGL_HARDEN_UNAME=Darwin --
if [ "$RC" -eq 0 ] && [ ! -s "$STATE/calls" ] && said "skipped"; then
  ok "OPS-249: a host that is not Linux is skipped, with nothing read or changed"
else
  bad "OPS-249: a host that is not Linux is skipped, with nothing read or changed" "rc=$RC out=$OUT calls=$(cat "$STATE/calls")"
fi

# OPS-250 ---------------------------------------------------------------
new_host 250
run -- --dry-run
if [ "$RC" -eq 0 ] && [ ! -e "$STATE/sshd_config.d/$DROPIN_NAME" ] \
  && ! called "ufw default" && ! called "ufw allow" && ! called "ufw --force enable" \
  && ! called "systemctl reload" && ! called "apt-get" \
  && said "would" && said "PasswordAuthentication no" && said "192.168.7.0/24"; then
  ok "OPS-250: --dry-run names every change and makes none"
else
  bad "OPS-250: --dry-run names every change and makes none" "rc=$RC out=$OUT calls=$(cat "$STATE/calls")"
fi

# OPS-251 ---------------------------------------------------------------
new_host 251
printf 'innsegl-api\t127.0.0.1:8082->8082/tcp, 192.168.7.60:443->8443/tcp\ninnsegl-core\t127.0.0.1:28081->8081/tcp, 192.168.7.60:28095->8095/tcp\ninnsegl-postgres\t5432/tcp\n' > "$STATE/docker-ps"
run -- --ports
if [ "$RC" -eq 0 ] && said "192.168.7.60:443" && said "192.168.7.60:28095" \
  && ! said "127.0.0.1:8082" && ! said "5432" && said "does not filter"; then
  ok "OPS-251: --ports lists the container ports published on a network address, and says the firewall does not filter them"
else
  bad "OPS-251: --ports lists the container ports published on a network address, and says the firewall does not filter them" "rc=$RC out=$OUT"
fi

echo
echo "harden-host-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
