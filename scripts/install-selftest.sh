#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Self-test for install.sh, the server installer — RM-245 (#390), RM-285
# (#461), ADR-0063.
#
# install.sh brings the stack up, builds the binary, links each DIR, and
# prints how a machine connects. It writes no harness settings: every machine,
# the core host included, connects with `innsegl connect`, whose own tests
# hold the managed settings contract (ENF-006, ENF-009, RM-312, EGR-001 in
# cmd/innsegl and internal/client).
#
# Every case runs install.sh against a scratch $HOME. The side-effecting
# commands (bring-up, the build, linking, the setup link) are
# replaced by recorders, and a fake `docker` on PATH answers `info` and
# `compose version` without a daemon. Nothing here starts Docker or touches a
# real Claude Code configuration file.
#
# USAGE
#   scripts/install-selftest.sh

set -uo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
INSTALL="$ROOT/install.sh"
BASH_BIN="$(command -v bash)"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2"; }

WORK="$(mktemp -d "${TMPDIR:-/tmp}/install-selftest.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# ---------------------------------------------------------------------------
# A PATH holding every tool install.sh's own body and the stubs below call
# directly. python3 and the coreutils must be real. git, make, curl and uname
# are preferred real; toolbin_without removes one so the missing-prerequisite
# case is genuinely missing rather than merely absent from a PATH that still
# has a system directory behind it.
# ---------------------------------------------------------------------------
TOOLBIN="$WORK/toolbin"
mkdir -p "$TOOLBIN"

require_real() {
  local t="$1" real
  real="$(command -v "$t" 2>/dev/null)" || { echo "install-selftest: $t is not on this machine's PATH" >&2; exit 1; }
  ln -s "$real" "$TOOLBIN/$t"
}
prefer_real() {
  local t="$1" real
  real="$(command -v "$t" 2>/dev/null)" || real=""
  if [ -n "$real" ]; then
    ln -s "$real" "$TOOLBIN/$t"
  else
    # No real tool on this host. A no-op stand-in is enough: install.sh only
    # ever checks that one of these resolves (`command -v`), and every
    # side-effecting command it could run through one is stubbed below.
    printf '#!/bin/sh\nexit 0\n' > "$TOOLBIN/$t"
    chmod +x "$TOOLBIN/$t"
  fi
}
for t in python3 dirname cat rm mkdir ln mktemp grep; do require_real "$t"; done
for t in git make curl uname openssl jq; do prefer_real "$t"; done
# install.sh reads git's and Go's versions; stand-ins that answer one that
# passes, so a host without either still runs every case.
if ! "$TOOLBIN/git" --version 2>/dev/null | grep -q '^git version'; then
  rm -f "$TOOLBIN/git"; printf '#!/bin/sh\necho "git version 2.40.0"\n' > "$TOOLBIN/git"; chmod +x "$TOOLBIN/git"
fi
printf '#!/bin/sh\necho "go version go1.27.1 linux/amd64"\n' > "$TOOLBIN/go"; chmod +x "$TOOLBIN/go"

cat > "$TOOLBIN/docker" <<'EOF'
#!/bin/sh
case "$1" in
  info) exit 0 ;;
  compose) [ "${2:-}" = version ] && exit 0 || exit 1 ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$TOOLBIN/docker"

toolbin_without() {
  local skip="$1" dir="$WORK/toolbin-no-$1"
  mkdir -p "$dir"
  local f base
  for f in "$TOOLBIN"/*; do
    base="$(basename "$f")"
    [ "$base" = "$skip" ] && continue
    ln -s "$f" "$dir/$base"
  done
  printf '%s' "$dir"
}

# ---------------------------------------------------------------------------
# Stubs that record their invocation instead of doing anything real.
# ---------------------------------------------------------------------------
RECORD="$WORK/record"
mkdir -p "$RECORD"

make_stub() {
  local name="$1"
  local path="$WORK/stub-$name.sh"
  {
    printf '#!/bin/sh\n'
    printf 'printf '\''%%s\\n'\'' "$*" >> %s\n' "$(printf '%q' "$RECORD/$name")"
    printf 'exit 0\n'
  } > "$path"
  chmod +x "$path"
  printf '%s' "$path"
}
STUB_START="$(make_stub start)"
STUB_BUILD="$(make_stub build)"
export INNSEGL_INSTALL_BUILD_CMD="$STUB_BUILD"
STUB_LINK="$(make_stub link)"
STUB_SETUP_LINK="$(make_stub setup-link)"
# The host-hardening step (ADR-0102). A recorder, always: the real one reads
# and changes this machine's SSH server and firewall.
STUB_HARDEN="$(make_stub harden)"

# The innsegl binary install.sh requires to exist. Nothing here runs it.
STUB_BIN="$WORK/stub-innsegl-bin"
printf '#!/bin/sh\nexit 0\n' > "$STUB_BIN"
chmod +x "$STUB_BIN"

# An empty override falls back to install.sh's real default ("make start" and
# friends), which is exactly what this self-test must never trigger — so
# refuse to go any further rather than run install.sh against a stub this
# test cannot prove is a stub.
[ -n "$STUB_START" ] && [ -n "$STUB_LINK" ] && [ -n "$STUB_BIN" ] && [ -n "$STUB_SETUP_LINK" ] && [ -n "$STUB_HARDEN" ] \
  || { echo "install-selftest: a stub command came out empty — refusing to run install.sh at all" >&2; exit 1; }

run_install_server() {
  local home="$1" pathdir="$2"
  shift 2
  HOME="$home" PATH="$pathdir" \
    INNSEGL_INSTALL_START_CMD="$STUB_START" \
    INNSEGL_INSTALL_LINK_CMD="$STUB_LINK" \
    INNSEGL_INSTALL_SETUP_LINK_CMD="$STUB_SETUP_LINK" \
    INNSEGL_INSTALL_HARDEN_CMD="$STUB_HARDEN" \
    INNSEGL_BIN_PATH="$STUB_BIN" \
    "$BASH_BIN" "$INSTALL" "$@"
}

# check.py holds every JSON assertion below: two generic, path-based modes
# instead of one hand-rolled question per fixture, since the contract this
# installer writes is one JSON object with several independent corners.
cat > "$WORK/check.py" <<'PYEOF'
import json, sys

def load(p):
    with open(p, "r", encoding="utf-8") as f:
        return json.load(f)

def get(obj, dotted):
    cur = obj
    if not dotted:
        return cur, True
    for part in dotted.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.lstrip("-").isdigit():
            idx = int(part)
            if -len(cur) <= idx < len(cur):
                cur = cur[idx]
            else:
                return None, False
        else:
            return None, False
    return cur, True

mode = sys.argv[1]

if mode == "json-equal":
    path, dotted, expected_json = sys.argv[2], sys.argv[3], sys.argv[4]
    obj = load(path)
    cur, present = get(obj, dotted)
    expected = json.loads(expected_json)
    same = present and cur == expected
    print("ok" if same else "got:" + json.dumps(cur))
    sys.exit(0 if same else 1)

elif mode == "json-keys":
    path, expected_json = sys.argv[2], sys.argv[3]
    keys = sorted(load(path).keys())
    same = keys == json.loads(expected_json)
    print("ok" if same else "keys:" + json.dumps(keys))
    sys.exit(0 if same else 1)

elif mode == "json-absent":
    path, dotted = sys.argv[2], sys.argv[3]
    obj = load(path)
    cur, present = get(obj, dotted)
    print("ok" if not present else "still present:" + json.dumps(cur))
    sys.exit(0 if not present else 1)

else:
    print("check.py: unknown mode " + mode, file=sys.stderr)
    sys.exit(2)
PYEOF

check() { python3 "$WORK/check.py" "$@"; }

# --- a missing prerequisite is refused, and nothing runs --------------------
home1="$WORK/home-missing"; mkdir -p "$home1"
: > "$RECORD/start"
out1="$(run_install_server "$home1" "$(toolbin_without curl)" 2>&1)"; rc1=$?
if [ "$rc1" -ne 0 ] && printf '%s' "$out1" | grep -q 'missing prerequisite: curl' && [ ! -s "$RECORD/start" ]; then
  ok "a missing prerequisite is refused before anything runs"
else
  bad "a missing prerequisite was not refused, or something ran" "exit=$rc1"$'\n'"$out1"
fi

# --- OPS-195 (PROPOSED for doc 07, #592): every missing prerequisite is named
# in one run, with the one install command for this OS, and nothing runs ------
release_debian="$WORK/os-release-debian"; printf 'NAME="Debian GNU/Linux"\nID=debian\n' > "$release_debian"
release_fedora="$WORK/os-release-fedora"; printf 'NAME="Rocky Linux"\nID="rocky"\nID_LIKE="rhel centos fedora"\n' > "$release_fedora"
no_build_tools="$(toolbin_without go)"; rm -f "$no_build_tools/openssl" "$no_build_tools/jq"
: > "$RECORD/start"
out_deb="$(INNSEGL_INSTALL_OS_RELEASE="$release_debian" run_install_server "$home1" "$no_build_tools" 2>&1)"; rc_deb=$?
if [ "$rc_deb" -ne 0 ] && [ ! -s "$RECORD/start" ] \
   && printf '%s' "$out_deb" | grep -q 'missing prerequisite: go' \
   && printf '%s' "$out_deb" | grep -q 'sudo apt-get install -y golang-go' \
   && printf '%s' "$out_deb" | grep -q 'missing prerequisite: openssl' \
   && printf '%s' "$out_deb" | grep -q 'sudo apt-get install -y openssl' \
   && printf '%s' "$out_deb" | grep -q 'missing prerequisite: jq' \
   && printf '%s' "$out_deb" | grep -q 'sudo apt-get install -y jq' \
   && ! printf '%s' "$out_deb" | grep -q -e 'brew ' -e 'dnf '; then
  ok "OPS-195: Go, openssl and jq missing on Debian are all named, each with its apt line, and nothing runs"
else
  bad "OPS-195: a missing Go, openssl or jq on Debian was not named with its apt line, or something ran" "exit=$rc_deb"$'\n'"$out_deb"
fi
out_fed="$(INNSEGL_INSTALL_OS_RELEASE="$release_fedora" run_install_server "$home1" "$no_build_tools" 2>&1)"; rc_fed=$?
if [ "$rc_fed" -ne 0 ] && printf '%s' "$out_fed" | grep -q 'sudo dnf install -y jq' \
   && printf '%s' "$out_fed" | grep -q 'sudo dnf install -y golang' \
   && ! printf '%s' "$out_fed" | grep -q 'apt-get'; then
  ok "OPS-195: a Fedora-like host gets dnf lines"
else
  bad "OPS-195: a Fedora-like host did not get dnf lines" "exit=$rc_fed"$'\n'"$out_fed"
fi
old_tools="$WORK/toolbin-old-git"; mkdir -p "$old_tools"
for f in "$TOOLBIN"/*; do ln -s "$f" "$old_tools/$(basename "$f")"; done
rm -f "$old_tools/git"; printf '#!/bin/sh\necho "git version 2.30.1"\n' > "$old_tools/git"; chmod +x "$old_tools/git"
out_git="$(INNSEGL_INSTALL_OS_RELEASE="$release_debian" run_install_server "$home1" "$old_tools" 2>&1)"; rc_git=$?
if [ "$rc_git" -ne 0 ] && printf '%s' "$out_git" | grep -q 'missing prerequisite: git 2.31 or later'; then
  ok "OPS-195: a git older than 2.31 is named"
else
  bad "OPS-195: a git older than 2.31 was accepted" "exit=$rc_git"$'\n'"$out_git"
fi

# --- the server install runs each step, writes no settings, and says how to connect
home2="$WORK/home-server"; mkdir -p "$home2"
: > "$RECORD/start"; : > "$RECORD/build"; : > "$RECORD/link"; : > "$RECORD/setup-link"
out2="$(run_install_server "$home2" "$TOOLBIN" "$home2/project" 2>&1)"; rc2=$?
if [ "$rc2" -eq 0 ] && [ -s "$RECORD/start" ] && [ -s "$RECORD/build" ] && [ -s "$RECORD/setup-link" ] \
   && grep -q "project" "$RECORD/link" && [ ! -L "$home2/.local/bin/innsegl-commit" ] \
   && [ ! -e "$home2/.claude" ] \
   && printf '%s' "$out2" | grep -q 'innsegl connect https://<core-name>:28095'; then
  ok "the server install brings the stack up, builds, links, puts no signer on PATH, writes no harness settings, and says how to connect"
else
  bad "the server install did not run every step, or wrote harness settings" "exit=$rc2"$'\n'"$out2"
fi

# --- --local-client names this machine's core and CA ------------------------
out3="$(run_install_server "$home2" "$TOOLBIN" --local-client 2>&1)"; rc3=$?
if [ "$rc3" -eq 0 ] && printf '%s' "$out3" | grep -q 'https://localhost:28095' \
   && printf '%s' "$out3" | grep -q 'gateway-ca.pem' && [ ! -e "$home2/.claude" ]; then
  ok "--local-client says how to connect this machine, and writes nothing for it"
else
  bad "--local-client did not say how to connect this machine" "exit=$rc3"$'\n'"$out3"
fi

# --- --dry-run runs none of the steps ----------------------------------------
home4="$WORK/home-dry"; mkdir -p "$home4"
: > "$RECORD/start"; : > "$RECORD/link"
out4="$(run_install_server "$home4" "$TOOLBIN" --dry-run "$home4/project" 2>&1)"; rc4=$?
if [ "$rc4" -eq 0 ] && [ ! -s "$RECORD/start" ] && [ ! -s "$RECORD/link" ] \
   && printf '%s' "$out4" | grep -q '(dry run) would run'; then
  ok "--dry-run prints the steps and runs none"
else
  bad "--dry-run ran a step" "exit=$rc4"$'\n'"$out4"
fi

# --- the settings flags moved to innsegl connect, and say so ----------------
for flag in --hardened --egress-control --pause --resume --managed-settings; do
  out5="$(run_install_server "$home4" "$TOOLBIN" "$flag" 2>&1)"; rc5=$?
  if [ "$rc5" -eq 2 ] && printf '%s' "$out5" | grep -q "moved to innsegl connect"; then
    ok "$flag is refused and names innsegl connect"
  else
    bad "$flag was not refused with a pointer to innsegl connect" "exit=$rc5"$'\n'"$out5"
  fi
done

# --- --uninstall removes an older install's innsegl-commit symlink ----------
# The retired signer's symlink is planted the way an older install left it:
# nothing installs it now, and --uninstall still cleans it up.
mkdir -p "$home2/.local/bin"
ln -sf /bin/true "$home2/.local/bin/innsegl-commit"
out6="$(run_install_server "$home2" "$TOOLBIN" --uninstall 2>&1)"; rc6=$?
if [ "$rc6" -eq 0 ] && [ ! -L "$home2/.local/bin/innsegl-commit" ] \
   && printf '%s' "$out6" | grep -q 'innsegl connect' && printf '%s' "$out6" | grep -q -- '--disconnect'; then
  ok "--uninstall removes an old innsegl-commit symlink and names innsegl connect --disconnect"
else
  bad "--uninstall did not remove the symlink, or named nothing for the settings" "exit=$rc6"$'\n'"$out6"
fi

# --- --uninstall-legacy touches only the OLD wiring -------------------------
home9="$WORK/home-legacy"; mkdir -p "$home9/.claude"
hook_path9="$ROOT/scripts/hooks/subagent-identity.sh"
cat > "$home9/.claude/settings.json" <<JSON
{
  "hooks": {
    "PreToolUse": [
      {"matcher": "*", "hooks": [{"type": "command", "command": "$hook_path9"}]},
      {"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/example/my-hook.sh"}]}
    ],
    "SessionStart": [
      {"hooks": [{"type": "command", "command": "$hook_path9"}]},
      {"hooks": [{"type": "command", "command": "/opt/example/session.sh"}]}
    ]
  },
  "otherUserSetting": true
}
JSON
cat > "$home9/.claude.json" <<'JSON'
{
  "mcpServers": {
    "innsegl": {"type": "http", "url": "http://127.0.0.1:28080/"},
    "other-server": {"type": "stdio", "command": "other-mcp"}
  }
}
JSON
out9="$(run_install_server "$home9" "$TOOLBIN" --uninstall-legacy)"; rc9=$?
if [ "$rc9" -eq 0 ] \
   && [ "$(check json-equal "$home9/.claude/settings.json" hooks.PreToolUse.0.hooks.0.command '"/opt/example/my-hook.sh"')" = ok ] \
   && [ "$(check json-equal "$home9/.claude/settings.json" 'hooks.PreToolUse' '[{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/example/my-hook.sh"}]}]')" = ok ] \
   && [ "$(check json-equal "$home9/.claude/settings.json" 'hooks.SessionStart' '[{"hooks": [{"type": "command", "command": "/opt/example/session.sh"}]}]')" = ok ] \
   && [ "$(check json-equal "$home9/.claude/settings.json" otherUserSetting true)" = ok ] \
   && [ "$(check json-absent "$home9/.claude.json" mcpServers.innsegl)" = ok ] \
   && [ "$(check json-equal "$home9/.claude.json" mcpServers.other-server '{"type": "stdio", "command": "other-mcp"}')" = ok ]; then
  ok "--uninstall-legacy removes only the six old hook entries and the innsegl MCP entry"
else
  bad "--uninstall-legacy touched more, or less, than the old wiring" "exit=$rc9"$'\n'"$out9"
fi

# --- OPS-252 (PROPOSED for doc 07, ADR-0102): the install hardens the host
# before the stack comes up, says so, and lists the published ports after ----
home_h="$WORK/home-harden"; mkdir -p "$home_h"
ORDER="$WORK/order"; : > "$ORDER"
ordered_stub() {
  local path="$WORK/ordered-$1.sh"
  printf '#!/bin/sh\nprintf '"'"'%%s %%s\\n'"'"' %s "$*" >> %s\nexit 0\n' "$1" "$(printf '%q' "$ORDER")" > "$path"
  chmod +x "$path"; printf '%s' "$path"
}
O_START="$(ordered_stub start)"; O_HARDEN="$(ordered_stub harden)"
out_h="$(HOME="$home_h" PATH="$TOOLBIN" INNSEGL_INSTALL_START_CMD="$O_START" INNSEGL_INSTALL_HARDEN_CMD="$O_HARDEN" \
  INNSEGL_INSTALL_LINK_CMD="$STUB_LINK" INNSEGL_INSTALL_SETUP_LINK_CMD="$STUB_SETUP_LINK" INNSEGL_BIN_PATH="$STUB_BIN" \
  "$BASH_BIN" "$INSTALL" 2>&1)"; rc_h=$?
if [ "$rc_h" -eq 0 ] && [ "$(sed -n 1p "$ORDER")" = "harden " ] && [ "$(sed -n 2p "$ORDER")" = "start " ] \
   && [ "$(sed -n 3p "$ORDER")" = "harden --ports" ] \
   && printf '%s' "$out_h" | grep -q 'hardening this host' && printf '%s' "$out_h" | grep -q -e '--no-harden'; then
  ok "OPS-252: the install hardens the host before the stack comes up, says so, and lists the published ports after"
else
  bad "OPS-252: the install did not harden the host first, or did not say so" "exit=$rc_h order=$(cat "$ORDER")"$'\n'"$out_h"
fi

: > "$ORDER"
out_n="$(HOME="$home_h" PATH="$TOOLBIN" INNSEGL_INSTALL_START_CMD="$O_START" INNSEGL_INSTALL_HARDEN_CMD="$O_HARDEN" \
  INNSEGL_INSTALL_LINK_CMD="$STUB_LINK" INNSEGL_INSTALL_SETUP_LINK_CMD="$STUB_SETUP_LINK" INNSEGL_BIN_PATH="$STUB_BIN" \
  "$BASH_BIN" "$INSTALL" --no-harden 2>&1)"; rc_n=$?
if [ "$rc_n" -eq 0 ] && ! grep -q '^harden $' "$ORDER" && grep -q '^start' "$ORDER" \
   && printf '%s' "$out_n" | grep -q 'not hardened'; then
  ok "OPS-252: --no-harden changes nothing on the host and says the host was not hardened"
else
  bad "OPS-252: --no-harden still hardened, or did not say it skipped" "exit=$rc_n order=$(cat "$ORDER")"$'\n'"$out_n"
fi

: > "$ORDER"
out_d="$(HOME="$home_h" PATH="$TOOLBIN" INNSEGL_INSTALL_START_CMD="$O_START" INNSEGL_INSTALL_HARDEN_CMD="$O_HARDEN" \
  INNSEGL_INSTALL_LINK_CMD="$STUB_LINK" INNSEGL_INSTALL_SETUP_LINK_CMD="$STUB_SETUP_LINK" INNSEGL_BIN_PATH="$STUB_BIN" \
  "$BASH_BIN" "$INSTALL" --dry-run 2>&1)"; rc_d=$?
if [ "$rc_d" -eq 0 ] && [ "$(cat "$ORDER")" = "harden --dry-run" ]; then
  ok "OPS-252: --dry-run asks the hardening step what it would change, and runs nothing else"
else
  bad "OPS-252: --dry-run ran more than the hardening step's own dry run" "exit=$rc_d order=$(cat "$ORDER")"$'\n'"$out_d"
fi

echo "install-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
