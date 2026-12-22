#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/env-set.sh, driven against scratch settings files (#770).
#
# Each case changes one thing. A script that rewrote a file it had nothing to
# change in, or moved a line, fails here.
set -uo pipefail

SET="${INNSEGL_ENV_SET:-$(cd "$(dirname "$0")" && pwd)/env-set.sh}"
pass=0
fail=0
ok()  { pass=$((pass + 1)); echo "  ok    $1"; }
bad() { fail=$((fail + 1)); echo "  FAIL  $1" >&2; [ -z "${2-}" ] || printf '%s\n' "$2" | sed 's/^/        | /' >&2; }

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
f="$WORK/.env"
# The file's identity: a rewrite, even with the same bytes, is another file.
ident() { ls -i "$1" | awk '{print $1}'; }

printf 'A=1\nKEY=old\nB=2\n' > "$f"
out="$("$SET" "$f" KEY new 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$f")" = "$(printf 'A=1\nKEY=new\nB=2')" ]; then
  ok "a changed value is written where the line was; no line moves"
else
  bad "a changed value was not replaced in place (rc=$rc)" "$out
$(cat "$f")"
fi

before="$(ident "$f")"; sum="$(cksum < "$f")"
out="$("$SET" "$f" KEY new 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(ident "$f")" = "$before" ] && [ "$(cksum < "$f")" = "$sum" ]; then
  ok "the value it already has leaves the file untouched: the same file, the same bytes"
else
  bad "setting the same value rewrote the file (rc=$rc)" "$out"
fi

printf 'A=1\nB=2\n' > "$f"
out="$("$SET" "$f" KEY v 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$f")" = "$(printf 'A=1\nB=2\nKEY=v')" ]; then
  ok "a key the file does not have is added at the end"
else
  bad "a missing key was not appended (rc=$rc)" "$out
$(cat "$f")"
fi

printf 'A=1\nB=2' > "$f"
out="$("$SET" "$f" KEY v 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$f")" = "$(printf 'A=1\nB=2\nKEY=v')" ]; then
  ok "a file whose last line has no newline keeps that line whole"
else
  bad "the last line was joined to the new one (rc=$rc)" "$(cat "$f")"
fi

rm -f "$f"
out="$("$SET" "$f" KEY v 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$f")" = "KEY=v" ]; then
  ok "a file that is not there is made"
else
  bad "a missing file was not made (rc=$rc)" "$out"
fi

printf 'KEY=a\nA=1\nKEY=b\n#KEY=c\nKEYS=d\n' > "$f"
out="$("$SET" "$f" KEY z 2>&1)"; rc=$?
if [ "$rc" -eq 0 ] && [ "$(cat "$f")" = "$(printf 'KEY=z\nA=1\n#KEY=c\nKEYS=d')" ]; then
  ok "a key set twice becomes one line, at the first; a comment and a longer name are left alone"
else
  bad "a doubled key was not made one (rc=$rc)" "$(cat "$f")"
fi

printf 'A=1\nKEY=old\n' > "$f"; chmod 600 "$f"
"$SET" "$f" KEY 'sp iffe://x/y&z|\1' >/dev/null 2>&1; rc=$?
mode="$(ls -l "$f" | cut -c1-10)"
if [ "$rc" -eq 0 ] && [ "$(sed -n 2p "$f")" = 'KEY=sp iffe://x/y&z|\1' ] && [ "$mode" = "-rw-------" ]; then
  ok "a value is written as given, whatever characters it holds, and the file keeps its mode"
else
  bad "a value with special characters was changed, or the mode was (rc=$rc mode=$mode)" "$(cat "$f")"
fi

"$SET" "$f" 'bad key' v >/dev/null 2>&1; rc=$?
if [ "$rc" -eq 2 ]; then ok "a name that is not a setting's name is a usage error"; else bad "a bad name was accepted (rc=$rc)"; fi
"$SET" "$f" >/dev/null 2>&1; rc=$?
if [ "$rc" -eq 2 ]; then ok "too few arguments is a usage error"; else bad "too few arguments was accepted (rc=$rc)"; fi

echo
echo "env-set-selftest: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
