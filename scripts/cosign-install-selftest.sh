#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# scripts/cosign-install.sh, watched failing before it existed (ADR-0087
# decision 7).
#
# WHY THIS EXISTS. The verifying tool decides which images a host runs. It is
# installed from one pin, scripts/cosign.pin, and a file that does not match
# the pin must never be left where something could run it.
#
# WHAT IS STUBBED. `curl` and `uname` are fakes on PATH; the "release" is a
# file in this test's temp directory, and the pin is a throwaway one holding
# that file's real checksum. No network.
#
# CASES
#   1. the pinned file for this platform   -> installed, executable
#   2. it is there already and matches     -> nothing is downloaded
#   3. the download does not match the pin -> refused, nothing left behind
#   4. a file there that does not match    -> replaced by the pinned one
#   5. a platform the pin does not name    -> refused, nothing downloaded
#   6. the download fails                  -> refused, nothing left behind
#   7. no destination                      -> usage, exit 2
#
# USAGE
#   scripts/cosign-install-selftest.sh

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "$0")/.." && pwd -P)"
INSTALL="$ROOT/scripts/cosign-install.sh"

pass=0
fail=0
ok()  { pass=$((pass + 1)); printf '  ok    %s\n' "$1"; }
bad() { fail=$((fail + 1)); printf '  FAIL  %s\n' "$1"; [ -n "${2:-}" ] && printf '        %s\n' "$2" >&2; return 0; }

if [ ! -x "$INSTALL" ]; then
  echo "cosign-install-selftest: $INSTALL is missing or not executable" >&2
  exit 1
fi

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$TMP/bin" "$TMP/release"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

printf 'the pinned tool\n' > "$TMP/release/cosign-linux-amd64"
printf 'something else\n' > "$TMP/release/other"
good="$(sha256_of "$TMP/release/cosign-linux-amd64")"

cat > "$TMP/pin" <<PIN
COSIGN_VERSION=9.9.9
COSIGN_SHA256_linux_amd64=$good
PIN

# curl -fsSL -o <out> <url>: serves SERVE, records the URL, fails on CURL_RC.
cat > "$TMP/bin/curl" <<'SH'
#!/usr/bin/env bash
out=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
echo "$url" >> "$CALLS"
[ "${CURL_RC:-0}" = 0 ] || exit "$CURL_RC"
cp "$SERVE" "$out"
SH
cat > "$TMP/bin/uname" <<'SH'
#!/usr/bin/env bash
case "$1" in
  -s) echo "${FAKE_OS:-Linux}" ;;
  -m) echo "${FAKE_ARCH:-x86_64}" ;;
esac
SH
chmod +x "$TMP/bin/"*

export CALLS="$TMP/calls"
export SERVE="$TMP/release/cosign-linux-amd64"
export INNSEGL_COSIGN_PIN="$TMP/pin"
dest="$TMP/tools/cosign"

run() {  # run <args...>: sets rc and out
  : > "$CALLS"
  out="$(PATH="$TMP/bin:$PATH" "$INSTALL" "$@" 2>&1)"
  rc=$?
}

run "$dest"
if [ "$rc" = 0 ] && [ -x "$dest" ] && [ "$(sha256_of "$dest")" = "$good" ] &&
  grep -q '/v9.9.9/cosign-linux-amd64$' "$CALLS"; then
  ok "1. the pinned file for this platform is installed"
else
  bad "1. the pinned file for this platform is installed" "rc=$rc $out $(cat "$CALLS")"
fi

run "$dest"
if [ "$rc" = 0 ] && [ ! -s "$CALLS" ]; then
  ok "2. a matching file is kept and nothing is downloaded"
else
  bad "2. a matching file is kept and nothing is downloaded" "rc=$rc $out"
fi

rm -f "$dest"
SERVE="$TMP/release/other" run "$dest"
if [ "$rc" = 1 ] && [ -z "$(ls -A "$TMP/tools")" ] && printf '%s' "$out" | grep -q 'does not match'; then
  ok "3. a download that does not match the pin is refused and removed"
else
  bad "3. a download that does not match the pin is refused and removed" "rc=$rc $out $(ls -A "$TMP/tools")"
fi

cp "$TMP/release/other" "$dest"; chmod +x "$dest"
run "$dest"
if [ "$rc" = 0 ] && [ "$(sha256_of "$dest")" = "$good" ] && [ -s "$CALLS" ]; then
  ok "4. a file that does not match is replaced by the pinned one"
else
  bad "4. a file that does not match is replaced by the pinned one" "rc=$rc $out"
fi

rm -f "$dest"
FAKE_ARCH=riscv64 run "$dest"
if [ "$rc" = 1 ] && [ ! -s "$CALLS" ] && [ ! -e "$dest" ] && printf '%s' "$out" | grep -q 'linux_riscv64'; then
  ok "5. a platform the pin does not name is refused"
else
  bad "5. a platform the pin does not name is refused" "rc=$rc $out"
fi

CURL_RC=22 run "$dest"
if [ "$rc" = 1 ] && [ -z "$(ls -A "$TMP/tools")" ]; then
  ok "6. a failed download is refused and leaves nothing"
else
  bad "6. a failed download is refused and leaves nothing" "rc=$rc $out"
fi

run
if [ "$rc" = 2 ]; then
  ok "7. no destination is a usage error"
else
  bad "7. no destination is a usage error" "rc=$rc $out"
fi

echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
