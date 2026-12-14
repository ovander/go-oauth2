#!/usr/bin/env bash
# test-vps-install.sh - run socrate-vps-install.sh's preflight against fixture bundles. The
# installer stops in its preflight here (the fixture host has no /etc/socrate env files), so
# nothing is installed: the test only checks what the preflight accepts and refuses.
# Needs root (the installer checks it): run as root, or with passwordless sudo, as on CI runners.
#
#   bash deploy/release-kit/test-vps-install.sh
set -euo pipefail

KIT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# On a host prepared for Socrate, the installer would go past its preflight and install the
# fixture files: run this test only where /etc/socrate does not exist (CI runners, a laptop).
if [ -e /etc/socrate ]; then
  echo "refusing to run: /etc/socrate exists, so the installer would install the fixture bundle" >&2
  exit 1
fi
SUDO=""; [ "$(id -u)" = 0 ] || SUDO="sudo"
T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
fails=0
pass() { printf '  [ok] %s\n' "$*"; }
fail() { printf '  [FAIL] %s\n' "$*"; fails=$((fails + 1)); }

# bundle DIR: a fixture bundle with the release layout and its SHA256SUMS, as socrate-release.sh
# writes them.
bundle() {
  mkdir -p "$1/bin" "$1/www/admin/dist/assets" "$1/www/monitoring/dist/assets" "$1/systemd"
  for b in socrate socrate-seed socrate-admin-bff socrate-monitoring-bff; do echo "$b" > "$1/bin/$b"; done
  for a in admin monitoring; do
    echo "<html>$a</html>" > "$1/www/$a/dist/index.html"
    echo "new $a" > "$1/www/$a/dist/assets/index-new.js"
  done
  for u in socrate socrate-admin-bff socrate-monitoring-bff; do echo "[Unit]" > "$1/systemd/$u.service"; done
  echo "Socrate suite release bundle - fixture" > "$1/MANIFEST"
  (cd "$1" && find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort \
    | while IFS= read -r f; do sha256sum "$f"; done > SHA256SUMS)
}

run() { # BUNDLE -> output in $T/out, exit code in $rc
  rc=0
  $SUDO bash "$KIT_DIR/socrate-vps-install.sh" "$1" > "$T/out" 2>&1 || rc=$?
}

echo "== a clean bundle passes the checksum checks"
bundle "$T/clean"
run "$T/clean"
# Verified, then stopped by the next preflight check (no env files here), before installing.
if [ "$rc" != 0 ] && grep -q 'bundle verified' "$T/out" && ! grep -q 'not listed in SHA256SUMS' "$T/out" \
   && grep -q '/etc/socrate/socrate.env missing' "$T/out"; then
  pass "clean bundle verified, stopped in the preflight"
else fail "clean bundle not verified:"; sed 's/^/    /' "$T/out"; fi

echo "== files left over from an older bundle unpacked in the same place are refused"
bundle "$T/stale"
echo "old admin" > "$T/stale/www/admin/dist/assets/index-old.js"
echo "old monitoring" > "$T/stale/www/monitoring/dist/assets/index-old.js"
run "$T/stale"
if [ "$rc" != 0 ] && grep -q '2 file(s) in .* are not listed in SHA256SUMS' "$T/out" \
   && grep -q 'www/admin/dist/assets/index-old.js' "$T/out" && ! grep -q 'bundle verified' "$T/out"; then
  pass "stale files refused, named, before anything is verified as installable"
else fail "stale files not refused (exit $rc):"; sed 's/^/    /' "$T/out"; fi

echo "== a leftover file named SHA256SUMS below the bundle root is refused too"
bundle "$T/nested"
echo "old checksums" > "$T/nested/www/admin/dist/SHA256SUMS"
run "$T/nested"
if [ "$rc" != 0 ] && grep -q 'not listed in SHA256SUMS' "$T/out" && grep -q 'www/admin/dist/SHA256SUMS' "$T/out"; then
  pass "nested SHA256SUMS refused"
else fail "nested SHA256SUMS not refused (exit $rc):"; sed 's/^/    /' "$T/out"; fi

echo "== an unlisted symlink is refused (cp -r would install it as a link)"
bundle "$T/link"
ln -s /etc/passwd "$T/link/www/admin/dist/assets/old.js"
run "$T/link"
if [ "$rc" != 0 ] && grep -q 'not listed in SHA256SUMS' "$T/out" && grep -q 'www/admin/dist/assets/old.js' "$T/out"; then
  pass "unlisted symlink refused"
else fail "unlisted symlink not refused (exit $rc):"; sed 's/^/    /' "$T/out"; fi

echo "== a modified file is still refused by the checksums"
bundle "$T/tampered"
echo "tampered" > "$T/tampered/bin/socrate"
run "$T/tampered"
if [ "$rc" != 0 ] && grep -q 'bundle checksum mismatch' "$T/out"; then pass "checksum mismatch refused"
else fail "checksum mismatch not refused (exit $rc):"; sed 's/^/    /' "$T/out"; fi

echo
if [ "$fails" = 0 ]; then echo "all installer preflight tests passed"; else echo "$fails test(s) failed"; exit 1; fi
