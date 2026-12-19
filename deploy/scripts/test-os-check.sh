#!/usr/bin/env bash
# test-os-check.sh - runs socrate-os-check.sh against stub commands (apt, systemctl, PostgreSQL,
# sshd, curl, wg), so its failure paths are exercised without a VPS. Run from the repository root:
#   bash deploy/scripts/test-os-check.sh
set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
STUB="$(mktemp -d)"
trap 'rm -rf "$STUB"' EXIT
PASS=0; FAILED=0

stub() { printf '#!/usr/bin/env bash\n%s\n' "$2" > "$STUB/$1"; chmod +x "$STUB/$1"; }

# A healthy host by default; each case changes one thing through the environment.
stub id          'case "$1" in -u) echo 0;; *) exit 1;; esac'
stub hostname    'echo testhost'
stub apt-get     '[ -n "${APT_FAIL:-}" ] && { echo "E: cannot simulate" >&2; exit 100; }; exit 0'
stub apt-mark    'exit 0'
stub apt-cache   'echo "  Installed: 16.15-1.pgdg24.04+1"'
stub pg_lsclusters 'echo "16 main 5432 online postgres /var/lib/postgresql/16/main /var/log/pg.log"'
stub runuser     'sql=""; while [ $# -gt 0 ]; do [ "$1" = -c ] && sql="$2"; shift; done
case "$sql" in
  *pg_database*) [ -n "${PG_FAIL:-}" ] && { echo "ERROR: query failed" >&2; exit 1; }; printf "%s\n" "${PG_ROWS-socrate|C.UTF-8||}";;
  *server_version*) echo "16.15 (Ubuntu)";;
esac'
stub systemctl   'all=0; for a in "$@"; do [ "$a" = --all ] && all=1; done
case "$1" in
  is-active) [ "$2" = --quiet ] && exit 3; case "$2" in wg-quick@*) echo inactive; exit 3;; esac; echo active;;
  list-units) case "$*" in *wg-quick@*) [ -n "${WG_UNIT:-}" ] && [ "$all" = 1 ] && echo "$WG_UNIT loaded inactive dead WireGuard";; esac;;
esac; exit 0'
stub sshd        'case "$1" in -T) echo "port 22";; esac; exit 0'
stub curl        'for a in "$@"; do [ "$a" = -w ] && { echo 200; exit 0; }; done; echo "{\"version\":\"test\"}"'
stub wg          'printf "%s" "${WG_IFACES-}"'

# check NAME ENV... -- run the script "after" with ENV, then each expectation:
#   +PATTERN must appear in the output, -PATTERN must not.
check() {
  local name="$1"; shift; local envs=()
  while [ "$1" != -- ]; do envs+=("$1"); shift; done; shift
  local out; out="$(env PATH="$STUB:/usr/bin:/bin" ${envs[@]+"${envs[@]}"} bash "$HERE/socrate-os-check.sh" after 2>&1)"
  local ok=1 e
  for e in "$@"; do
    case "$e" in
      +*) printf '%s\n' "$out" | grep -qE -- "${e#+}" || { ok=0; echo "    missing: ${e#+}"; } ;;
      -*) printf '%s\n' "$out" | grep -qE -- "${e#-}" && { ok=0; echo "    unexpected: ${e#-}"; } ;;
    esac
  done
  if [ "$ok" = 1 ]; then PASS=$((PASS + 1)); echo "ok   $name"; else FAILED=$((FAILED + 1)); echo "FAIL $name"; printf '%s\n' "$out" | sed 's/^/    | /'; fi
}

check "healthy stubs: services and a C.UTF-8 database pass" -- \
  "+ok +socrate active" "+ok +database socrate: collation C.UTF-8 has no version to check"

check "a failed apt simulation is a FAIL, not 'no pending update'" APT_FAIL=1 -- \
  "+FAIL +apt could not simulate the upgrade" "-no pending update"

check "a failed collation query is a FAIL, not a silent pass" PG_FAIL=1 -- \
  "+FAIL +the PostgreSQL collation query failed"

check "no recorded collation version but a libc one is flagged, not ok" "PG_ROWS=socrate|en_US.UTF-8||2.39" -- \
  "+!! +database socrate: collation en_US.UTF-8 has no recorded version" "-ok +database socrate"

check "a stopped wg-quick tunnel is a FAIL" WG_UNIT=wg-quick@wg0.service -- \
  "+FAIL +wg-quick@wg0.service is inactive"

check "no WireGuard interface reads 'none'" -- \
  "+WireGuard interfaces: none"

echo "$PASS passed, $FAILED failed"
[ "$FAILED" = 0 ]
