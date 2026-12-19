#!/usr/bin/env bash
# socrate-os-check.sh - read-only checks around an Ubuntu release upgrade of the Socrate VPS
# (22.04 -> 24.04, deploy/UPGRADE-UBUNTU-24.04.md). It changes nothing.
#
#   sudo bash socrate-os-check.sh before    # on 22.04: is the host ready to upgrade?
#   sudo bash socrate-os-check.sh after     # on 24.04: did everything come back?
#
# Each line is "ok", "--" (information), "!!" (look at it) or "FAIL". The exit status is 1 when
# at least one FAIL was printed, 0 otherwise. Host names: OP_HOST, ADMIN_HOST and MON_HOST, as for
# socrate-vps-install.sh.
set -u

PHASE="${1:-}"
case "$PHASE" in before|after) ;; *) echo "usage: sudo bash $0 before|after" >&2; exit 2;; esac
[ "$(id -u)" = 0 ] || { echo "run as root (sudo): it reads the PostgreSQL catalog and sshd's configuration" >&2; exit 2; }

OP_HOST="${OP_HOST:-socrate.vandermoten.eu}"
ADMIN_HOST="${ADMIN_HOST:-admin.socrate.vandermoten.eu}"
MON_HOST="${MON_HOST:-monitor.socrate.vandermoten.eu}"
OP_PORT="${OP_PORT:-8080}"
SERVICES="postgresql caddy socrate socrate-admin-bff socrate-monitoring-bff"

FAILS=0
ok()   { printf '  ok    %s\n' "$*"; }
info() { printf '  --    %s\n' "$*"; }
warn() { printf '  !!    %s\n' "$*"; }
fail() { printf '  FAIL  %s\n' "$*"; FAILS=$((FAILS + 1)); }
step() { printf '\n== %s\n' "$*"; }
has()  { command -v "$1" >/dev/null 2>&1; }
unit_exists() { systemctl list-unit-files --no-legend "$1.service" 2>/dev/null | grep -q .; }
pg_q() { runuser -u postgres -- psql -X -q -t -A -F '|' -v ON_ERROR_STOP=1 -c "$1" "${2:-postgres}" 2>/dev/null; }

. /etc/os-release
step "host ($PHASE)"
info "$(hostname): $PRETTY_NAME, kernel $(uname -r)"
case "$PHASE:$VERSION_ID" in
  before:22.04) ok "Ubuntu 22.04: the upgrade goes to 24.04" ;;
  before:24.04) warn "already Ubuntu 24.04: run 'after' instead" ;;
  after:24.04)  ok "Ubuntu 24.04" ;;
  *)            fail "unexpected release $VERSION_ID for phase '$PHASE'" ;;
esac
if [ -f /var/run/reboot-required ]; then
  fail "a reboot is pending (/var/run/reboot-required): reboot, then run this again"
else
  ok "no reboot pending"
fi

step "packages"
if ! sim="$(apt-get -s -o Debug::NoLocking=1 upgrade 2>&1)"; then
  fail "apt could not simulate the upgrade: $(printf '%s\n' "$sim" | grep -m1 '^E:')"
  pending=error
else
  pending="$(printf '%s\n' "$sim" | grep -c '^Inst ')" || true
fi
if [ "$pending" = error ]; then
  :
elif [ "$pending" = 0 ]; then
  ok "no pending update"
elif [ "$PHASE" = before ]; then
  fail "$pending pending updates: 'sudo apt update && sudo apt upgrade' and reboot before the release upgrade"
else
  warn "$pending pending updates: 'sudo apt update && sudo apt upgrade'"
fi
held="$(apt-mark showhold 2>/dev/null | tr '\n' ' ')"
[ -z "${held// }" ] && ok "no held package" || warn "held packages: $held (the upgrade may stop on them)"
if [ "$PHASE" = before ]; then
  prompt="$(awk -F= '$1=="Prompt"{print $2}' /etc/update-manager/release-upgrades 2>/dev/null)"
  [ "$prompt" = lts ] && ok "release-upgrades Prompt=lts" || warn "release-upgrades Prompt='${prompt:-?}': set Prompt=lts in /etc/update-manager/release-upgrades"
fi

step "disk"
avail_k="$(df -Pk / | awk 'NR==2{print $4}')"
avail_g=$((avail_k / 1048576))
if [ "$avail_k" -ge $((5 * 1048576)) ]; then ok "/ has ${avail_g} GiB free"
elif [ "$avail_k" -ge $((3 * 1048576)) ]; then warn "/ has ${avail_g} GiB free: 5 GiB is safer (remove old bundles in ~)"
else fail "/ has ${avail_g} GiB free: the upgrade needs about 3 GiB; free space first"; fi
if [ "$(df -P /boot | awk 'NR==2{print $6}')" = /boot ]; then
  boot_k="$(df -Pk /boot | awk 'NR==2{print $4}')"
  [ "$boot_k" -ge 204800 ] && ok "/boot has $((boot_k / 1024)) MiB free" || fail "/boot has $((boot_k / 1024)) MiB free: remove old kernels (sudo apt autoremove)"
fi

step "third-party package sources"
found=0
for f in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  [ -f "$f" ] || continue
  case "$(basename "$f")" in ubuntu.sources) continue;; esac
  found=1
  active="$(grep -E '^[[:space:]]*(deb|URIs:|Suites:)' "$f" | tr -s ' ' | tr '\n' ' ')"
  disabled="$(grep -c 'disabled on upgrade' "$f")" || true
  if [ "${disabled:-0}" -gt 0 ]; then
    if [ "$PHASE" = after ]; then fail "$f: disabled by the upgrade, re-enable it (runbook section 5)"; else warn "$f: holds entries disabled by an earlier upgrade"; fi
  elif [ -n "${active// }" ]; then
    if [ "$PHASE" = after ] && printf '%s\n' "$active" | grep -q jammy; then
      fail "$f still names jammy: $active"
    else
      info "$(basename "$f"): $active"
    fi
  else
    info "$(basename "$f"): no active entry"
  fi
done
[ "$found" = 1 ] || info "none"
[ "$PHASE" = before ] && [ "$found" = 1 ] && info "the upgrade turns these off; section 5 of the runbook turns them back on"

step "PostgreSQL"
if has pg_lsclusters; then
  clusters="$(pg_lsclusters -h 2>/dev/null)"
  printf '%s\n' "$clusters" | while read -r ver name port status _; do
    [ -n "$ver" ] && info "cluster $ver/$name on $port: $status"
  done
  if printf '%s\n' "$clusters" | grep -qE '^16 +[^ ]+ +5432 +online'; then
    ok "PostgreSQL 16 answers on 5432 ($(pg_q 'SHOW server_version' | cut -d' ' -f1))"
    cand="$(apt-cache policy postgresql-16 2>/dev/null | awk '/Installed:/{print $2}')"
    info "postgresql-16 package $cand$(case "$cand" in *pgdg*) echo ' (from apt.postgresql.org)';; esac)"
    if ! rows="$(pg_q "SELECT datname, datcollate, coalesce(datcollversion, ''), coalesce(pg_database_collation_actual_version(oid), '') FROM pg_database WHERE datallowconn ORDER BY datname")"; then
      fail "the PostgreSQL collation query failed: run it by hand (sudo -u postgres psql) to see why"
      rows=""
    fi
    while IFS='|' read -r db collate recorded actual; do
      [ -n "$db" ] || continue
      if [ -z "$actual" ]; then
        ok "database $db: collation $collate has no version to check"
      elif [ -z "$recorded" ]; then
        warn "database $db: collation $collate has no recorded version ($actual installed): PostgreSQL cannot track it, reindex it once after the upgrade (runbook section 6)"
      elif [ "$recorded" = "$actual" ]; then
        ok "database $db: collation $collate, version $recorded"
      elif [ "$PHASE" = after ]; then
        fail "database $db: collation $collate was recorded at $recorded, the system now has $actual: reindex and refresh it (runbook section 6)"
      else
        warn "database $db: collation version $recorded recorded, $actual installed"
      fi
    done <<EOF
$rows
EOF
  else
    fail "no PostgreSQL 16 cluster online on 5432 (pg_lsclusters)"
  fi
else
  fail "pg_lsclusters not found: is PostgreSQL installed?"
fi

step "services"
for s in $SERVICES; do
  st="$(systemctl is-active "$s" 2>/dev/null)" || true
  [ "$st" = active ] && ok "$s active" || fail "$s is ${st:-unknown}"
done
if unit_exists socrate-legacy; then
  st="$(systemctl is-active socrate-legacy 2>/dev/null)" || true
  [ "$st" = active ] && ok "socrate-legacy active" || fail "socrate-legacy is ${st:-unknown}"
fi
for u in $(systemctl list-units --all --no-legend --plain 'wg-quick@*' 2>/dev/null | awk '{print $1}'); do
  st="$(systemctl is-active "$u" 2>/dev/null)" || true
  [ "$st" = active ] && ok "$u active" || fail "$u is ${st:-unknown}"
done
has wg && info "WireGuard interfaces: $(wg show interfaces 2>/dev/null | tr -s ' ' | sed 's/^$/none/')"
failed="$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | tr '\n' ' ')"
[ -z "${failed// }" ] && ok "no failed unit" || warn "failed units: $failed"

step "binaries"
for u in socrate socrate-admin-bff socrate-monitoring-bff socrate-legacy; do
  unit_exists "$u" || continue
  bin="$(systemctl show -p ExecStart --value "$u" 2>/dev/null | sed -n 's/.*path=\([^ ;]*\).*/\1/p' | head -1)"
  [ -n "$bin" ] && [ -x "$bin" ] || { warn "$u: cannot find its binary ($bin)"; continue; }
  if ldd "$bin" >/dev/null 2>&1; then
    libs="$(ldd "$bin" 2>/dev/null | grep -c '=>')" || true
    if [ "$u" = socrate-legacy ]; then
      warn "$u: $bin is dynamically linked ($libs libraries): test it after the upgrade"
    else
      warn "$u: $bin is dynamically linked ($libs libraries)"
    fi
  else
    ok "$u: $bin is static, the upgrade does not touch it"
  fi
done

step "SSH and firewall"
if sshd -t 2>/dev/null; then ok "sshd configuration valid"; else fail "sshd -t reports an error: fix it before anything else"; fi
ports="$(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' | sort -u | tr '\n' ' ')"
info "sshd listens on port(s): ${ports:-?}"
if [ "$PHASE" = after ]; then
  if systemctl is-active --quiet ssh.socket 2>/dev/null; then
    info "ssh.socket active (24.04 socket activation): after changing Port, run 'systemctl daemon-reload && systemctl restart ssh.socket'"
  fi
fi
id apps-tunnel >/dev/null 2>&1 && info "user apps-tunnel exists: check the apps VPS's tunnel after the upgrade (socrate-admin-tunnel.service there)"
if has ufw; then
  ufw_st="$(ufw status 2>/dev/null)"
  if printf '%s\n' "$ufw_st" | grep -q '^Status: active'; then
    info "ufw active: $(printf '%s\n' "$ufw_st" | awk 'NR>4 && $2=="ALLOW"{print $1}' | sort -u | tr '\n' ' ')"
    for p in $ports; do
      printf '%s\n' "$ufw_st" | grep -qE "^($p(/tcp)?|OpenSSH) +ALLOW" && ok "ufw allows SSH port $p" || warn "ufw has no rule for SSH port $p"
    done
  else
    info "ufw inactive"
  fi
fi

step "Socrate"
code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 "http://127.0.0.1:$OP_PORT/health/readiness")" || true
[ "$code" = 200 ] && ok "readiness 200" || fail "readiness answered ${code:-nothing}"
ver="$(curl -s --max-time 5 "http://127.0.0.1:$OP_PORT/version")" || true
[ -n "$ver" ] && info "version: $ver"
last="$(ls -1t /var/backups/socrate/socrate-*.sql.gz 2>/dev/null | head -1)"
if [ -n "$last" ]; then
  age_h=$(( ($(date +%s) - $(stat -c %Y "$last")) / 3600 ))
  info "latest database dump: $last (${age_h} h old)"
else
  warn "no database dump in /var/backups/socrate"
fi
check_url() { # name expected url
  local c; c="$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$3")" || true
  [ "$c" = "$2" ] && ok "$1 ($c)" || fail "$1 answered ${c:-nothing}, expected $2"
}
check_url "issuer discovery" 200 "https://$OP_HOST/.well-known/openid-configuration"
check_url "admin console" 200 "https://$ADMIN_HOST/"
check_url "monitoring console" 200 "https://$MON_HOST/"
unit_exists socrate-legacy && check_url "legacy discovery on golfperformance.fr" 200 "https://golfperformance.fr/.well-known/openid-configuration"

printf '\n'
if [ "$FAILS" -gt 0 ]; then
  printf '%s FAIL line(s): see above.\n' "$FAILS"
  exit 1
fi
printf 'No FAIL. Read the !! lines, if any.\n'
