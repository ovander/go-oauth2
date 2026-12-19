# Upgrading the Socrate VPS from Ubuntu 22.04 to 24.04

Ubuntu 22.04's standard support ends in **April 2027**. This runbook moves a running Socrate VPS to
24.04 in place with `do-release-upgrade`: same server, same data and same addresses. It assumes
the layout of [`deploy/README.md`](README.md) and the release kit:
- PostgreSQL 16 from apt.postgresql.org (PGDG), which is how the kit installs it on 22.04;
- Caddy from its own repository;
- the static Socrate binaries;
- `/usr/local/sbin/socrate-backup.sh`.

`deploy/scripts/socrate-os-check.sh` does the checking. It is read-only: `before` tells whether
the host is ready, `after` whether everything came back. It prints `ok`, `--` (information),
`!!` (look at it) or `FAIL`, and exits 1 when anything failed. Run it on the VPS as root.

## What to expect

- **Time:** about an hour for the whole runbook, of which the upgrade itself takes 20–40 minutes.
- **Disruption:**
  - Socrate is down for a few minutes, while PostgreSQL and the services restart during the
    upgrade and during the reboot.
  - Applications already holding tokens keep working: they validate them against their cached
    JWKS.
  - Sign-ins and token refreshes fail until Socrate is back.
- **Not affected:**
  - The Socrate binaries and the console BFFs are static. The upgrade does not touch them, and
    nothing needs to be rebuilt or redeployed.
  - The env files in `/etc/socrate` stay as they are.
  - The Caddy sites stay as they are.
- **Needs attention:**
  1. **Package sources.** The upgrade turns the PGDG and Caddy repositories off; section 5 turns
     them back on.
  2. **The PostgreSQL collation version.** glibc moves from 2.35 to 2.39, so PostgreSQL asks for
     the indexes of databases with a libc collation (such as `en_US.UTF-8`) to be rebuilt.
     Section 6 covers it; databases created with `C` or `C.UTF-8` have nothing to do.
  3. **SSH.** 24.04 starts sshd through `ssh.socket`.
  4. **Anything else the host runs**, such as a legacy server (`socrate-legacy`), WireGuard or
     the apps tunnel user. The check lists what it finds.

**Rollback:** the provider snapshot taken in section 2. Restoring it returns the whole server to
its state before the upgrade, including the database. Anything written since then (sign-ins,
audit entries, admin changes) is lost, which is why the upgrade belongs in a quiet hour.

Commands marked **Mac** run on the workstation, the others on the VPS. `VPS` is your SSH target,
for example `you@socrate.example.com`.

## 1. A few days before

**Mac**: copy the check script to the VPS, from an up-to-date `go-oauth2` clone.

```bash
rsync -P go-oauth2/deploy/scripts/socrate-os-check.sh "$VPS":
ssh -t "$VPS"
```

**VPS**: run it.

```bash
sudo bash socrate-os-check.sh before
```

Fix every `FAIL` before going on, and run the check again:
- pending updates: `sudo apt update && sudo apt upgrade`, then `sudo reboot`;
- a pending reboot;
- under 3 GiB free on `/`;
- an invalid sshd configuration.

Then read the `!!` and `--` lines:
- **Third-party sources:** note the files listed; section 5 re-enables them.
- **Collation:** the PostgreSQL lines show each database's collation. With `C` or `C.UTF-8`,
  section 6 will have nothing to do.
- **Binaries:** a dynamically linked `socrate-legacy` depends on system libraries. Find out what
  it runs on, and how to restart or rebuild it, before the upgrade.
- **SSH port:** a port other than 22 must stay allowed by ufw. Make sure you can reach the
  provider's web console, which is the way back in if SSH does not come up.

## 2. On the day, just before

**VPS**: take a database dump and keep a copy of the package sources.

```bash
sudo /usr/local/sbin/socrate-backup.sh | tail -1
sudo cp -a /etc/apt/sources.list.d ~/sources.list.d-jammy
f=$(sudo sh -c 'ls -1t /var/backups/socrate/socrate-*.sql.gz | head -1') && sudo cp "$f" ~/ && sudo chown "$USER" ~/"$(basename "$f")"
```

**Mac**: copy the dump off the server.

```bash
rsync -P "$VPS":'socrate-*.sql.gz' .
```

**Provider panel**: take a **snapshot** of the server and wait until it is complete. This is the
rollback.

## 3. Upgrade

**VPS**:

```bash
sudo do-release-upgrade
```

When it runs over SSH, the upgrader asks to continue and starts a second sshd on port 1022 as a
fallback. That fallback is only reachable if ufw allows it. If it is not allowed, the provider's
web console is the fallback instead. If the connection drops, reconnect and resume the session
with `sudo screen -r` (the upgrader runs inside `screen`).

Answers to its questions:

| Question | Answer |
|---|---|
| Third-party sources disabled | Continue; section 5 re-enables them. |
| Start the upgrade | `y`, after reading the summary. |
| Restart services during package upgrades without asking | Yes. |
| A configuration file you changed (`sshd_config`, `journald.conf`, ...) | **Keep the local version** (the default, `N`). |
| Remove obsolete packages | Press `d` to see the list. Answer **`N`** if it names `caddy`, `postgresql-16` or anything else the host serves; tidy up later (section 7). |
| Restart now | `y`. |

## 4. After the reboot

**VPS**: reconnect after a minute or two, then check the release and the services.

```bash
lsb_release -ds
systemctl is-active postgresql caddy socrate socrate-admin-bff socrate-monitoring-bff
```

You should see `Ubuntu 24.04.x LTS`, then `active` five times.

## 5. Re-enable the PGDG and Caddy sources

The upgrader comments out each third-party entry and appends `# disabled on upgrade to noble`.
List them:

```bash
grep -rn "disabled on upgrade" /etc/apt/sources.list.d/
```

In each file listed:
- remove the leading `# ` and the trailing `# disabled on upgrade to noble`;
- for PGDG only, change the suite from `jammy-pgdg` to `noble-pgdg`. Caddy's `any-version` stays
  as it is.

`~/sources.list.d-jammy` holds the files as they were before the upgrade. For example:

```bash
sudo nano /etc/apt/sources.list.d/pgdg.list
sudo nano /etc/apt/sources.list.d/caddy-stable.list
```

Each should end up with one active line such as:

```
deb [signed-by=/etc/apt/keyrings/pgdg.asc] https://apt.postgresql.org/pub/repos/apt noble-pgdg main
deb [signed-by=/etc/apt/keyrings/caddy-stable.asc] https://dl.cloudsmith.io/public/caddy/stable/deb/debian any-version main
```

Then update:

```bash
sudo apt update
sudo apt upgrade
```

`apt update` must not report a missing key or repository. The upgrade may move `postgresql-16`
to PGDG's build, which restarts PostgreSQL for a moment.

## 6. PostgreSQL collation

**VPS**: run the check. Any database whose collation version changed shows up as a `FAIL`.

```bash
sudo bash socrate-os-check.sh after
```

For those databases, rebuild their indexes and record the new version. This takes seconds on
Socrate's database, and the tables are only locked while it runs:

```bash
for db in $(sudo -u postgres psql -XtAc "SELECT datname FROM pg_database WHERE datallowconn AND datcollversion <> pg_database_collation_actual_version(oid)"); do sudo -u postgres psql -X -d "$db" -c "REINDEX DATABASE \"$db\"" -c "ALTER DATABASE \"$db\" REFRESH COLLATION VERSION"; done
```

Each database prints a collation-version warning, `REINDEX`, then
`changing version from 2.35 to 2.39` and `ALTER DATABASE`.
Nothing is printed when no database needed it.

A database the check reports with **no recorded version** (`!!`, usually one carried over from a
PostgreSQL older than 15) cannot be refreshed: PostgreSQL refuses it. Rebuild its indexes once,
replacing `<db>` with its name:

```bash
sudo -u postgres psql -X -d <db> -c 'REINDEX DATABASE <db>'
```

## 7. Check

**VPS**:

```bash
sudo bash socrate-os-check.sh after
```

It should end with `No FAIL.` It covers:
- the release, pending updates and package sources;
- PostgreSQL and its collations;
- every service, including `socrate-legacy` and WireGuard when present;
- the static binaries, sshd and ufw;
- Socrate's readiness, and the public discovery, consoles and legacy discovery.

**Mac**: confirm the versions served are unchanged, with the commands of section 4 of the release
kit's `RUNBOOK-<tag>.md`. The `build_time` must be the same as before the upgrade, since the
binary was not replaced.

Also check:
- **Admin console:** sign in, and confirm the dashboard shows the server healthy.
- **Apps on a separate VPS** (if a user `apps-tunnel` exists here): on that VPS,
  `systemctl status socrate-admin-tunnel` shows the tunnel connected again
  ([multi-app §6.7](../docs/DEPLOYMENT-VPS-MULTI-APP.md#67-apps-on-a-separate-vps)).
- **SSH:** open a **new** SSH session before closing the current one.

## 8. Tidy up (a few days later)

- **Unused packages:** `sudo apt autoremove` removes the packages the upgrade left behind. Read
  its list first.
- **Leftover copies:** remove `~/sources.list.d-jammy` and the dump copied to your home.
- **The snapshot:** delete it once the server has run normally for a week.

## Rolling back

If the server does not come back, or Socrate cannot be made healthy:
1. Restore the snapshot in the provider panel.
2. When it is up again, run `sudo bash socrate-os-check.sh before` to confirm the 22.04 state.
3. If the snapshot cannot be restored, the dump copied to the Mac in section 2 is the last
   resort.
