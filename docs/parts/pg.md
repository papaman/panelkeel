# PostgreSQL

PostgreSQL from the distribution, on the same server, beside MariaDB. Tested with 16 on Ubuntu 24.04; needs 14 or newer.

## What works

- **UAPI `Postgresql`**, all 14 functions: databases, users, passwords, all privileges or none, `update_privileges`, restrictions.
- **API 1**: `rename_postgresql_database`, `rename_postgresql_user`, `set_postgresql_password`. `list_databases` and `list_database_users` name both servers' databases.
- All users of a database share everything in it, also tables that another of them makes later. Extensions that PostgreSQL trusts can be added by the customer.
- Browse, import and export in Adminer, see [db](db.md).
- Suspending an account locks its users and ends their connections. Removing it removes its databases and users. [Backups](backup.md) have both.
- The package's database limit counts each type on its own, as documented.

## What does not

- No access from other computers, no version upgrades, no taking over of databases that the panel did not create.
- **Every database user can read the names of all databases and users on the server**, though nothing inside them. PostgreSQL has no setting against it.
- A dump that sets owners (`ALTER … OWNER TO`) prints errors for those lines when a customer loads it. The rest is loaded. `pg_dump --no-owner` avoids it.
- Not tested: `deploy/setup/45-pg.sh`, which needs systemd.

## Files

| File | Purpose |
|---|---|
| `/run/postgresql` | How the broker connects. `PANELKEEL_PG_SOCKET` and `PANELKEEL_PG_PORT` change it |
| `pg` in `/var/lib/panelkeel/state.json` | Owners, users with access, and each database's role |

## Decisions

- **Everything in a database belongs to a role that nobody can sign in as** (`panelkeel-db-…`). A setting for each user and database switches to it at sign-in. Otherwise each user would own what it made, and the others would see nothing of it until somebody asks for `update_privileges`.
- **The database itself belongs to the server**, so that a customer cannot drop it behind the panel's back, rename it, or change its settings.
- **Nobody else can connect to a database.** PostgreSQL lets everyone in by default; the panel takes that away for each new database and for `postgres` and `template1`.
- **A user is removed from every database**, not only from the account's own, because another account can give it privileges there. Otherwise that account could prevent its removal.
- **The `psql` client as the user `postgres`**, for the same reasons as in [db](db.md). SQL goes in on standard input, errors come back as a number only, and logging is off for these connections, because both could show a password.
- **`C.UTF-8` for every database.** It exists on each system, and its order never changes with an update, which would break indexes. Undocumented.
- **Names** follow the rules in [db](db.md), up to 63 characters.

Test: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/pg.sh`. It starts its own server with its own data directory.
