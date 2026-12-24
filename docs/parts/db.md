# Databases and database users

MariaDB from the distribution, on the same server, or on another one that has at least 10.5. Tested with 10.11 and 11.8 on Ubuntu 24.04.

## What works

- **UAPI `Mysql`**, all 25 functions: create, delete and rename databases and users, passwords, privileges, `check_database`, `repair_database`, `dump_database_schema`, `list_routines`, `setup_db_and_user`, `update_privileges`, restrictions and server information.
- **API 1**: `current_mysql_version`, `list_databases`, `list_database_users`, `list_mysql_databases_and_users`, `rename_mysql_database`, `rename_mysql_user`, `set_mysql_password`. All need the `all` privilege, except `list_mysql_databases_and_users`, which needs `mysql-info`.
- **Access from other computers**: `add_host`, `add_host_note`, `delete_host`, `get_host_notes`. A host is an address, a pattern such as `192.168.%`, an IPv4 range or a host name, up to 50 for each account. The server listens for this machine only until an administrator sets `bind-address` with `update_sql_config`; until then `add_host` succeeds with a warning. The firewall is not changed.
- **Server settings**: `update_sql_config` for 34 settings of size, speed and address (`crates/broker/src/db/options.rs`), `get_database_optimizations` (three rules, each with its reason), `panelkeel_database_settings` (ours: the settings that can be changed, with their values now), `set_local_mysql_root_password` (besides the socket, which stays). They need the `all` privilege.
- **Other database servers**, API 1: `remote_mysql_create_profile`, `…_create_profile_via_ssh`, `…_read_profile`, `…_read_profiles`, `…_update_profile`, `…_delete_profile`, `…_validate_profile`, `…_initiate_profile_activation`, `…_monitor_profile_activation`. New databases are made on the active server. Everything that belongs to databases works there too: privileges, hosts, phpMyAdmin, WordPress, backups, restores, suspension, removal.
- **Newer versions**, API 1: `background_mysql_upgrade_checker_run`, `start_background_mysql_upgrade`, `background_mysql_upgrade_status`; `installable_mysql_versions` and `latest_available_mysql_version` name what is on offer: the installed version and the newer ones of 10.11, 11.4, 11.8 and 12.3, which MariaDB maintains for years. Only on Ubuntu 24.04 and Debian 12. Debian 13 offers the installed version alone, and AlmaLinux refuses the check too.
- **Ours**, API 1: `panelkeel_database_servers`, `panelkeel_database_upgrades` (the versions and the last work), `panelkeel_database_processes`, `panelkeel_check_database` (checks or repairs a customer's database), `panelkeel_database_hosts` and `panelkeel_set_database_hosts` (computers that reach the databases of every account), `panelkeel_unowned_databases` and `panelkeel_adopt_databases` (gives databases and users that the panel did not make to an account).
- **Web tools, on port 2085**: phpMyAdmin for these databases and Adminer for those of PostgreSQL, both from the distribution, with import and export of files up to 512 MB. The panel opens them at `/cpsess…/3rdparty/phpMyAdmin/index.php` and `/cpsess…/3rdparty/adminer/index.php`, with `db=` and `page=import` or `export`. On port 2087, `account=` names whose databases an administrator opens.
- Suspending an account locks its database users and ends their connections. Removing it removes its databases and users.
- The package's database limit. Without a database server, accounts work and database functions say what is missing.

## What does not

- Connections from other computers are not encrypted unless the server has a certificate; the panel sets none up.
- A database with views, triggers, routines or events cannot be renamed, nor a user that such code runs as. Renaming moves tables with `RENAME TABLE`; that code would have to be written anew.
- MySQL, and database size in the disk quota.
- **Copying databases to another server.** A backup holds those of all servers, and a restore puts them on the active one.
- **Databases on a server that is not active** follow a new user name, a suspension and the end of the account, and are in its backups. An addon domain that becomes an account, a website backup and the customer's functions only reach those on the active server, and say so for the others. While a restore or a conversion changes databases, no other server can be made active. Web applications keep the address of the server that was active when they got their database.
- **Encryption to another server is not enforced.** It is used if both sides can, but nobody checks whose certificate it is. Use a private network or a VPN.
- Settings, advice and the root password concern this machine's server only, and are refused or say so while another one is active.
- `cpcloud` of `remote_mysql_create_profile_via_ssh` has no effect, and the answer says so.
- An upgrade is refused for a server with replication or Galera, with data outside `/var/lib/mysql`, with damaged tables, or if a package would be removed. No version below the installed one.
- **Not tested**: MariaDB's real package repository, which could not be reached (the test makes a signed one from the packages of MariaDB's own image), a large database, and two real machines.
- Scheduled events of a suspended account were not tested. MariaDB's event scheduler is off by default.
- The broker serves one request at a time, so a long check or dump makes others wait. A statement stops after 60 seconds, a whole call to the client after 75.

## Files

| File | Purpose |
|---|---|
| `/run/mysqld/mysqld.sock` | How the broker connects. `PANELKEEL_DB_SOCKET` changes it |
| `/etc/mysql/mariadb.conf.d/90-panelkeel.cnf` | From `deploy/mariadb-panelkeel.cnf` |
| `/etc/mysql/mariadb.conf.d/95-panelkeel-changed.cnf` | Settings from `update_sql_config` |
| `db` in `/var/lib/panelkeel/state.json` | Owners and privileges |
| `panelkeel-link.socket`, `panelkeel-link@.service`, `/run/panelkeel-link.sock` | `crates/link`: one process as the user `panelkeel-link` for each connection to another server. Only root may ask |
| `/run/panelkeel/database-*.sock`, `database-*.cnf` | The broker's way there, and the user and password for the client. Root only |
| `panelkeel-database-upgrade.service` | Runs `crates/broker/files/database-upgrade.sh` for one check or upgrade |
| `/var/lib/panelkeel/database-upgrade` | The log of each, and during the change the old packages and a copy of the data |
| `/etc/apt/sources.list.d/panelkeel-mariadb.sources`, `/etc/apt/keyrings/panelkeel-mariadb.gpg` | After an upgrade: MariaDB's own packages. They stay when the panel is removed, because the server needs their updates |
| `PANELKEEL_MARIADB_REPOSITORY`, `PANELKEEL_MARIADB_KEY` in `/etc/panelkeel/panelkeel.env` | A mirror instead of `https://deb.mariadb.org`, and its key instead of `deploy/mariadb/release-key.gpg` |
| `/var/lib/panelkeel-databases` | The web tools' own files: root's in `tools`, and for each account its uploads and sessions |
| `/etc/phpmyadmin/conf.d/panelkeel.php` | phpMyAdmin's settings, which apply only when the panel runs it |
| `php/…/fpm/pool.d/panelkeel-USER-db.conf`, `/run/php/panelkeel-USER-db.sock` | The PHP processes of an account's web tools |

## Decisions

- **The record decides, not the name.** Every operation looks up the owner of the database and of the user. “Missing” and “not yours” give the same answer. `update_privileges` makes the server match the record.
- **The `mariadb` client instead of a Rust library.** It needs no new crates (the library we tried brought dozens), and comes with the server. SQL goes in on standard input; `--binary-mode` turns off client commands such as `\!`, so a customer's table name cannot run a program as root.
- **Every host is one more entry on the server for each database user**, because MariaDB joins the user and the host. The entry for `localhost` is the original: passwords, locks and privileges are copied from it, and `update_privileges` repeats that.
- **A list of allowed server settings**, because others load programs, open files or undo what separates accounts. The file is tested with `mariadbd --help` before the restart, and the old one comes back if the server does not start.
- **Names** are letters, numbers, `-` and `_`, up to 64 characters for databases (an underscore counts twice, as documented, because grants store it escaped) and 47 for users. The prefix is the whole username. If a new name lacks it, it is added; this is undocumented. The new name in a renaming must include it, as documented.
- **Grants name the 18 documented privileges**, also for `ALL PRIVILEGES`, so nothing undocumented slips in. `_` is escaped in GRANT; otherwise `ab_c` would also match `abxc`.
- **`NO_AUTO_CREATE_USER`** is set, because a GRANT could otherwise create a user without a password.
- **Taking privileges away ends the user's connections**, because MariaDB lets an open one keep its access.
- **`symbolic-links = 0`**: without it any customer could place table files outside the data directory with `DATA DIRECTORY`. The test found this.
- **Anonymous users and the shared `test` database are removed** at installation. Every account could write there.
- `set_privileges_on_database` without privileges is refused; `locate_server` answers `localhost`. Both undocumented.

### Other database servers

- **One record for each server.** Activating another one swaps the record that everything works with and changes no database. Customers then see only what is on the new one; websites go on using the old ones. Limits, suspension and removal count on all servers. A server that does not answer stops the removal of an account that has something there.
- **A name exists once for each account over all servers**, or a backup could hold only one of the two. Only a restore may make it again.
- **The broker still has no network.** It asks `panelkeel-link` for each connection, with a host and a port. Passwords go to MariaDB's client in a file of root. After a failure nobody waits for the same server again for 10 seconds.
- **The other server may be false or taken over**, so the client has no plugins (one would send the password as it is) and never sends a file.
- **A server is tested before it becomes active**: version, privileges, `symbolic-links = 0`, no anonymous users, no open `test` database. What the installation does here, an administrator must do there; the answer names what is missing.
- **The address from which that server sees this machine** becomes the host of the database users, instead of `localhost`.
- **Over SSH** the panel makes itself a user with a random password and forgets the SSH login. The host key is accepted the first time, and the answer shows its fingerprint to compare. Undocumented: `sudo` without `root_password` gets the SSH password.
- **Activation happens at once**, although the function is made for a job; the monitoring function describes the last one.

### Newer versions

- **All packages, old and new, are there before anything changes**, and the new program has read this server's settings. Then only root can reach the server until the end, so the copy of the data misses nothing.
- **Any failure goes back**: old packages, the copy of the data, the old source. Also after a stop in the middle, at the server's next start. After success the copy is deleted, because new data would be lost by going back.
- **The packages' scripts do not start the server** (a mask that ends with a restart of the system). Where it cannot start, they fail and leave packages half installed. The test found this.
- Afterwards every table, user and password hash must be there, and `symbolic-links` off, or it goes back.
- Undocumented: a check names no version, so it looks at the newest. An upgrade to the installed version installs it again.

### Databases without an account

- **Only what cannot reach others is given away**: users whose rights end at the account's own databases, without global, table or role rights. Entries for other computers are replaced by the account's own list. By hand, rights are mostly given for `my_db` without escaping, where `_` stands for any character; the panel gives them anew for that database alone. A database that somebody without an account could still reach is refused.

### The web tools

- **No password anywhere.** The first opening creates a database user with the account's own name, which only programs of the system user of that name can use, through the server's socket. **So every website of an account can reach all databases of that account without a password.** A website runs as the account and can read the others' configuration files anyway. A suspension locks this user too. If the server already has a user of that name, the panel refuses and leaves it alone.
- **PHP runs them as the account, never as root or the panel**, in processes of their own that only the panel's web service can reach. An administrator who opens them has the account's rights, not the server's.
- **The panel's page gives an address that works once, within a minute.** It starts a session for one account and one tool. Before every page the broker is asked whether the panel's session still stands and the account is not suspended, so the tool ends with either. The web service keeps these sessions in memory; its restart ends them.
- **A port of its own**, because the tools are programs of others and show data that anybody may have written: a mistake in one must not reach the panel's pages. Cookies know no ports, so the panel passes on only the tools' cookies, in both directions, and only a short list of headers.
- **Fixed to one server and one user.** The setup pages, other servers, storage of settings and the search for new versions are off. Updates come with the distribution's.
- **Adminer for PostgreSQL**, because it is one file and small; phpMyAdmin knows only MariaDB.

Tests: `cargo build --workspace && sudo PANELKEEL_E2E=1 tests/db.sh`, and `tests/db-tools.sh` for the web tools. They start their own servers with their own data directories. `tests/db-servers.sh` and `tests/db-upgrade.sh` install the panel on a throwaway copy of the machine with systemd; what they need is written at their top.
