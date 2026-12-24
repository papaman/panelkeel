# Architecture

```
browser, WHMCS, scripts ── HTTPS ──> web (unprivileged) ──┐
root on the server ──────────────── whmapi1, uapi ────────┤ Unix sockets, one JSON line each way
account on the server ── uapi ── own socket ── function ──┤
                                                          v
                                                 broker (root, no network)
                                                          │
                     users, Apache, PHP-FPM, name server, database server, mail servers, state file
```

- **web** turns HTTP into function calls. It holds no accounts and checks no password itself. It also serves the screens, whose modules call the same functions as everyone else ([screens](parts/screens.md)).
- **whm** and **uapi** turn documented functions into broker operations, and replies into documented responses.
- **broker** is the only program with root rights. It accepts a fixed list of typed operations (`crates/proto`), identifies the caller, checks privileges, validates every value again, changes the system and saves the state.
- **files** does all work in a home folder. The broker starts it for each request; it locks itself into the folder and becomes the account's user before it opens anything ([files](parts/files.md)).
- **function** runs one API function for a customer's command, as a user without rights. The broker starts it for each request and takes operations from it only in the name of that account.
- **runner** starts programs of the server's owner: hooks and plugins. It is a service of its own, so that they do not live inside the broker's restrictions and cannot touch its memory. Only root can reach its socket ([hooks](parts/hooks.md), [plugins](parts/plugins.md)).
- **autossl** requests certificates from an ACME authority. It has its own user and socket, where only its own operations are accepted.
- **apps** starts what customers run in the background: WordPress work, Git, Node.js and Python apps. It has its own user, which may only change to an account, and takes orders only from the broker. See [apps](parts/apps.md) and [webapps](parts/webapps.md).
- **transport** carries backups to other servers and back, and fetches accounts from another server with this panel, and carries questions, and the mail folders of accounts, to servers that work for this one ([servers](parts/servers.md)). It too has its own user and socket. The broker hands it open files, so it never names one.
- **link** connects to database servers on other machines, and signs in over SSH once to prepare one. Only root may ask it; a process of its own serves each connection ([databases](parts/db.md)).
- **gate** stands between Apache and the accounts' PHP, and decides whose PHP gets a request ([websites](parts/websites.md)). It has its own user and no network, and does not talk to the broker.
- **greylist** remembers which mail servers wrote before, and answers Exim. It has its own user, and asks only the name servers ([protection](parts/protection.md)).
- **verify** keeps mail from unknown senders. Exim and the broker start it as the customer, for one message or one question ([protection](parts/protection.md)).

## Who is calling

`Auth` says how a caller signs in: as a local process, with an API token, a password, a session or a single-use address. `LocalRoot` counts only if the kernel reports that the other end of the socket is a root process, and `LocalUser` only for a function that the broker started for the account that the kernel reports. The broker turns it into a `Caller` with a user name and privileges (ACLs). Before any operation, `access::check` asks one table (`rule` in `access.rs`) whose account it concerns and which feature it needs: a customer reaches their own account, a reseller the accounts it owns, root all. Privileges are then checked by the part with `caller.need("acl")`. An operation that is not in the table does not compile. `session::gate` also closes every operation to account users that is not listed as open. See [resellers](parts/resellers.md) and [sign-in](parts/session.md).

## State

One JSON file, `/var/lib/panelkeel/state.json`, replaced atomically. It carries the version that wrote it last, and an older broker refuses it. The service files (Apache, PHP, zones) are generated from it. `Store::update` changes memory only after the file is safely on disk.

## Log

`crates/log` writes one entry for each web request (`crates/web/src/record.rs`), each operation and each program that the broker runs (`crates/broker/src/record.rs`). A request number travels with the message to the broker and links them. Parts need no code for this; for faults they use `panelkeel_log::error!` instead of `eprintln!`. See [log](parts/log.md).

The broker has no network. What it must know about it, it asks `crates/watch` over a socket that only root may open: one program without rights for each question, from a fixed list in `crates/proto/src/watch.rs`. Its answers are not trusted. See [server](parts/server.md). It also fetches sets of firewall rules ([protection](parts/protection.md)).

## Parts

Each part has its own files, so that people can work on them side by side:

| Place | Contents |
|---|---|
| `crates/proto/src/<part>.rs` | Operations and replies |
| `crates/broker/src/<part>.rs` | Rules, state, system changes (`System` trait, real and fake), what follows from an account's changes |
| `crates/admin/src/<part>.rs` | Server functions (API 1) |
| `crates/uapi/src/<module>.rs` | UAPI functions |
| `crates/admin/tests/<part>.rs`, `crates/uapi/tests/<part>.rs` | Checks against the published shapes |
| `deploy/setup/NN-<part>.sh` | Installs the services the part needs. The installer finds it by its place |
| `deploy/remove/NN-<part>.sh` | Gives those services their own settings back |
| `tests/<part>.sh` | Proof on a real machine |
| `docs/parts/<part>.md` | What works, files, decisions |

**Never write the name of a service, user or folder of the distribution in a part.** They are in `deploy/systems/<family>.conf`; programs read them with `panelkeel_places::here()`, scripts by loading `deploy/system.sh`. See [other systems](parts/systems.md).

Parts: `terminal`, `files` (also SSH keys and folder passwords), `ftp`, `cron`, `dns`, `ssl`, `db`, `pg`, `session`, `mail`, `delivery`, `mailserver`, `lists`, `server`, `ipv6`, `setup` (the certificates of the panel and of mail; in [install](parts/install.md)), `security`, `protection`, `backup`, `transfer` (inside `backup`), `settings`, `web` (in `docs/parts/php.md`), `stats` (in `docs/parts/statistics.md`), `resellers` and `features` (both in `docs/parts/resellers.md`), `people` (in `docs/parts/team.md`), `webdisk`, `dav` and `calendars` (all in `docs/parts/webdisk.md`), `domains` and `quota` (both in `docs/parts/domains.md`), `software` (its program is `crates/software`), `webserver`, `personal` and `keyring` (both in `docs/parts/preferences.md`). The scripts are in `crates/cli/src/scripts` ([commands](parts/commands.md)). Accounts, packages, tokens and websites are in the broker's `lib.rs` and `sites.rs`.

An account's user and group have the same number, and no later account gets it: `last_uid` in the state only grows. Otherwise files that a removed account left outside its home, for example in `/var/tmp`, would belong to a new customer. Backups and transfers must therefore restore owners by name.

Inside the broker, `account_created` runs when the account exists (an error undoes the whole creation), `account_suspended` after a suspension changes, `account_removed` before the system user goes. A removal must also work for accounts the part knows nothing about.

Hooks of the server's owner run around every operation, in `Panel::run`: those of the first stage before the broker's lock is taken, the others after it is released. A part that adds an operation with a documented event adds a line to `crates/broker/src/hooks/events.rs`.
**The broker answers one request at a time.** Work that takes long, as in backups, runs beside it: `Panel::run_backup` and the job threads take the lock only for moments ([backup](parts/backup.md)).
**New data of an account** needs a place in its archive too: add it to `pack::record` and to `restore.rs` in `crates/broker/src/backup/`, with an export and an import function in your own part. Until then, say in `NEVER` in `pack.rs` that archives do not have it. Compare it in `transfer/check.rs` too, so that a moved account is checked with it.

Installation, updates and removal: `deploy/panelkeel.sh`, see [install](parts/install.md). A part needs a header in its setup script, and a script that takes back what it did.
