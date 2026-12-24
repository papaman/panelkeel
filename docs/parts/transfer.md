# Moving accounts between servers

Brings accounts from another server with this panel, one or many at a time. The new server signs in to the old one, fetches an archive of each account, restores it with the code for [backups](backup.md), and compares the result with the archive.

## What works

- **What moves**: everything that an archive has: files, databases, domains, DNS zones, certificates, mail, mailing lists, FTP accounts, cron jobs, PHP and visitor settings, WordPress sites, repositories and apps, the password, package, limits and suspension. Packages, feature lists and the privileges of resellers can come too.
- **API 1**, documented functions: `create_remote_root_transfer_session` (many accounts), `create_remote_user_transfer_session` (one account with its own login), `enqueue_transfer_item`, `start_`, `pause_` and `abort_transfer_session`, `get_transfer_session_state`, `fetch_transfer_session_log`, `analyze_transfer_session_remote`, `retrieve_transfer_session_remote_analysis`, `available_transfer_modules`, `transfer_module_schema`.
- **Our own functions**, in `conformance/panelkeel.json`: `panelkeel_transfer_identify`, `_fingerprint`, `_login`, `_sessions`, `_switch_dns` and `_undo` for the new server; `_overview`, `_receipt`, `_readdress` and UAPI `PanelKeel/transfer_receipt` for what it asks the old one.
- **Check of each account**: settings, domains, records, certificates and mail; the hash of every file; every row of every database, and the names of views, triggers and routines. A difference is a failure, unless the restore said that it had to change something.
- **The way back**: an account that fails is removed here again (`keep_incomplete=1` keeps it, to look at it). A complete one is removed with `panelkeel_transfer_undo`. The old server is only read, so its accounts go on working.
- **Visitors**: `panelkeel_transfer_switch_dns` changes the address in the account's zones at the old server, and `back=1` changes it back. Records with the old server's [IPv6 address](ipv6.md) go away with the switch and come back with `back=1`.
- **After a restart** half-moved accounts are removed, and the session waits as “paused” for a new login.
- **Screens** on port 2087: “Move accounts here”.

## What does not

- **Only from this panel.** Servers with other panels are refused. A second reader would go next to `backup/archive.rs`; sessions, check and way back would stay.
- **What changes at the old server after the copy stays there**, for example new messages. There is no second run that brings only the difference, and `live_transfer` is refused. For a busy account: suspend it, move it, unsuspend it here.
- Not in archives, so not moved: API tokens, sign-in sessions, traffic statistics, web server logs. The result says so.
- **Whether the website answers is not checked**, because the broker has no network. Look at it before you send visitors.
- `switch_dns` helps only if the domain uses the old server's name servers. Switching back also changes records that had the new address before.
- An account from a server without trust gets the limits of this server's package. If it has more than these allow, it fails.
- Refused: SSH, `sudo` and keys, an existing account as target, dedicated addresses, archives that lie at the old server.
- **Not tested**: accounts of many gigabytes, a slow or broken line between real servers, systemd.

## Files and services

| Place | Purpose |
|---|---|
| `backup.moves` in `/var/lib/panelkeel/state.json` | Sessions and results, without logins. Kept for 30 days |
| `/var/lib/panelkeel/backup` | Logs of sessions |
| `remote_restore_staging_dir` (backup setting) | Archives on their way in, mode 0600, deleted after each account |
| `panelkeel-transport.service` | Makes the connections, with `curl` |
| Ports 2087 and 2083 of the old server | The new one asks there. `/transfer/archive` sends an archive |

## Decisions

- **HTTPS with the panel's own login**, not SSH: no root shell at the other server, nothing to install, and the old server's own rules decide what is given out. `comm_transport` must therefore be `https`, a value of ours.
- **No login goes to an unknown server.** Without a certificate from a known authority, the request fails and names the fingerprint. The administrator compares it with the one that the old server shows, and gives it as `tls_fingerprint`. Every later connection must have that key.
- **The login is only in the broker's memory**, for one hour after its last use. It reaches `curl` on standard input. It is in no file, log or argument list.
- **The other server is hostile input.** Answers have a largest size, redirects are not followed, every name is checked, and an archive must be of the account that was asked for. Then the rules for hostile archives apply.
- **Trust is a choice of the administrator** (`unrestricted_restore`). Without it, limits, owner, features and shell come from this server. Resellers' privileges need trust and `copy_reseller_privs`, and the privilege for everything is never copied.
- **An existing account is never overwritten.** The way back removes an account only if it has the user number that the transfer gave it.
- **The administrator may name a private address**, unlike customers with their backup destinations, because servers are often moved inside one network.
- **The archive's hash** comes in a receipt after it. So a connection that breaks is noticed, and no archive has to lie at the old server first.
- At most three accounts at once, over all sessions, so that the server stays usable.
- Undocumented and chosen by us: a session with one failed item ends as failed, and can be started again with more items; `start_transfer_session` answers `pid` 0, because no process belongs to it.

## Proof

`sudo PANELKEEL_E2E=1 tests/transfer.sh` starts two whole servers on one machine, each with its own files, users, processes and network, and takes about two minutes. It moves accounts and compares them, stops the panel in the middle, and puts a server that lies between the two: cut and endless archives, redirects, another account's archive, links and paths that lead out, set-uid files, limits and privileges that were not asked for, a new key. Then accounts try to use the functions for others. With `PUPPETEER` set as for `tests/screens.sh`, it also uses the screens. `tests/transfer-server.sh`, `transfer-checks.sh`, `transfer-liar.py` and `transfer.mjs` belong to it.
