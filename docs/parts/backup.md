# Backups and restores

Archives of whole accounts, made one by one, by the customer or on a schedule, kept on this server or sent to others, and restored whole or in part. Customers also save and restore a single website or WordPress.

## What works

- **API 1**, 43 functions: settings (`backup_config_*`), destinations (`backup_destination_*`), which accounts take part, lists of backups and transfers, the restore queue (`restore_queue_*`), `restoreaccount`, archives in the background (`start_background_pkgacct`) and their restore (`start_local_cpmove_restore`), with states and logs. All need the `all` privilege, because an archive holds every secret of its account and decides itself which limits and owner a restored one gets.
- **UAPI**, 37 functions: full backups to the home directory, FTP or SFTP, their list and progress, restoring files, databases, forwarders and filters from files in the home directory, and single files from the server's backups. They need the feature `backup`. The rest is for [one website or WordPress](#one-website-or-wordpress). A reseller can use them for its own customers, not for others.
- **Commands**: `pkgacct`, `restorepkg`, and our own `panelkeel-backup --force`, which runs the scheduled backup now. `--help` lists the options. Others are refused.
- **Schedule**: daily, weekly and monthly, each with its own number to keep. It begins after 2:00 on the server's clock, or later on that day if the server was off. One that was started by hand is the day's backup too.
- **Destinations**: another folder, FTP, SFTP (password or key), WebDAV, Amazon S3, S3-compatible stores and an own program. Each is tried three times for each account. One where three accounts are lost is left out for the rest of the run. Without a copy on this server, an archive is deleted here only when every destination has it.
- **In an archive**: files, MariaDB databases with their users, privileges and access from other computers, PostgreSQL databases with their users and passwords, DNS records, domains and redirects, keys and certificates, mailboxes with their messages, forwarders, answers and filters, mailing lists with members, owners and settings, FTP accounts with their passwords, cron jobs, PHP versions and settings, hotlink protection, blocked visitors, ModSecurity choices, settings for saved logs, WordPress sites, repositories and apps with their variables, password, package, limits, contact address, suspension, owner, feature list and the features set for this account alone.
- **Downloads** for customers: a full backup, the home directory, one database, forwarders, filters, the backup of a website.
- **Single files** from the server's backups: customers find them on their screen "Backups", administrators for any account on "Restore files".

## One website or WordPress

`WebsiteBackup` (create, restore, unpack, list, delete, state of the work), `WordPressBackup`, `WordPressRestore` and our own functions in `PanelKeelWordPress`. The screen "Website backups" has all of it.

- A backup is one `tar.gz` in the customer's own home directory, in `website_backups` or `wordpress-backups`. It has the website's folder and the MariaDB databases that were chosen. For a WordPress they are known.
- A restore puts files and databases back. If something fails, the databases are put back as they were. With `clean` it also deletes files that are not in the backup, and then the files are put back too: they are unpacked beside the website and take its place only at the end. Without it, some files may already have been replaced, and the result says so.
- Unpacking puts everything into a new folder, as `files/` and `mysql/`. It replaces nothing.
- The work runs in the background, for two websites at a time on the whole server, and says how far it is. Making a backup can be cancelled, a restore cannot.

## What does not

- **Not in archives yet**: dynamic DNS names, choices about greylisting and virus scans, team users and other logins of users, logins of the web disk, shares of calendars and address books.
- **Never in archives**, on purpose: API tokens, sessions, two-factor sign-in and the [IPv6 address](ipv6.md), which belongs to the server: records with it are left out, or get the address that the account has here. Every archive lists what it lacks. An account with the unrestricted shell comes back with the restricted one.
- **Archives of other panels are not read**, only our own. The names and places of files in ours follow the public description where there is one. It does not describe these, so they are not written: `addons`, `sds`, `sds2`, `pds`, `userdata`, `domainkeys`, `suspendinfo` and the inner format of most others. What we need for a restore is in one file of our own, `panelkeel/account.json`.
- **Mail on [another server](servers.md)** is fetched for the archive. If that server does not answer, the archive says that the messages are missing. An account that a restore makes has its mail here. Where the account exists and has its mail there, the restore leaves the messages out and says so.
- **Not in archives**: what a reseller may do (the restored account is a plain one until you make it a reseller again), API tokens, sign-in sessions, traffic statistics, web server logs, background jobs. Every restore says so and is therefore “complete with gaps”, never plain success. Sockets, pipes and devices are left out, set-uid bits are dropped, holes in files are filled, and of hard links each becomes a file of its own.
- **Mailing lists** come back without their password, because Mailman gives only its hash, and without posts and people who wait for a decision. Members whose mail was returned get mail again. If the list exists already, people from the archive are added and the others stay.
- **Backups of a website** have no PostgreSQL databases; full backups do. A database that several WordPress sites share is saved and restored whole. If the panel itself stops in the middle of a restore, the databases' earlier content is lost.
- Google Drive: `backup_destination_*` and the functions for its permission refuse, and the check for stored permissions finds none. It needs an application registered with Google.
- Not backed up: the server's own settings and programs. Losing the server means installing it again, then restoring the accounts.
- Refused: incremental backups, the legacy type, split archives, Rsync, Google Drive and Backblaze destinations, pausing or aborting a restore, dedicated addresses.
- Accounts move from another server with this panel as described in [transfer](transfer.md).
- An S3 store takes an archive of at most 5 GB, because larger ones need an upload in parts.
- FTP is encrypted only if the server offers it, and its certificate is not checked. Use SFTP.
- Two servers must not share a folder at a destination: their backups would overwrite each other.
- A customer cannot download or put back a single PostgreSQL database here; Adminer does both. Tables that a customer made with the shared role switched off (`RESET ROLE`) cannot be read, and the backup then says that this database failed.
- An app whose packages were left out of the backup (`cpbackup-exclude.conf`), or were made for another version of Node.js or Python, needs them installed again.
- The UAPI restores take files in the home directory, not uploads.
- An archive holds each account as it is while it is read. Files that change in that time can be from before or after. Databases are consistent each on its own (InnoDB).
- **Not tested**: systemd with `deploy/setup/90-backup.sh` and `panelkeel-transport.service`, Amazon's own S3, an archive of many gigabytes.

## Files and services

| Place | Purpose |
|---|---|
| `/backup/SET/accounts/USER.tar.gz` | Backups. Sets are `2026-12-31`, `weekly/2026-12-31`, `monthly/2026-12-31`. Mode 0600 |
| `~/website_backups`, `~/wordpress-backups` | Backups of one website or WordPress. The customer's own files, which count towards the disk space |
| `/var/lib/panelkeel/backup` | Logs of jobs, and unfinished work, which is deleted at the next start |
| `backup` in `/var/lib/panelkeel/state.json` | Settings, destinations **with their passwords**, jobs, transfers. Only root reads it |
| `panelkeel-transport.service` | `crates/transport`, runs `curl` and `ssh-keyscan` as its own user |
| `/run/panelkeel/transport.sock` | Between that program and the broker. `PANELKEEL_TRANSPORT_UID` names its user |

An own program gets the command (`put`, `get`, `delete`, `rmdir`), the folder at the destination, the command's arguments, the host and the user, and the password in `PASSWORD`. It runs as `panelkeel-transport`, which can write only in its own folder and use the network. It must lie outside `/root` and `/home`, and only root may be able to change it.

## Decisions

- **Every archive is hostile input**, also one from this server: a customer could have written it. Root reads it with our own small parser (`archive.rs`), which accepts only plain entries with sane names and sizes. It never runs `tar` on it as root.
- **Files are packed and unpacked by `tar` as the account's own user**, with no other groups, a time limit and only the entries that the parser let through. So links lead nowhere that the customer could not go anyway, and disk limits count.
- **SQL is loaded as a database user of the account** with rights on that one database, so `GRANT`, `USE mysql` and `INTO OUTFILE` fail. Client commands such as `\!` are switched off.
- **PostgreSQL dumps are made and loaded by the account's own system user**, whom the server knows by its socket, with the same database user as Adminer (a backup creates it if needed). So no customer's function or trigger ever runs with the server's rights. `pg_restore` instead of `psql`, whose own commands could run programs. A restored database takes the place of the old one only when it is complete.
- **Everything else goes through the same rules as a customer's own request**: domains, DNS records, certificates and mail are created by the parts' own functions. A domain that belongs to someone else is left out and named.
- **`restricted`** keeps this server's limits and gives no shell. Use it for a file whose maker is unknown.
- **The result names what was left out.** A restore with gaps has the status “warning”.
- **Folders for backups must be closed on the whole way**: only root may be able to change any folder in the path, so `/tmp` and home directories are refused.
- **The broker has no network.** It gives the carrier open files, so that program never names a file on this server. An SFTP server's key is remembered at first contact, and another one later is refused.
- **Customers' destinations must be public addresses**, or they could reach services inside the server's network. The address that was checked is the one used.
- **A restored account has a new user number.** Owners are never read from an archive. An owner or feature list that does not exist here becomes root or `default`, and the result says so.
- **A new customer with the name of a removed one sees none of the older backups**: only sets begun after the account was created count. A restore from the server's own backups keeps the first day of the account, so its older files stay within reach. One from any other archive does not.
- **Long work does not hold the broker's lock.** Jobs run at the same time: one for the server, one for customers, one restore, and two for websites.
- **A backup of a website is a file of the customer**, so a restore trusts nothing in it: the same parser, `tar` as the customer, SQL as a database user. Its domain must be the one that is asked for, and its databases must belong to the account.
- **The old password of a database user comes back** with a website only if that user has no other databases. So the website's own settings fit again, and nothing else breaks.
- **FTP accounts, cron jobs, PHP and visitor settings are checked again** as if the customer had just typed them. What this server does not allow is left out and named.
- An archive under another user name changes names that begin with the old one. Text inside files, such as a website's settings with the name of its database, stays, and the result says so.
- Undocumented and chosen by us: a slash in the address of a WordPress becomes `_` in the name of its backup; a folder that begins with `/` counts from the home directory; `sse_url` (events of running work) is left out; `WordPressRestore/any_running` answers in `items`; parameters that are left out keep their value; `list_backups` are the full ones in the home directory; an account that is gone is `inactive`; the port of an S3-compatible store may follow its host.

## Proof

`sudo PANELKEEL_E2E=1 tests/backup.sh` needs MariaDB, PostgreSQL, OpenSSH, vsftpd, Apache and PHP, and takes about a minute. It compares every file of an account before and after, sends backups to seven destinations and restores from each, restores 17 kinds of hostile archives, and attacks the system and another account through links, names, SQL and races. It does the same with backups of a website. `tests/apps.sh` does it with a real WordPress, `tests/lists.sh` with a mailing list. `tests/mail.sh` moves an account with its mailboxes. `tests/screens.sh` uses the screens.
