# Other Linux systems

Two families: Debian with Ubuntu (apt, `.deb`), and AlmaLinux with its relatives (dnf, `.rpm`). What differs is kept in one place, so that no part needs its own cases.

| Place | Contents |
|---|---|
| `deploy/systems/debian.conf`, `redhat.conf` | Names of services, users, folders and sockets, `KEY=value` |
| `crates/places` | The same files as part of the programs: `here().apache_service`. A test compares its fields with both files |
| `deploy/system.sh` | Loaded by every setup and removal script: the names above as variables, `needs` (installs the packages in the header), `installed`, `translated`, `keep_original`, `original` |
| `deploy/apache/httpd.sh` | Brings Apache of the second family to the form that the panel expects: only the modules it needs, one folder of settings |

Settings and units are written with Debian's names. `translated FILE` gives them this system's.

## Adding a system

1. If it is a relative of one of the two, add it to `SYSTEMS` in `deploy/panelkeel.sh`.
2. Run `tests/install.sh` with `IMAGE=NAME`, then the parts' tests through `tests/translated.sh TEST`, which runs them with this system's names.
3. Keep it in the list only if the first passes.

## AlmaLinux

- The installer adds two sources of packages, EPEL and CRB, because the distribution has no PowerDNS, Exim and phpMyAdmin.
- **SELinux must not be enforcing.** The installer stops and says how to change it. The panel starts programs of accounts in ways that the standard rules forbid, and there are no rules for it yet. Switching a protection off without asking would be wrong, so this is left to the administrator.
- firewalld is left as it is. If it runs, the installer names the ports to open.
- **Not there, and refused with a reason:** mailing lists (no suitable package of Mailman), the web tool for PostgreSQL, other versions of PHP than the distribution's, blocking mail by country (EPEL has no database for it), newer versions of MariaDB.
- The rule set of ModSecurity in version 10 is a newer one (4 instead of 3.3) without exceptions for WordPress, so it can refuse more of what authors write there. Rules can be switched off one by one.
- bubblewrap of version 9 cannot forbid namespaces inside the restricted shell. What the shell shows is the same, but a fault in that part of the kernel would be easier to reach.
- Its FTP server follows links that lead out of a folder, which Debian's does not. It does so with the account's rights, so files of other accounts and of the panel stay closed, but an FTP user who is limited to one folder can read more where the account has such a link.
- sqlite3 of version 9 has no switch for a safe mode, so there only the user that it runs as limits it.

## Debian 13

Dovecot 2.4 has another form of settings: `deploy/mail/dovecot-2.4.conf`. The setup chooses by the version that is installed. OpenSSH 9.8 blocks addresses by itself after wrong passwords; `60-security.sh` switches that off, because the panel's own protection counts and lifts blocks.

## Tested

On 24 December 2026, with programs built on AlmaLinux 9: `tests/install.sh` on Ubuntu 24.04, Debian 12 and 13, AlmaLinux 9 and 10, Rocky Linux 9 and 10. The parts' tests on Debian 13 for mail, mail settings, delivery reports, webmail and security; on AlmaLinux 10 for security, mail, mail settings, databases, DNS and signatures, websites, files, FTP, cron jobs, statistics, web applications, virus protection and greylisting, team users, calendars and sign-in with other providers. `tests/servers.sh` on AlmaLinux 9, and by hand there the databases on another server that is added over SSH. The screens for software were tried by hand on AlmaLinux 9.

## Not tested

- Servers with the old kind of control groups (version 1), which none of these systems uses unless it is told to: there systemd refuses the panel's broker all devices for a moment whenever it reads its units again, and a change of a website in that moment fails with an error and is undone. The containers of these tests have them.
- ARM processors: refused, only because nobody built and tested it.
- A real machine with any system but Ubuntu 24.04. The others ran in containers with systemd, which cannot show restarts, disk limits and SELinux.
- openSUSE, Fedora, Arch and others: refused.
