# PanelKeel

**[Daily blog: what we did today](updates/README.md)**

An open source hosting panel in Rust that aims to be compatible with the hosting APIs that billing systems and tools already use: `whmapi1`, UAPI and API 2. It is an independent project, not affiliated with any other panel or its maker.

**This is early software: do not use it on a real server.** Nobody outside the project has reviewed its security yet, and there are no releases, no signed packages and no updates.

![A customer's home page](docs/images/customer.png)

| The administrator's home page | Servers that work for this one |
|---|---|
| ![Accounts, disk space, load and what needs attention](docs/images/administrator.png) | ![A linked mail server](docs/images/linked-servers.png) |

The pictures show test data. [Daily blog](updates/README.md) · [Report a security problem](SECURITY.md) · [Contribute](CONTRIBUTING.md)

## What works

534 of the 642 documented API 1 functions, over HTTPS and with the `whmapi1` command, and 644 of the 742 UAPI functions for customers, on port 2083 and with the `uapi` command. `cpapi2` has 247 of the 343 functions of the older API 2.

| Part | What it does | Details |
|---|---|---|
| Accounts, packages, tokens | Create, suspend, remove, list, change package and password; packages; API tokens with privileges, expiry and address limits | 20 server functions |
| Resellers, feature lists | Accounts that sell accounts: privileges, limits, their own customers only. Which tools a customer has | [resellers](docs/parts/resellers.md) |
| Websites | One Apache site per domain and one PHP pool per account, HTTP and HTTPS | [websites](docs/parts/websites.md) |
| Domains | Subdomains, addon domains, aliases, redirects; disk limits enforced by the kernel where the server supports it | [domains](docs/parts/domains.md) |
| Certificates | Install, list, generate, store; also for mail; automatic certificates from an ACME authority such as Let's Encrypt | [ssl](docs/parts/ssl.md) |
| DNS | One zone per domain, record editing, templates, DNSSEC, copies on other servers, served by PowerDNS | [dns](docs/parts/dns.md) |
| Dynamic DNS | Names that follow a home or office connection | [dynamic-dns](docs/parts/dynamic-dns.md) |
| Databases | MariaDB databases and users, with privileges and package limits, access from other computers, server settings, phpMyAdmin with the panel's sign-in | [db](docs/parts/db.md) |
| PostgreSQL | Databases and users, kept apart like those of MariaDB | [pg](docs/parts/pg.md) |
| WordPress, Git, apps | Install, update, copy and open WordPress; repositories with deployment; Node.js and Python apps | [apps](docs/parts/apps.md) |
| Terminal | The account's shell in the browser | [terminal](docs/parts/terminal.md) |
| API shell | Resellers try the functions that programs use | [api-shell](docs/parts/api-shell.md) |
| Web applications | Node.js applications from Git or a file: built, run on a domain of their own, checked and started again; several versions of Node.js | [webapps](docs/parts/webapps.md) |
| Files | File manager, FTP accounts, SSH keys, folder passwords, lists of files | [files](docs/parts/files.md), [ftp](docs/parts/ftp.md) |
| Team and users | Other people work in an account with roles; one password for a mailbox, FTP and web disk | [team](docs/parts/team.md) |
| Web disk, calendars | Files as a drive, calendars and contacts for phones and mail programs, sharing | [webdisk](docs/parts/webdisk.md) |
| Cron jobs | Each customer's own crontab | [cron](docs/parts/cron.md) |
| Mail | Mailboxes, forwarders, automatic answers, filters, spam, SPF, DKIM and DMARC, with Exim and Dovecot | [mail](docs/parts/mail.md) |
| Mail server | Delivery reports, settings of Exim, Dovecot and the spam filter, blocked countries and domains | [delivery](docs/parts/delivery.md), [mail server](docs/parts/mailserver.md) |
| Preferences | Contact addresses and messages to customers, news, disk usage, images, encryption keys, file types, compression, error pages | [preferences](docs/parts/preferences.md) |
| Backups | Full accounts, one by one or on a schedule, kept here or sent to SFTP, FTP, WebDAV, S3 or an own program; whole and partial restores; one website or WordPress; downloads for customers | [backup](docs/parts/backup.md) |
| Transfers | Accounts from another server with this panel, one or many at a time, compared after the move, with a way back | [transfer](docs/parts/transfer.md) |
| Sign-in | Password, API token, single sign-on for billing systems | [session](docs/parts/session.md) |
| Other providers | Sign-in with OpenID Connect, and links that sign customers in to other programs | [external](docs/parts/external.md) |
| Security | Protection against guessed passwords, two-factor sign-in, password strength, a restricted shell, blocked visitors, ModSecurity | [security](docs/parts/security.md) |
| Protection | Greylisting, quarantine for unknown senders, virus scanner for mail and files, firewall rules of other providers, advice, who may reach which port | [protection](docs/parts/protection.md) |
| WHMCS | Our own module for the billing system: order, suspend, upgrade, open, remove, also for resellers. Tried in WHMCS 9.1.3 | [whmcs](docs/parts/whmcs.md) |
| Hooks | The owner's programs run before and after events and API functions, and can refuse them; the `manage_hooks` command | [hooks](docs/parts/hooks.md) |
| Plugins | Menu entries, registered applications and their PHP and CGI pages, with the PHP classes that plugins call. No Template Toolkit yet | [plugins](docs/parts/plugins.md) |
| Commands | `whmapi1`, `uapi`, `cpapi2`, and 30 of the 119 documented administrator scripts, such as `wwwacct`, `suspendacct` and `removeacct` | [commands](docs/parts/commands.md) |
| PHP | Several versions side by side, one for each website, with settings and limits; hotlinks, error pages | [php](docs/parts/php.md) |
| Software | Versions of PHP and extensions, packages of the system, updates by hand or every night, updates and repair of the panel | [software](docs/parts/software.md) |
| Web server | Encryption, speed, index pages, logs and own text for all websites | [web server](docs/parts/webserver.md) |
| Statistics | Visitors and traffic of each website, monthly limits, visitor and error logs for customers | [statistics](docs/parts/statistics.md) |
| Server | Services and their recovery, health, host name, time, IP addresses, messages to the administrator | [server](docs/parts/server.md) |
| Several servers | Servers that work for this one, servers with the same settings, and servers with one task only, such as DNS or mail | [servers](docs/parts/servers.md) |
| IPv6 | Ranges of addresses, one address for each account that wants it, with its DNS records; the panel itself over IPv6 | [ipv6](docs/parts/ipv6.md) |
| Settings | Server settings under their documented names; a name that nothing reads is refused | [settings](docs/parts/settings.md) |
| Log | Every request, operation and program, linked by a number; the `panelkeel-log` command searches it | [log](docs/parts/log.md) |
| Installation | One file with checks, a one-time link to a setup guide, unattended installation, signed updates, a way back, removal. Ubuntu 24.04, Debian 12 and 13, AlmaLinux 9 and 10, Rocky Linux 9 and 10 | [install](docs/parts/install.md) |
| Webmail | Mail in the browser on port 2096, with Roundcube behind the panel's own sign-in, and pages where the owner of a mailbox manages it | [webmail](docs/parts/webmail.md) |
| Mailing lists | Members, moderation and settings, with Mailman 3 | [lists](docs/parts/lists.md) |
| Screens | Customers on port 2083: domains, zones, DNSSEC, PHP, website settings, statistics, logs, files, FTP, SSH keys, cron jobs, mail, mailing lists, databases, PostgreSQL, remote access, WordPress, repositories, apps, backups, website backups, certificates, tokens, password, security, team, users, web disk, calendars. Administrator on port 2087: setup guide, accounts, moving accounts here, packages, feature lists, resellers, traffic, PHP, zones, name servers, zone templates, partner servers, mail, databases, database server, certificates, services, health, IP addresses, IPv6, messages, settings, updates, software, versions of PHP, web server, log, tokens, security | [screens](docs/parts/screens.md) |

Filtering, sorting, columns and paging work as documented. Imports from other panels do not exist yet. `createacct` lists every setting it did not apply.

## Parts

| Crate | Role | Runs as |
|---|---|---|
| `crates/web` | HTTPS on ports 2083, 2087 and 2096, the screens, the web tools for databases on 2085, the web disk on 2078 and calendars on 2080. Checks nothing itself | unprivileged user |
| `crates/broker` | Accounts, sign-in, system changes. Accepts only the operations in `crates/proto` | root, no network |
| `crates/files` | Works on a customer's files. The broker starts it and it becomes the customer first | the customer, locked into the home folder |
| `crates/function` | Runs an API function for a customer's command. Can only ask the broker | unprivileged user of its own |
| `crates/watch` | Looks at the network for the broker: addresses, ports, name servers. Answers fixed questions only | a user that exists only for one question |
| `crates/software` | Installs, updates and removes packages, one job after the other, and updates the panel | root, a service for each job |
| `crates/link` | Reaches database servers on other machines for the broker, and signs in over SSH to prepare one | unprivileged user of its own, one process for each connection |
| `crates/autossl` | Requests certificates from an ACME authority. Never sees a private key | unprivileged user of its own |
| `crates/runner` | Starts hooks and plugins for the broker, with a clean environment and limits | root, own service |
| `crates/apps` | Starts customers' WordPress work, Git and apps, as the customer | unprivileged user that may change to accounts only |
| `crates/transport` | Carries backups to other servers, and accounts between two servers with this panel. Gets open files from the broker | unprivileged user of its own |
| `crates/gate` | Passes each PHP request to the account whose website is asked | unprivileged user of its own, no network |
| `crates/greylist`, `crates/spf` | Tells Exim which mail has to wait; reads SPF records | unprivileged user of its own |
| `crates/verify` | Keeps mail from unknown senders and asks them to confirm it | the customer |
| `crates/admin`, `crates/uapi` | Turn API functions into broker operations | in `web` and `cli` |
| `crates/login-guard` | Asks the broker about sign-ins over SSH and mail | PAM: root; for mail: unprivileged user of its own |
| `crates/jailshell` | The customers' restricted shell | the customer |
| `crates/api` | Parameters, response format, output controls (MIT) | library |
| `crates/cli` | The `whmapi1`, `uapi` and `cpapi2` commands, and the administrator's scripts `pkgacct`, `restorepkg` and `panelkeel-backup` | root; `uapi` and `cpapi2` also as a customer |
| `crates/log` | The panel's log | library |
| `integrations/php` | The classes that plugins include (PHP, MIT) | in a plugin's page |
| `integrations/whmcs` | The module for WHMCS (PHP, MIT) | in the billing system |
| `crates/testing` | Compares answers with the published shapes | tests |

Accounts are separated in several ways: home directories are closed to other accounts, each account has its own PHP pools limited to its home, the web server cannot reach a pool except through a program that checks whose website is asked, and the broker checks on every operation that the caller owns what it names. The scripts in `tests/` attack one account from another to check this.

Rules: root never writes inside a home directory; the broker validates everything again; passwords and tokens never reach a log; only users that the panel created can be changed.

## Documentation

- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md): how the parts fit together
- [docs/parts/](docs/parts/): each part, what works and why it is built that way
- [CONTRIBUTING.md](CONTRIBUTING.md): rules for contributors, and how to test
- [updates/](updates/README.md): what changed, day by day

## Build and test

```
cargo test                                # rules, and what each function answers
cargo build --workspace
sudo PANELKEEL_E2E=1 tests/end-to-end.sh      # throwaway machine only; each script in tests/ tries one part
```

## Install

On a clean server with Ubuntu 24.04, Debian 12 or 13, or AlmaLinux or Rocky Linux 9 or 10, with at least 1 GB of memory. There is no public download yet, so build the installer first:

```
cargo build --release && deploy/package.sh           # PANELKEEL_FAMILY=redhat for AlmaLinux and Rocky Linux; target/package/panelkeel-VERSION-ARCH.sh
sudo sh panelkeel-VERSION-ARCH.sh check              # looks, changes nothing
sudo sh panelkeel-VERSION-ARCH.sh                    # installs, and prints a one-time address for the setup guide
```

Unattended installation, updates and removal: [install](docs/parts/install.md). `deploy/install.sh PUBLIC_IP` builds the package and installs it in one step on a test machine. Then:

```
whmapi1 api_token_create token_name=billing
curl -k -H 'Authorization: whm root:TOKEN' 'https://SERVER:2087/json-api/listaccts?api.version=1'
```

## Working rules

Work only from public documentation. Never use, read or copy another panel's program files. `conformance/` describes our own functions.

## License

AGPL-3.0-or-later, except `crates/api` and `integrations/`, which are MIT.
