# WordPress, repositories and apps

Customers install and manage WordPress, keep code in Git and deploy it, and run Node.js and Python apps behind their domains. All of it runs as the customer's own Linux user.

## What works

| Module | Functions |
|---|---|
| `PassengerApps` | All 7: register, edit, enable, disable, remove, list, install packages with npm or pip |
| `VersionControl`, `VersionControlDeployment`, `UserTasks` | All 9: create or clone, change branch and fetch, forget, deploy, list and cancel |
| `PanelKeelWordPress` (our own) | Install, find existing sites, details, update, sign in with one click, copy to a test site, remove |
| `PanelKeelApps` (our own) | State and log of apps, restart, list, log and cancel of background work; history and files of a repository; Perl modules and PEAR packages |

- **WordPress** comes from wordpress.org and is compared with the checksum published there. A test copy has its own folder, database and keys; addresses are changed also inside serialized values and JSON. The panel works on a site with the PHP version of its website ([PHP](php.md)), because WordPress chooses what it installs by that version.
- **A push deploys** if the repository has a `.cpanel.yml`. Each step is one line of `bash`; the first that fails ends the deployment.
- **Apps** start with `app.js` or the `main` of `package.json`, or with `passenger_wsgi.py`. They come back when they end, restart when `tmp/restart.txt` changes, and support WebSockets. Files in `public` are served without the app.
- **History of a repository**: commits, their changes, branches, tags, folders and files, for the repositories that the panel knows. Git reads it as the customer. Long answers are cut, and the screen says so.
- **Perl modules** come from www.cpan.org with `cpanm` to `~/perl5`, **PEAR packages** with `pear` to `~/pear`. The screen shows the line that a program needs to find them.
- Suspending or removing an account ends everything that runs as it.
- **Backups of one WordPress**: its files and database, restored or unpacked beside the site ([backups](backup.md#one-website-or-wordpress)). `WordPressSite` creates one for the main domain with the account's name and contact address; nobody is told its password, so sign in from the panel.
- [Archives of an account](backup.md) have the sites, repositories and apps. After a restore the apps run again, with new secret socket names.

## What does not

- **Ruby**, and the events of a running task (`sse_url`): refused, or left out of the answer.
- Node.js `cluster` with its own port, and ASGI. Python apps are WSGI only.
- One version of Node.js and Python: the server's. [Web applications](webapps.md), the newer way, can choose a version of Node.js.
- Networks of sites (multisite) and sites with WordPress in another folder than its pages cannot be copied. Plugins in a test copy can still send email.
- An update is not undone if it fails, and no backup is made before it by itself. Updates do not run by themselves; WordPress' own automatic ones do.
- Repositories that need a password. For private ones, use an SSH key without a passphrase in `~/.ssh`.
- Perl modules for websites: the web server runs no Perl, so they serve cron jobs, the terminal and apps. Modules with parts in C need a compiler, which the setup does not install. The tests of a module do not run.
- PEAR loads its packages without encryption or signature. That is how PEAR works, and the screen says so. The real pear.php.net could not be reached from the test machine; `tests/pear-server.py` stands in for it.
- Memory and process limits for the whole account need cgroup v2. Without it there is only a limit of 300 processes for each user, and the log says so. The limits with cgroup v2 are **not tested yet**: the test container has none.
- Limits per package. They are fixed: 50 sites, 50 repositories, 25 apps, 1 GB and 300 processes for an account.

## Parts and files

| What | Where |
|---|---|
| Rules, records, website configuration | `crates/broker/src/apps.rs`, backups in `apps/copy.rs` |
| Service that starts programs as customers | `crates/apps`, user `panelkeel-apps`, unit `panelkeel-apps.service` |
| Its socket, only for root | `/run/panelkeel-apps/runner.sock` |
| The apps' sockets, only for the web server | `/run/panelkeel-apps/sites/SECRET.sock` |
| Logs of a customer's work and apps | `~/.panelkeel/logs`, 30 days |
| Setup | `deploy/setup/85-apps.sh`, with `deploy/node.sh` for [web applications](webapps.md); Apache's `proxy_http` |

The broker writes a record and asks the service. The service changes to the customer, checks that it cannot go back, and starts its own program again, which does the work and answers in one line. The broker checks the account again before it saves a result.

## Decisions

- **A service of its own.** The broker is root and has no network. The service has only the rights to change its user and to end processes, and refuses every user id that is not an account's, whatever the broker says.
- **Not the Passenger module for Apache.** It runs in the web server with root rights, and its settings in `.htaccess` choose programs. The functions keep their documented names and files.
- **The name of an app's socket is a secret.** `RewriteRule` in `.htaccess` can send a request to any Unix socket that Apache may open, and Apache cannot forbid that alone. So each socket has a random name of 26 characters, in a folder that nobody can list. The service opens it under another name and renames it, because `/proc/net/unix` shows the first one to everybody. The websites' configuration is readable only for root for the same reason.
- **A sign-in address is a file with a random name** in the website's folder, because WordPress must set its own cookies. It deletes itself before it does anything, works for 60 seconds, and is removed after 90 if nobody used it.
- **Addresses with a password in them are refused** for repositories: they would show in the list of processes.
- **Our own code instead of WP-CLI**: a few functions of WordPress, no further program to download and check.
- **Apache sets the forwarded headers itself** and removes the visitor's.
- **No success without an answer.** If wordpress.org cannot be asked, an update fails, and the screen says that the state is not known.

- **Only names, never addresses or files**, for modules and packages, so that nothing but the two public sources is loaded.

## Proof

`sudo PANELKEEL_E2E=1 tests/apps.sh` installs WordPress in two accounts, signs in twice at the same moment, copies, updates and removes, deploys by push, runs apps, and attacks all of it from the other account: files, sockets, secrets in process lists and logs, forged headers, `.git`, `.htaccess`. `tests/screens.sh` uses the screens. Both take WordPress from wordpress.org, or from `WORDPRESS_FROM`. Tested on 2026-12-23 with WordPress 7.2, and with an update from 6.8 to 7.2.

`tests/libraries.sh` reads a repository whose settings name programs, installs a real Perl module and stand-in PEAR packages, and tries both from the other account. `PART=libraries tests/customer-screens.sh` uses the screens.

The customer's tools need the features `wordpress`, `version_control`, `passengerapps`, `modules-perl` and `modules-php-pear` ([resellers](resellers.md)). `wordpress` is our own name, the others are undocumented guesses.
